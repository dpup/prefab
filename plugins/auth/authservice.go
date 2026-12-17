package auth

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/dpup/prefab/errors"
	"github.com/dpup/prefab/logging"
	"github.com/dpup/prefab/plugins/eventbus"
	"github.com/dpup/prefab/serverutil"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
)

// LoginHandler is a function which allows delegation of login requests.
type LoginHandler func(ctx context.Context, req *LoginRequest) (*LoginResponse, error)

func New() AuthServiceServer {
	return &impl{}
}

// IdentityValidator is an optional hook that can validate whether a target identity
// exists and is valid before allowing delegation. This allows applications to prevent
// delegation to non-existent or suspended users.
type IdentityValidator func(ctx context.Context, provider, subject string) error

// Implements AuthServiceServer and Plugin interfaces.
type impl struct {
	UnimplementedAuthServiceServer
	handlers map[string]LoginHandler

	// Delegation configuration (injected from AuthPlugin)
	delegationEnabled    bool
	requireReason        bool
	delegationExpiration time.Duration
	adminChecker         AdminChecker
	identityValidator    IdentityValidator
	delegationGuards     func() []DelegationGuard

	// Origins, in addition to the server's own address, that redirect_uri may
	// point at (injected from AuthPlugin).
	redirectAllowlist []string
}

func (s *impl) AddLoginHandler(provider string, h LoginHandler) {
	if s.handlers == nil {
		s.handlers = map[string]LoginHandler{}
	}
	s.handlers[provider] = h
}

func (s *impl) Login(ctx context.Context, in *LoginRequest) (*LoginResponse, error) {
	noStore(ctx)
	logging.Track(ctx, "auth.provider", in.Provider)
	logging.Track(ctx, "auth.issueToken", in.IssueToken)
	logging.Track(ctx, "auth.redirectUri", in.RedirectUri)
	logging.Info(ctx, "Login attempt")

	if in.RedirectUri != "" && in.IssueToken {
		return nil, errors.NewC("auth: `issue_token` not compatible with `redirect_uri`", codes.InvalidArgument)
	}

	// The redirect target is client-controlled. Providers append credentials to
	// it and it ends up in a Location header, so reject anything that is not a
	// local path or an allowed origin before any provider sees it.
	if err := ValidateRedirectURI(in.RedirectUri, serverutil.AddressFromContext(ctx), s.redirectAllowlist); err != nil {
		return nil, err
	}

	if h, ok := s.handlers[in.Provider]; ok {
		resp, err := h(ctx, in)

		// TODO: If the handler returns an error we may still want to send to the
		// redirect_uri with an error message, so the user doesn't end on a raw JSON
		// response.

		if resp != nil && resp.RedirectUri != "" {
			// Send a 302 redirect.
			logging.Infow(ctx, "Sending redirect", "redirectUri", redirectForLog(resp.RedirectUri))
			if e := serverutil.SendStatusCode(ctx, http.StatusFound); e != nil {
				logging.Errorw(ctx, "auth: failed to send status code", "error", e)
			}
			if e := serverutil.SendHeader(ctx, "location", resp.RedirectUri); e != nil {
				logging.Errorw(ctx, "auth: failed to send header", "error", e)
			}
		}

		return resp, err
	}

	return nil, errors.NewC("auth: unknown or unregistered provider", codes.InvalidArgument)
}

// Logout ends the session of the caller.
//
// It revokes every identity token the request presents: the one in the
// identity cookie and the one in the Authorization header, which may belong
// to different sessions. A client that only holds a bearer token can log out
// too. The cookie is then cleared and the caller redirected.
//
// Success is reported only when every presented token that was still valid
// has been revoked. If one cannot be revoked (the blocklist is unavailable,
// after a few attempts) the response is Unavailable, the cookie is left in
// place and no redirect is sent, so that the client still holds the
// credential and can try again. Clearing the cookie at that point would end
// the browser's session while leaving a token that works, and that nobody
// could revoke any more.
//
// A request that presents nothing, or only tokens that are no longer good
// (expired, already revoked, not signed by this server), has nothing to
// revoke: the cookie is cleared and the call succeeds, so logging out twice
// is not an error.
func (s *impl) Logout(ctx context.Context, in *LogoutRequest) (*LogoutResponse, error) {
	noStore(ctx)

	var revoked []Identity
	for _, token := range presentedIdentityTokens(ctx) {
		// The blocklist is not consulted here: a token that is already revoked
		// is revoked again at no cost, and a blocklist that cannot be read must
		// not stop one that can still be written.
		id, claims, err := verifyIdentityToken(ctx, token, false)
		if errors.Is(err, ErrNoSigningKey) {
			return nil, err
		}
		if err != nil {
			// Not a token this server would accept, so there is no session to end.
			continue
		}
		// Revoke the session, so that every copy of the token stops working.
		if err := revoke(ctx, id.SessionID, RevocationExpiry(ctx, claims.ExpiresAt.Time)); err != nil {
			logging.Errorw(ctx, "auth: failed to revoke token on logout", "error", err)
			if errors.Is(err, ErrNoBlocklist) {
				// A server fault, not an outage that a retry gets past.
				return nil, err
			}
			return nil, errors.Wrap(err, 0).
				Append("auth: the token could not be revoked and is still valid; you are not signed out, try again").
				WithCode(codes.Unavailable)
		}
		revoked = append(revoked, id)
	}

	address := serverutil.AddressFromContext(ctx)

	// Clear the cookie, whether or not it held a token worth revoking.
	if err := clearIdentityCookie(ctx); err != nil {
		return nil, err
	}

	// A disallowed redirect target must not stop the logout itself: the session
	// is already invalidated above. Ignore it and fall back to the server
	// address.
	r := in.RedirectUri
	if err := ValidateRedirectURI(r, address, s.redirectAllowlist); err != nil {
		logging.Infow(ctx, "auth: ignoring disallowed logout redirect_uri", "redirectUri", r)
		r = ""
	}
	if r == "" {
		r = address
	}

	if bus := eventbus.FromContext(ctx); bus != nil {
		for _, id := range revoked {
			bus.Publish(LogoutEvent, NewAuthEvent(id))
		}
	}

	// For gateway requests, send the HTTP headers.
	serverutil.SendStatusCode(ctx, http.StatusFound)
	serverutil.SendHeader(ctx, "location", r)
	logging.Infow(ctx, "Sending logout redirect", "redirectUri", r)

	return &LogoutResponse{
		RedirectUri: r,
	}, nil
}

// presentedIdentityTokens returns the identity tokens the request carries as
// credentials: the value of the identity cookie and a JWT-shaped token in the
// Authorization header, in that order and without duplicates. They are not
// validated here. Other kinds of credential (an OAuth access token, an API
// key) are not identity tokens and are not returned.
func presentedIdentityTokens(ctx context.Context) []string {
	var tokens []string
	if c, ok := serverutil.CookiesFromIncomingContext(ctx)[IdentityCookieName(ctx)]; ok && c.Value != "" {
		tokens = append(tokens, c.Value)
	}
	md, _ := metadata.FromIncomingContext(ctx)
	// A malformed header carries no token; logout has nothing to say about it.
	if t, err := findToken(md); err == nil && strings.Count(t, ".") == 2 && !slices.Contains(tokens, t) {
		tokens = append(tokens, t)
	}
	return tokens
}

func (s *impl) Identity(ctx context.Context, in *IdentityRequest) (*IdentityResponse, error) {
	noStore(ctx)
	i, err := IdentityFromContext(ctx)
	if err != nil {
		return nil, err
	}
	resp := &IdentityResponse{
		Provider:      i.Provider,
		Subject:       i.Subject,
		Email:         i.Email,
		EmailVerified: i.EmailVerified,
		Name:          i.Name,
	}
	if i.Delegation != nil {
		resp.Delegation = i.Delegation
	}
	return resp, nil
}

func (s *impl) AssumeIdentity(ctx context.Context, in *AssumeIdentityRequest) (*AssumeIdentityResponse, error) {
	noStore(ctx)
	adminIdentity, err := s.validateDelegationRequest(ctx, in)
	if err != nil {
		return nil, err
	}

	assumedIdentity, err := s.createDelegatedIdentity(ctx, adminIdentity, in)
	if err != nil {
		return nil, err
	}

	token, err := s.generateDelegationToken(ctx, adminIdentity, assumedIdentity, assumedIdentity.Delegation.Reason)
	if err != nil {
		return nil, err
	}

	return &AssumeIdentityResponse{Token: token}, nil
}

// validateDelegationRequest performs all validation checks for delegation.
func (s *impl) validateDelegationRequest(ctx context.Context, in *AssumeIdentityRequest) (Identity, error) {
	// Check delegation is enabled
	if !s.delegationEnabled {
		return Identity{}, errors.NewC("delegation not enabled", codes.FailedPrecondition)
	}

	// Extract and validate admin identity
	adminIdentity, err := IdentityFromContext(ctx)
	if err != nil {
		return Identity{}, errors.Wrap(err, 0).
			Append("authentication required to assume identity").
			WithCode(codes.Unauthenticated)
	}

	// Guards registered by other plugins. Any error denies.
	if s.delegationGuards != nil {
		for _, guard := range s.delegationGuards() {
			if err := guard(ctx); err != nil {
				return Identity{}, delegationGuardError(err)
			}
		}
	}

	// Only a first-party session may delegate. The caller's identity must be
	// the one carried by an identity token this server issued (bearer JWT or
	// identity cookie). Identities produced by any other extractor (OAuth
	// access tokens, API keys, anything a plugin adds later) are refused by
	// default: such credentials are typically narrower than the user's own
	// session (scoped, per-client), and AssumeIdentity would turn them into an
	// unrestricted identity token for another user.
	if err := requireFirstPartyIdentity(ctx, adminIdentity); err != nil {
		return Identity{}, err
	}

	// Prevent delegation chaining
	if IsDelegated(adminIdentity) {
		return Identity{}, errors.NewC(
			"delegation chaining not allowed: delegated identities cannot assume other identities",
			codes.PermissionDenied,
		)
	}

	// Check admin authorization
	if err := s.checkAdminAuthorization(ctx, adminIdentity); err != nil {
		return Identity{}, err
	}

	// The delegator is recorded in the delegated token, and those claims are
	// what marks the token as delegated. An identity without a subject, provider
	// or session (for example a machine identity) cannot be recorded, so it
	// cannot delegate: the result would be a token that either fails validation
	// or, worse, no longer looks delegated.
	if adminIdentity.Subject == "" || adminIdentity.Provider == "" || adminIdentity.SessionID == "" {
		return Identity{}, errors.NewC(
			"delegation requires a user identity with a subject, provider and session",
			codes.PermissionDenied,
		)
	}

	// Validate request inputs
	if err := s.validateAssumeIdentityRequest(in); err != nil {
		return Identity{}, err
	}

	return adminIdentity, nil
}

// requireFirstPartyIdentity denies the request unless identity, the identity
// the rest of the server sees for this request, is exactly the one carried by
// a first-party identity token on the request.
func requireFirstPartyIdentity(ctx context.Context, identity Identity) error {
	firstParty, err := firstPartyIdentity(ctx)
	if err != nil || !sameSession(firstParty, identity) {
		return errors.NewC(
			"delegation requires a first-party session: sign in and use the identity token or cookie, "+
				"not an OAuth access token, API key or other credential",
			codes.PermissionDenied,
		)
	}
	return nil
}

// delegationGuardError turns a guard's error into the denial returned to the
// caller. The guard's own code is kept when it set one.
func delegationGuardError(err error) error {
	if code := errors.Code(err); code != codes.OK && code != codes.Unknown {
		return err
	}
	return errors.Wrap(err, 0).Append("delegation denied").WithCode(codes.PermissionDenied)
}

// checkAdminAuthorization verifies the admin has permission to delegate.
func (s *impl) checkAdminAuthorization(ctx context.Context, identity Identity) error {
	if s.adminChecker == nil {
		return errors.NewC(
			"delegation requires authz plugin or custom admin checker",
			codes.FailedPrecondition,
		)
	}

	isAdmin, err := s.adminChecker(ctx, identity)
	if err != nil {
		return errors.Wrap(err, 0).
			Append("authorization check failed").
			WithCode(codes.Internal)
	}
	if !isAdmin {
		return errors.NewC(
			"insufficient permissions: delegation requires admin role",
			codes.PermissionDenied,
		)
	}

	return nil
}

// validateAssumeIdentityRequest validates the request parameters.
func (s *impl) validateAssumeIdentityRequest(in *AssumeIdentityRequest) error {
	if strings.TrimSpace(in.Subject) == "" || strings.TrimSpace(in.Provider) == "" {
		return errors.NewC("subject and provider required", codes.InvalidArgument)
	}
	if s.requireReason && in.Reason == "" {
		return errors.NewC("reason required for delegation", codes.InvalidArgument)
	}
	// Limit reason length to prevent DoS via excessive memory/storage
	const maxReasonLength = 1000
	if len(in.Reason) > maxReasonLength {
		return errors.NewC("reason exceeds maximum length", codes.InvalidArgument)
	}
	return nil
}

// createDelegatedIdentity creates an identity with delegation info.
func (s *impl) createDelegatedIdentity(ctx context.Context, adminIdentity Identity, in *AssumeIdentityRequest) (Identity, error) {
	// Call optional validator hook if configured
	if s.identityValidator != nil {
		if err := s.identityValidator(ctx, in.Provider, in.Subject); err != nil {
			// The validator's own text is only shown to the client if it was
			// written for one (an error with a client-facing code).
			return Identity{}, errors.WrapPrefix(
				errors.WithCode(err, codes.InvalidArgument), "target identity validation failed", 0)
		}
	}

	// Use single timestamp for consistency between AuthTime and DelegatedAt
	now := timeFunc()

	// Delegated tokens must carry a reason claim to validate. When a reason is
	// not required and none was given, record that explicitly.
	reason := in.Reason
	if reason == "" {
		reason = DelegationReasonUnspecified
	}

	return Identity{
		Provider:  in.Provider,
		Subject:   in.Subject,
		SessionID: generateSessionID(),
		AuthTime:  now,
		// Note: Email, Name, EmailVerified are NOT populated
		// The assumed identity only has provider + subject
		Delegation: &DelegationInfo{
			DelegatorSub:       adminIdentity.Subject,
			DelegatorProvider:  adminIdentity.Provider,
			DelegatorSessionId: adminIdentity.SessionID,
			Reason:             reason,
			DelegatedAt:        now.Unix(),
		},
	}, nil
}

// generateDelegationToken generates a JWT and publishes audit events.
func (s *impl) generateDelegationToken(ctx context.Context, adminIdentity, assumedIdentity Identity, reason string) (string, error) {
	// Use delegation-specific expiration if configured, otherwise inherit from context
	tokenCtx := ctx
	if s.delegationExpiration > 0 {
		tokenCtx = injectExpiration(s.delegationExpiration)(ctx)
	}

	token, err := IdentityToken(tokenCtx, assumedIdentity)
	if err != nil {
		return "", err
	}

	// Publish delegation event for audit trail
	if bus := eventbus.FromContext(ctx); bus != nil {
		bus.Publish(DelegationEvent, DelegationEventData{
			Admin:           adminIdentity,
			AssumedIdentity: assumedIdentity,
			Reason:          reason,
		})
	}

	// Log with additional audit context
	s.logDelegation(ctx, adminIdentity, assumedIdentity, reason)

	return token, nil
}

// logDelegation logs delegation with audit context.
func (s *impl) logDelegation(ctx context.Context, adminIdentity, assumedIdentity Identity, reason string) {
	logging.Infow(ctx, "Identity assumed",
		"admin_sub", adminIdentity.Subject,
		"admin_provider", adminIdentity.Provider,
		"admin_session", adminIdentity.SessionID,
		"assumed_sub", assumedIdentity.Subject,
		"assumed_provider", assumedIdentity.Provider,
		"assumed_session", assumedIdentity.SessionID,
		"reason", reason,
	)
}

// redirectForLog reduces a redirect target to scheme, host and path. The query
// and fragment are where providers put things that should not be kept in logs:
// an OAuth state and PKCE challenge on the way to the provider, a token or
// code on the way back.
func redirectForLog(target string) string {
	u, err := url.Parse(target)
	if err != nil {
		return "[unparseable]"
	}
	return (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}).String()
}
