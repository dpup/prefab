package auth

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/dpup/prefab/errors"
	"github.com/dpup/prefab/serverutil"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
)

// Leeway for JWT expiration checks.
const jwtLeeway = 5 * time.Second

// identityTokenType is the `typ` header of identity tokens.
const identityTokenType = "JWT"

type Identity struct {

	// Unique identifier for the session that authenticated the identity. Maps to
	// the `jti` JWT claim.
	SessionID string

	// The time at which the identity was authenticated. Maps to `auth_time` JWT
	// claim. May differ from IssuedAt if a token is refreshed.
	AuthTime time.Time

	// Identity provider specific identifier. Maps to `sub` JWT claim.
	Subject string

	// Name of the identity provider used to authenticate the user. Maps to custom
	// `idp` JWT claim.
	Provider string

	// The email address received from the identity provider, if available. Maps
	// to `email` JWT claim.
	Email string

	// Whether the identity provider has verified the email address. Maps to
	// `email_verified` JWT claim.
	EmailVerified bool

	// Name received from the identity provider, if available. Maps to `name` JWT
	// claim.
	Name string

	// Delegation contains metadata when this identity was assumed by an admin user.
	// If nil, this is a normal (non-delegated) identity.
	Delegation *DelegationInfo
}

// IdentityExtractor is a function which returns a user identity from a given
// context. Providers should return ErrNotFound if no identity is found. By default,
// JWT identities are extracted from the `Authorization` header, and then from
// cookies. If no identity is found, the next registered extractor is called.
type IdentityExtractor func(ctx context.Context) (Identity, error)

type identityExtractorsKey struct{}

// WithIdentityExtractors attaches a list of identity providers to the context.
func WithIdentityExtractors(ctx context.Context, providers ...IdentityExtractor) context.Context {
	return context.WithValue(ctx, identityExtractorsKey{}, providers)
}

// IdentityFromContext parses and verifies a JWT received from the incoming
// request context (including GRPC metadata.) An `Authorization` header will
// take precedence over a `Cookie`, which in turn will take precedence over
// other identity extractors.
func IdentityFromContext(ctx context.Context) (Identity, error) {
	providers, ok := ctx.Value(identityExtractorsKey{}).([]IdentityExtractor)
	if !ok {
		return Identity{}, errors.New("auth: no identity extractors registered. See WithDefaultExtractorsForTest")
	}
	for _, provider := range providers {
		i, err := provider(ctx)
		if errors.Is(err, ErrNotFound) {
			continue
		}
		return i, err
	}
	return Identity{}, ErrNotFound
}

// IdentityToken creates a signed JWT for the given identity.
//
// The identity must have a Subject. If it has no SessionID a random one is
// generated, so that every token carries a `jti` and can be revoked.
func IdentityToken(ctx context.Context, identity Identity) (string, error) {
	if strings.TrimSpace(identity.Subject) == "" {
		return "", errors.NewC("auth: cannot issue an identity token for an identity with no subject", codes.Internal)
	}
	sessionID := identity.SessionID
	if strings.TrimSpace(sessionID) == "" {
		sessionID = uuid.NewString()
	}
	if hasReservedTokenIDPrefix(sessionID) {
		return "", errors.NewC("auth: cannot issue an identity token whose session ID starts with a reserved "+
			"prefix (magiclink:)", codes.Internal)
	}

	// The issuer is this server. The audience is this server too unless one is
	// configured (`auth.audience`): the token was created by this server and is
	// only intended to be used with it.
	claims := &Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        sessionID,
			Subject:   identity.Subject,
			Audience:  jwt.ClaimStrings{audienceFromContext(ctx)},
			Issuer:    serverutil.AddressFromContext(ctx),
			IssuedAt:  jwt.NewNumericDate(timeFunc()),
			ExpiresAt: jwt.NewNumericDate(timeFunc().Add(expirationFromContext(ctx))),
		},
		Name:          identity.Name,
		Email:         identity.Email,
		EmailVerified: identity.EmailVerified,
		Provider:      identity.Provider,
		AuthTime:      jwt.NewNumericDate(identity.AuthTime),
	}

	// Include delegation information if present
	if identity.Delegation != nil {
		claims.DelegatorSub = identity.Delegation.DelegatorSub
		claims.DelegatorProvider = identity.Delegation.DelegatorProvider
		claims.DelegatorSessionID = identity.Delegation.DelegatorSessionId
		claims.DelegationReason = identity.Delegation.Reason
		claims.DelegatedAt = identity.Delegation.DelegatedAt
	}

	signer, err := tokenSignerFromContext(ctx)
	if err != nil {
		return "", err
	}

	ss, err := signer.SignToken(ctx, claims)
	if err != nil {
		return "", errors.Wrap(err, 0).WithCode(codes.Unauthenticated)
	}
	// Whatever signed it, what is issued must be something that
	// ParseIdentityToken will read as an identity token.
	if err := checkTokenType(ss); err != nil {
		return "", errors.NewC("auth: the token signer returned a token that is not a compact JWT of type \"JWT\"", codes.Internal)
	}
	return ss, nil
}

// ParseIdentityToken takes a signed JWT, validates it, and returns the identity
// information encoded within. Invalid and expired tokens will error.
func ParseIdentityToken(ctx context.Context, tokenString string) (Identity, error) {
	identity, _, err := parseIdentityToken(ctx, tokenString)
	return identity, err
}

// parseIdentityToken is ParseIdentityToken, also returning the validated
// claims for callers that need more than the identity (the token's expiry).
func parseIdentityToken(ctx context.Context, tokenString string) (Identity, *Claims, error) {
	return verifyIdentityToken(ctx, tokenString, true)
}

// verifyIdentityToken validates a token's signature and claims and, when
// checkRevoked is set, that it has not been revoked. Logout passes false: it
// has to be able to revoke a token while the blocklist cannot be read, and a
// token that is already revoked is not an error there.
func verifyIdentityToken(ctx context.Context, tokenString string, checkRevoked bool) (Identity, *Claims, error) {
	issuer := serverutil.AddressFromContext(ctx)
	audience := audienceFromContext(ctx)

	// A missing key is a server misconfiguration, not a bad token: report it as
	// such instead of letting it surface as an unverifiable token.
	signer, err := tokenSignerFromContext(ctx)
	if err != nil {
		return Identity{}, nil, err
	}

	// The signer answers one question: was this token signed by a key this
	// server trusts, and what does it say. The default signer accepts HS256
	// only, which guards against algorithm confusion. Everything below this
	// call is checked here, for every implementation of TokenSigner.
	claims, err := signer.VerifyToken(ctx, tokenString)
	if errors.Is(err, jwt.ErrTokenExpired) {
		// A signer that validates claims itself may report expiry first.
		return Identity{}, nil, errors.Mark(ErrExpired, 0).Append(err.Error())
	}
	if err != nil {
		return Identity{}, nil, errors.Wrap(err, 0).WithCode(codes.Unauthenticated)
	}
	if claims == nil {
		return Identity{}, nil, errors.Mark(ErrInvalidToken, 0).Append("invalid claims")
	}

	err = jwt.NewValidator(
		jwt.WithIssuer(issuer),
		jwt.WithAudience(audience),
		jwt.WithLeeway(jwtLeeway),
		jwt.WithTimeFunc(timeFunc),
		jwt.WithIssuedAt(),
		// A token without `exp` would otherwise never expire.
		jwt.WithExpirationRequired(),
	).Validate(claims)
	if err != nil {
		// The same error the JWT library reports when it validates claims as
		// part of parsing.
		err = fmt.Errorf("%w: %w", jwt.ErrTokenInvalidClaims, err)
		if errors.Is(err, jwt.ErrTokenExpired) {
			// Tell clients apart from an invalid token, so they can re-authenticate.
			return Identity{}, nil, errors.Mark(ErrExpired, 0).Append(err.Error())
		}
		return Identity{}, nil, errors.Wrap(err, 0).WithCode(codes.Unauthenticated)
	}

	if err := checkTokenType(tokenString); err != nil {
		return Identity{}, nil, err
	}

	if err := claims.Validate(); err != nil {
		return Identity{}, nil, err
	}
	if err := validateRegisteredClaims(claims, issuer, audience); err != nil {
		return Identity{}, nil, err
	}
	// auth_time is dereferenced below; a signed token that omits it is
	// malformed rather than a reason to panic.
	if claims.AuthTime == nil {
		return Identity{}, nil, errors.Mark(ErrInvalidToken, 0).Append("missing auth_time")
	}

	// Check to see if the token has been revoked or blocked. If that cannot
	// be established (the blocklist is missing or failing) the token is not
	// accepted.
	if checkRevoked {
		if blocked, err := IsBlocked(ctx, claims.ID); blocked || err != nil {
			if err != nil {
				return Identity{}, nil, err
			}
			return Identity{}, nil, ErrRevoked
		}
	}

	identity := Identity{
		Provider:      claims.Provider,
		SessionID:     claims.ID,
		AuthTime:      claims.AuthTime.Time,
		Subject:       claims.Subject,
		Email:         claims.Email,
		EmailVerified: claims.EmailVerified,
		Name:          claims.Name,
	}

	// Extract delegation information if present
	if claims.DelegatorSub != "" {
		identity.Delegation = &DelegationInfo{
			DelegatorSub:       claims.DelegatorSub,
			DelegatorProvider:  claims.DelegatorProvider,
			DelegatorSessionId: claims.DelegatorSessionID,
			Reason:             claims.DelegationReason,
			DelegatedAt:        claims.DelegatedAt,
		}
	}

	return identity, claims, nil
}

// reservedTokenIDPrefixes are prefixes an identity token's `jti` may not
// have. Token IDs are blocklist keys (see Blocklist), and plugins that keep
// other records in the blocklist put them under a prefix: the magiclink plugin
// records redeemed links as "magiclink:<link id>". An identity token whose ID
// sat in such a namespace could be revoked by, or could revoke, a record of
// another kind, so none is issued or accepted.
var reservedTokenIDPrefixes = []string{"magiclink:"}

func hasReservedTokenIDPrefix(id string) bool {
	for _, prefix := range reservedTokenIDPrefixes {
		if strings.HasPrefix(id, prefix) {
			return true
		}
	}
	return false
}

// validateRegisteredClaims checks the registered claims the JWT library does
// not insist on.
//
// The library skips the issuer check when the expected issuer is empty, and
// the audience check when the expected audience is empty (a context with an
// empty `address`), so issuer and audience are compared again here, exactly,
// whatever the expected values are. A token minted for another issuer or
// audience is never accepted.
//
// `sub` and `jti` must be present and not blank: a token without a subject
// identifies no one, and a token without an ID cannot be revoked. The ID must
// also stay out of the blocklist namespaces of other plugins.
//
// Every failure is ErrInvalidToken, which is Unauthenticated like the
// library's own failures.
func validateRegisteredClaims(claims *Claims, issuer, audience string) error {
	if claims.Issuer != issuer {
		return errors.Mark(ErrInvalidToken, 0).Append("wrong issuer")
	}
	if !slices.Contains(claims.Audience, audience) {
		return errors.Mark(ErrInvalidToken, 0).Append("wrong audience")
	}
	if strings.TrimSpace(claims.Subject) == "" {
		return errors.Mark(ErrInvalidToken, 0).Append("missing sub")
	}
	if strings.TrimSpace(claims.ID) == "" {
		return errors.Mark(ErrInvalidToken, 0).Append("missing jti")
	}
	if hasReservedTokenIDPrefix(claims.ID) {
		return errors.Mark(ErrInvalidToken, 0).Append("reserved jti")
	}
	return nil
}

// WithIdentityForTest creates a new context with the given identity
// attached. This is useful for testing, where we want to simulate a request
// with a given identity.
//
// When the identity has a Subject and a SessionID, a signed identity token for
// it is attached as the `authorization` metadata, exactly as a client would
// send it, and IdentityFromContext returns what that token carries: the same
// identity, with AuthTime in whole seconds. The request is a first-party
// session, so it can use AssumeIdentity.
//
// An identity without a Subject or without a SessionID is not one a token
// carries (a token needs `sub`, and always has a `jti`). It is supplied as
// given by an extractor of its own instead, with no token attached. That is
// enough for handlers that only call IdentityFromContext; it is not a
// first-party session.
//
// If the context has no signing key, a random per-process test key is added,
// see WithSigningKeyForTest.
func WithIdentityForTest(ctx context.Context, identity Identity) context.Context {
	ctx = WithIdentityExtractorsForTest(ctx)
	if identity == (Identity{}) {
		// No identity: only the default extractors.
		return ctx
	}
	if identity.Subject != "" && identity.SessionID != "" {
		if tokenString, err := IdentityToken(ctx, identity); err == nil {
			return metadata.NewIncomingContext(ctx, metadata.Pairs("authorization", tokenString))
		}
	}
	return WithIdentityExtractors(ctx,
		func(context.Context) (Identity, error) { return identity, nil },
		identityFromAuthHeader,
		identityFromCookie,
	)
}

// WithIdentityExtractorsForTest returns a context with the default identity
// extractors attached. This is useful for testing, where we want to simulate
// a request with a given identity.
//
// If the context has no signing key, a random per-process test key is added,
// see WithSigningKeyForTest.
func WithIdentityExtractorsForTest(ctx context.Context) context.Context {
	ctx = WithSigningKeyForTest(ctx)
	return WithIdentityExtractors(ctx,
		identityFromAuthHeader,
		identityFromCookie,
	)
}
