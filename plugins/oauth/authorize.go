package oauth

import (
	stderrors "errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/dpup/prefab/logging"
	"github.com/dpup/prefab/plugins/auth"
	"github.com/go-oauth2/oauth2/v4"
	"github.com/go-oauth2/oauth2/v4/server"
	"google.golang.org/grpc/metadata"
)

// authorizePath is where the authorization endpoint is served. The consent
// form posts back to it.
const authorizePath = "/oauth/authorize"

const (
	pkceMethodS256  = "S256"
	pkceMethodPlain = "plain"
)

// authorizeParams are the parameters of an authorization request. They are
// read from the request once and every later step (validation, the consent
// page, the consent binding and code issuance) works from this one copy, so
// what the user approves is what gets issued.
type authorizeParams struct {
	ClientID            string
	RedirectURI         string
	ResponseType        string
	Scope               string
	State               string
	CodeChallenge       string
	CodeChallengeMethod string
}

// authorizeParamNames lists the request parameters in authorizeParams.
var authorizeParamNames = []string{
	"client_id", "redirect_uri", "response_type", "scope", "state",
	"code_challenge", "code_challenge_method",
}

// parseAuthorizeParams reads the authorization parameters from the parsed
// form (query string and, for POST, body). A parameter that appears more than
// once is an error (RFC 6749 §3.1): with two values, the copy validated and
// the copy acted on could differ.
func parseAuthorizeParams(form url.Values) (authorizeParams, bool) {
	for _, name := range authorizeParamNames {
		if len(form[name]) > 1 {
			return authorizeParams{}, false
		}
	}
	return authorizeParams{
		ClientID:            form.Get("client_id"),
		RedirectURI:         form.Get("redirect_uri"),
		ResponseType:        form.Get("response_type"),
		Scope:               form.Get("scope"),
		State:               form.Get("state"),
		CodeChallenge:       form.Get("code_challenge"),
		CodeChallengeMethod: form.Get("code_challenge_method"),
	}, true
}

// values returns the parameters as form values, omitting empty ones.
func (a authorizeParams) values() url.Values {
	v := url.Values{}
	for name, value := range map[string]string{
		"client_id":             a.ClientID,
		"redirect_uri":          a.RedirectURI,
		"response_type":         a.ResponseType,
		"scope":                 a.Scope,
		"state":                 a.State,
		"code_challenge":        a.CodeChallenge,
		"code_challenge_method": a.CodeChallengeMethod,
	} {
		if value != "" {
			v.Set(name, value)
		}
	}
	return v
}

// authorizeHandler handles the OAuth2 authorization endpoint.
//
// The order of checks matters:
//
//  1. The client and redirect URI are validated first. Until both are known
//     to be good, every failure is answered directly with a 400 and nothing
//     is sent to the redirect URI: redirecting to an unvalidated URI would
//     make the endpoint an open redirector.
//  2. From then on, failures are reported to the client by redirecting to
//     the validated URI with error and state parameters (RFC 6749 §4.1.2.1).
//  3. A request that presents anything other than a browser session is
//     refused (see nonSessionCredential), and then the user is resolved
//     (see WithUserAuthorizationHandler).
//  4. Unless the client is Trusted, the user must approve the request on the
//     consent page. Being signed in is not approval: any site can navigate a
//     signed-in browser to this endpoint.
//  5. Only then is a code issued, bound to the client, redirect URI, scope
//     and PKCE challenge that were validated and approved.
func (p *OAuthPlugin) authorizeHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Responses carry codes, or a consent form bound to the user.
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		w.Header().Set("Referrer-Policy", "no-referrer")

		client, params, ok := p.validateAuthorizeTarget(w, r)
		if !ok {
			return
		}
		p.authorize(w, r, client, params)
	})
}

// validateAuthorizeTarget performs step 1 of the authorization endpoint: it
// parses the request and establishes that it names a registered client and
// one of that client's registered redirect URIs. On failure it writes a 4xx
// response itself, never a redirect, and returns ok=false.
func (p *OAuthPlugin) validateAuthorizeTarget(w http.ResponseWriter, r *http.Request) (*Client, authorizeParams, bool) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		writeOAuthError(w, http.StatusMethodNotAllowed, "invalid_request", "Method not allowed")
		return nil, authorizeParams{}, false
	}
	if r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, maxRequestFormBytes)
	}
	if err := r.ParseForm(); err != nil {
		var tooLarge *http.MaxBytesError
		if stderrors.As(err, &tooLarge) {
			writeOAuthError(w, http.StatusRequestEntityTooLarge, "invalid_request", "The request body is too large")
			return nil, authorizeParams{}, false
		}
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "The request could not be parsed")
		return nil, authorizeParams{}, false
	}
	params, ok := parseAuthorizeParams(r.Form)
	if !ok {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "A request parameter is repeated")
		return nil, authorizeParams{}, false
	}
	if params.ClientID == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "client_id is required")
		return nil, authorizeParams{}, false
	}
	client, err := p.clientStore.store.GetClient(r.Context(), params.ClientID)
	if err != nil || client == nil || client.ID != params.ClientID {
		writeOAuthError(w, http.StatusBadRequest, "invalid_client", "Unknown client")
		return nil, authorizeParams{}, false
	}
	if !isRegisteredRedirectURI(client, params.RedirectURI) {
		requestLogger(r).Warnw("oauth: authorization request with unregistered redirect_uri", "client_id", client.ID)
		writeOAuthError(w, http.StatusBadRequest, "invalid_request",
			"redirect_uri is required and must exactly match a redirect URI registered for the client")
		return nil, authorizeParams{}, false
	}
	return client, params, true
}

// authorize performs steps 2 to 5 of the authorization endpoint for a request
// whose client and redirect URI have been validated. Every failure from here
// on is reported to the client at that redirect URI.
func (p *OAuthPlugin) authorize(w http.ResponseWriter, r *http.Request, client *Client, params authorizeParams) {
	ctx := r.Context()
	logger := requestLogger(r)
	fail := func(code, description string) {
		redirectToClient(w, r, params, url.Values{"error": {code}, "error_description": {description}})
	}

	// 2. The rest of the request.
	if params.ResponseType != oauth2.Code.String() {
		fail("unsupported_response_type", "Only response_type=code is supported")
		return
	}
	if err := p.validatePKCE(client, &params); err != nil {
		logger.Warnw("oauth: PKCE validation failed", "client_id", client.ID, "error", err)
		fail("invalid_request", err.Error())
		return
	}
	scope, err := p.validateScopes(ctx, client.ID, params.Scope)
	if err != nil {
		fail("invalid_scope", "The requested scope is not allowed for this client")
		return
	}
	// From here on the request's scope is the validated, normalised one: it
	// is what the consent page shows, what the approval is bound to and what
	// the code is issued for.
	params.Scope = scope

	// 3. Who is the user? Not whoever a token was issued for.
	if reason := nonSessionCredential(r); reason != "" {
		logger.Warnw("oauth: authorization request refused: it does not come from a browser session",
			"client_id", client.ID, "reason", reason)
		fail("access_denied", "The authorization endpoint requires an interactive browser session")
		return
	}
	userID, err := p.userAuthHandler(w, r)
	if err != nil {
		fail("access_denied", "The user is not signed in")
		return
	}
	if userID == "" {
		return // The handler wrote its own response, e.g. a login redirect.
	}

	// 4. Does the user agree?
	if !client.Trusted && !p.consentGiven(w, r, client, userID, params, fail) {
		return
	}

	// 5. Issue the code.
	ti, err := p.server.GetAuthorizeToken(ctx, &server.AuthorizeRequest{
		ResponseType:        oauth2.Code,
		ClientID:            client.ID,
		Scope:               params.Scope,
		RedirectURI:         params.RedirectURI,
		State:               params.State,
		UserID:              userID,
		CodeChallenge:       params.CodeChallenge,
		CodeChallengeMethod: oauth2.CodeChallengeMethod(params.CodeChallengeMethod),
		Request:             r,
	})
	if err != nil {
		logger.Errorw("oauth: failed to issue authorization code", "client_id", client.ID, "error", err)
		fail("server_error", "The authorization server could not complete the request")
		return
	}
	redirectToClient(w, r, params, url.Values{"code": {ti.GetCode()}})
}

// consentGiven reports whether the user has approved the request. When it
// returns false the response has been written: the consent page, or an error
// sent to the client through fail.
func (p *OAuthPlugin) consentGiven(w http.ResponseWriter, r *http.Request, client *Client, userID string,
	params authorizeParams, fail func(code, description string)) bool {
	switch p.consentDecision(w, r, client, userID, params) {
	case consentApproved:
		return true
	case consentDenied:
		requestLogger(r).Infow("oauth: user denied consent", "client_id", client.ID)
		fail("access_denied", "The user denied the request")
	case consentUnavailable:
		requestLogger(r).Errorw("oauth: no consent signing key; the plugin was not initialised", "client_id", client.ID)
		fail("server_error", "The authorization server could not complete the request")
	case consentTooMany:
		// Answered here rather than at the client: nothing was decided, and
		// the user can submit the same form again shortly.
		w.Header().Set("Retry-After", strconv.Itoa(consentRetryAfter))
		http.Error(w, "Too many consent decisions in a short time. Wait a minute and submit the form again.",
			http.StatusTooManyRequests)
	case consentPending:
		// The consent page was rendered.
	}
	return false
}

// nonSessionCredential reports why a request to the authorization endpoint
// cannot be treated as the user acting in their browser, or "" if it can.
//
// The endpoint turns "this user is here and agrees" into a credential for a
// client. The auth plugin's identity chain answers a different question,
// "on whose behalf is this request made", and says yes to things software
// holds: an OAuth access token, an identity token sent in the Authorization
// header, an API key. Accepting those here would let any holder of a token
// for a user run the authorization flow as that user, with no user present:
// a client with a scope=read token could approve itself for every scope, and
// a third-party token could obtain first-party tokens through a Trusted
// client. So, before the user is resolved and whatever
// WithUserAuthorizationHandler is installed, the request is refused when:
//
//   - It carries an Authorization header, of any scheme and whether or not
//     it is valid. That covers OAuth access tokens, prefab identity tokens
//     sent as a bearer (or in the Basic and bare forms the auth plugin
//     accepts), delegated identity tokens sent that way, and API keys, which
//     the apikey plugin reads from the same header. A browser navigating to
//     this endpoint or posting the consent form does not send the header.
//     The gRPC metadata is checked as well as the HTTP header, in case
//     something in front of the handler copied a credential there (the
//     server itself drops Grpc-Metadata-* request headers).
//   - It is authenticated by an OAuth access token by any other route.
//   - The identity the auth plugin resolves is a delegated one (an
//     administrator acting as the user). A grant made that way would outlive
//     the delegation and would not be the user's decision.
//
// What counts as a session is therefore the identity cookie, and any
// identity extractor the application registered that reads something other
// than the Authorization header. An application whose extractor accepts a
// non-browser credential from elsewhere (a custom API-key header, say) must
// reject it in its own WithUserAuthorizationHandler.
//
// This does not tell a browser from a program, and nothing here tries to.
// The identity cookie is a bearer credential: the identity token that is
// refused in the Authorization header is accepted as the cookie, so a script
// that holds a user's session cookie can obtain grants exactly as the user's
// browser can. Those grants do not end when that session is logged out; they
// last until their tokens expire or they are revoked (/oauth/revoke, removing
// the records from the TokenStore, or blocking the access token's session,
// see SessionIDForTokenDigest).
func nonSessionCredential(r *http.Request) string {
	for _, v := range r.Header.Values("Authorization") {
		if strings.TrimSpace(v) != "" {
			return "Authorization header"
		}
	}
	ctx := r.Context()
	if md, ok := metadata.FromIncomingContext(ctx); ok {
		for _, v := range md.Get("authorization") {
			if strings.TrimSpace(v) != "" {
				return "authorization metadata"
			}
		}
	}
	if IsOAuthRequest(ctx) {
		return "OAuth access token"
	}
	// This fails, harmlessly, when there is no identity or when the auth
	// plugin's extractors are not in the context.
	if identity, err := auth.IdentityFromContext(ctx); err == nil && identity.Delegation != nil {
		return "delegated identity"
	}
	return ""
}

// requestLogger returns the request's logger, or a development logger when
// the handler is used outside the prefab server (as in tests).
func requestLogger(r *http.Request) logging.Logger {
	if logger := logging.FromContext(r.Context()); logger != nil {
		return logger
	}
	return logging.NewDevLogger()
}

// isRegisteredRedirectURI reports whether redirectURI is, character for
// character, one of the client's registered redirect URIs. There is no
// prefix, host-only, case-insensitive or normalised matching: each of those
// has been a source of redirect URI bypasses. An absent redirect_uri is not
// accepted either, even for a client with a single registered URI, so the
// code is always bound to an explicit URI that the token request must repeat.
func isRegisteredRedirectURI(client *Client, redirectURI string) bool {
	if redirectURI == "" || validateRedirectURI(redirectURI) != nil {
		return false
	}
	for _, allowed := range client.RedirectURIs {
		if allowed == redirectURI {
			return true
		}
	}
	return false
}

// validatePKCE checks the PKCE parameters of an authorization request and
// normalises an omitted method to "plain" where that is permitted.
//
// With enforcement on (the default) public clients must send a challenge, and
// any challenge, from any client, must use S256. The plain method is refused,
// including when the method is omitted (which RFC 7636 defines as plain):
// with plain the challenge is the verifier, so anyone who sees the
// authorization request can redeem the code.
func (p *OAuthPlugin) validatePKCE(client *Client, params *authorizeParams) error {
	enforce := p.shouldEnforcePKCE()

	if params.CodeChallenge == "" {
		if params.CodeChallengeMethod != "" {
			return ErrPKCERequired
		}
		if client.Public && enforce {
			return ErrPKCERequired
		}
		return nil
	}

	if !isValidCodeChallenge(params.CodeChallenge) {
		return ErrPKCEInvalidChallenge
	}
	switch params.CodeChallengeMethod {
	case pkceMethodS256:
		return nil
	case "", pkceMethodPlain:
		if enforce {
			return ErrPKCEMethodRequired
		}
		params.CodeChallengeMethod = pkceMethodPlain
		return nil
	default:
		return ErrPKCEMethodRequired
	}
}

// isValidCodeChallenge checks the RFC 7636 §4.2 syntax: 43 to 128 characters
// from the unreserved set.
func isValidCodeChallenge(cc string) bool {
	if len(cc) < 43 || len(cc) > 128 {
		return false
	}
	for _, c := range cc {
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case strings.ContainsRune("-._~", c):
		default:
			return false
		}
	}
	return true
}

// redirectToClient sends the user agent to the request's redirect URI, which
// the caller has already matched against the client's registered URIs, with
// the given parameters and the request's state added to its query.
func redirectToClient(w http.ResponseWriter, r *http.Request, params authorizeParams, data url.Values) {
	if params.State != "" {
		data.Set("state", params.State)
	}

	// 303 after the consent POST so the user agent switches to GET; 302 for
	// the direct (GET) path, as before.
	status := http.StatusFound
	if r.Method == http.MethodPost {
		status = http.StatusSeeOther
	}
	w.Header().Set("Location", appendQuery(params.RedirectURI, data))
	w.WriteHeader(status)
}

// appendQuery adds parameters to a redirect URI by appending to it as text.
//
// The registered URI is the client's: it is sent back byte for byte, with its
// query exactly as registered (RFC 6749 section 3.1.2 requires the query to
// be retained). Parsing and re-encoding it would rewrite it, and Go's query
// parser silently drops pairs it does not like, such as "a=1;b=2".
// validateRedirectURI guarantees there is no fragment to append into and that
// none of the added parameters is already present.
func appendQuery(uri string, data url.Values) string {
	sep := "?"
	switch {
	case strings.HasSuffix(uri, "?"), strings.HasSuffix(uri, "&"):
		sep = ""
	case strings.Contains(uri, "?"):
		sep = "&"
	}
	return uri + sep + data.Encode()
}
