package oauth

import (
	"context"
	"encoding/json"
	stderrors "errors"
	"net/http"
	"net/url"
	"time"

	"github.com/dpup/prefab/errors"
	"github.com/dpup/prefab/logging"
	"github.com/dpup/prefab/plugins/auth"
	"google.golang.org/grpc/codes"
)

// Form field and token_type_hint values used by the OAuth endpoints.
const (
	grantTypeRefreshToken     = "refresh_token"
	tokenTypeHintRefreshToken = "refresh_token"
	tokenTypeHintAccessToken  = "access_token"
)

// tokenHandler handles the OAuth2 token endpoint.
func (p *OAuthPlugin) tokenHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		logger := logging.FromContext(ctx)
		if logger == nil {
			logger = logging.NewDevLogger()
		}

		// Pre-authenticate the client on the refresh_token grant. go-oauth2's
		// RefreshAccessToken does not verify request credentials against the
		// token's owner — without this check, anyone who possesses a refresh
		// token can exchange it for a new access token, bypassing client
		// authentication entirely. ParseForm errors are intentionally ignored:
		// partial parses still populate r.Form with the values we need, and
		// gating on err==nil would let a malformed field like `x=%ZZ` skip
		// the entire auth check.
		if !limitRequestForm(w, r) {
			return
		}
		// One scope parameter at most (RFC 6749 section 3.1): with two, the
		// copy that is checked and the copy that is granted could differ.
		if len(r.Form["scope"]) > 1 {
			writeOAuthError(w, http.StatusBadRequest, "invalid_request", "The scope parameter is repeated")
			return
		}
		// Refused by length before anything looks inside it, and before the
		// client is authenticated. See MaxScopeLength.
		if len(r.FormValue("scope")) > MaxScopeLength {
			writeOAuthError(w, http.StatusBadRequest, "invalid_scope", "The scope parameter is too long")
			return
		}
		if r.FormValue("grant_type") == grantTypeRefreshToken {
			if err := p.authenticateRefreshGrant(r); err != nil {
				switch {
				case errors.Is(err, errRefreshGrantBlocked):
					logger.Warn("refresh token refused: the grant's session is blocked")
					writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "The refresh token has been revoked")
				case errors.Is(err, errTokenStoreUnavailable):
					logger.Error("refresh token refused: token store lookup failed", "error", err)
					writeOAuthError(w, http.StatusServiceUnavailable, "temporarily_unavailable",
						"The authorization server could not verify the refresh token")
				case errors.Is(err, ErrInvalidScope):
					// Logged with the client and the reason by authenticateRefreshGrant.
					writeOAuthError(w, http.StatusBadRequest, "invalid_scope",
						"The requested scope is invalid, or exceeds what the client may be granted")
				case errors.Is(err, errBlocklistUnavailable):
					logger.Error("refresh token refused: blocklist check failed", "error", err)
					writeOAuthError(w, http.StatusServiceUnavailable, "temporarily_unavailable",
						"The authorization server could not verify the refresh token")
				default:
					logger.Warn("refresh token client authentication failed", "error", err)
					writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "Client authentication failed")
				}
				return
			}
		}

		err := p.server.HandleTokenRequest(w, r)
		if err != nil {
			logger.Error("token error", "error", err)
			writeOAuthError(w, http.StatusBadRequest, "invalid_request", "The token request is invalid")
		}
	})
}

// errRefreshGrantBlocked and errBlocklistUnavailable are the two ways the
// blocklist check on a refresh grant fails; see authenticateRefreshGrant.
var (
	errRefreshGrantBlocked  = errors.NewC("oauth: the grant's session is blocked", codes.InvalidArgument)
	errBlocklistUnavailable = errors.NewC("oauth: blocklist check failed", codes.Unavailable)
)

// authenticateRefreshGrant verifies that the request is authenticated as the
// same client that owns the supplied refresh token, that the grant has not
// been blocked, and that the scope of the new token is one the grant and the
// client both still allow (see refreshScope; failure is ErrInvalidScope).
//
// A grant is blocked when the session of its current access token is on the
// auth plugin's blocklist (see SessionIDForTokenDigest). Without this check
// blocking an access token would be undone by its own refresh token, which
// mints a new access token with a new session. A blocked grant is removed
// from the store. If the blocklist cannot be consulted the refresh is
// refused and the grant is left in place: failing open would let a revoked
// grant continue.
func (p *OAuthPlugin) authenticateRefreshGrant(r *http.Request) error {
	refresh := r.FormValue("refresh_token")
	if refresh == "" {
		return ErrInvalidGrant
	}

	info, key, err := p.tokenStore.lookup(r.Context(), kindRefresh, refresh)
	if err != nil {
		if errors.Is(err, errTokenStoreUnavailable) {
			return err
		}
		return ErrInvalidGrant
	}

	client, err := p.authenticateClient(r)
	if err != nil {
		return err
	}

	if client.ID != info.ClientID {
		return ErrInvalidClient
	}

	if info.Access != "" {
		blocked, err := auth.IsBlocked(r.Context(), SessionIDForTokenDigest(info.Access))
		if err != nil {
			return errors.Wrap(errBlocklistUnavailable, 0).Append(err.Error())
		}
		if blocked {
			_ = p.tokenStore.store.RemoveByRefresh(r.Context(), key)
			_ = p.tokenStore.store.RemoveByAccess(r.Context(), info.Access)
			return errors.Mark(errRefreshGrantBlocked, 0)
		}
	}

	// The scope of the new token is the grant's scope, cut down to what the
	// client may be granted today and to what the request asks for. It is
	// written back into the request so that go-oauth2 issues, and stores,
	// exactly that: left alone, go-oauth2 treats a refresh that names no
	// scope as "keep the grant's scope", which would carry forward scopes
	// the client has since lost. An empty result is only possible for a
	// grant that had no scope to begin with.
	res, err := p.refreshScope(client, info.Scope, r.FormValue("scope"))
	p.logRefreshScope(r.Context(), client.ID, res, err)
	if err != nil {
		return err
	}
	setFormScope(r, res.scope)
	return nil
}

// setFormScope replaces the request's scope parameter.
func setFormScope(r *http.Request, scope string) {
	for _, form := range []url.Values{r.Form, r.PostForm} {
		if form == nil {
			continue
		}
		if scope == "" {
			form.Del("scope")
		} else {
			form.Set("scope", scope)
		}
	}
}

// maxRequestFormBytes bounds the body of a request to the token,
// authorization, revocation and introspection endpoints. Their parameters
// are a handful of short strings; the limit keeps any one of them from
// being megabytes, whatever is later done with it.
const maxRequestFormBytes = 64 << 10

// limitRequestForm caps the request body at maxRequestFormBytes and parses
// the form. It returns false, having answered 413, when the body is larger.
// Other parse errors are left to the caller's own checks: a partial parse
// still populates r.Form, and the handlers validate what they read from it.
func limitRequestForm(w http.ResponseWriter, r *http.Request) bool {
	if r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, maxRequestFormBytes)
	}
	// ParseForm reads a urlencoded body; ParseMultipartForm reads a
	// multipart one, and is what FormValue would otherwise call later.
	// Parsing both here, under the limit, means nothing reads more. (They
	// are checked separately because ParseMultipartForm reports "not
	// multipart" in place of an error from ParseForm.)
	var tooLarge *http.MaxBytesError
	for _, parse := range []func() error{r.ParseForm, func() error { return r.ParseMultipartForm(maxRequestFormBytes) }} {
		if err := parse(); stderrors.As(err, &tooLarge) {
			writeOAuthError(w, http.StatusRequestEntityTooLarge, "invalid_request", "The request body is too large")
			return false
		}
	}
	return true
}

// writeOAuthError writes a standard OAuth2 error response.
func writeOAuthError(w http.ResponseWriter, status int, errorCode, description string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(map[string]string{
		"error":             errorCode,
		"error_description": description,
	}); err != nil {
		// Logging would require context; error is already written to response
		_ = err
	}
}

// metadataHandler returns OAuth2 authorization server metadata.
//
// Every URL in the document is built from the issuer resolved at startup
// (WithIssuer, then oauth.issuer, then address; see resolveIssuer). Nothing is
// taken from the request: Host, X-Forwarded-Host and X-Forwarded-Proto are
// attacker-controlled unless a proxy overwrites them, and a client that
// trusted a poisoned document would send its codes and credentials to the
// attacker's endpoints.
func (p *OAuthPlugin) metadataHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		issuer := p.issuer
		if issuer == "" {
			// Only reachable if the plugin is served without Init having run.
			writeOAuthError(w, http.StatusInternalServerError, "server_error", "The issuer is not configured")
			return
		}

		// Advertise only S256 when PKCE is enforced — the plain method
		// offers no protection against authorization-code interception.
		pkceMethods := []string{"S256"}
		if !p.shouldEnforcePKCE() {
			pkceMethods = []string{"plain", "S256"}
		}

		metadata := map[string]interface{}{
			"issuer":                                        issuer,
			"authorization_endpoint":                        issuer + "/oauth/authorize",
			"token_endpoint":                                issuer + "/oauth/token",
			"revocation_endpoint":                           issuer + "/oauth/revoke",
			"introspection_endpoint":                        issuer + "/oauth/introspect",
			"response_types_supported":                      []string{"code"},
			"grant_types_supported":                         []string{"authorization_code", "refresh_token", "client_credentials"},
			"token_endpoint_auth_methods_supported":         []string{"client_secret_basic", "client_secret_post"},
			"revocation_endpoint_auth_methods_supported":    []string{"client_secret_basic", "client_secret_post"},
			"introspection_endpoint_auth_methods_supported": []string{"client_secret_basic", "client_secret_post"},
			"code_challenge_methods_supported":              pkceMethods,
		}

		if p.definedScopes != nil {
			metadata["scopes_supported"] = p.definedScopes
		}

		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(metadata); err != nil {
			http.Error(w, "failed to encode metadata", http.StatusInternalServerError)
		}
	})
}

// revokeHandler handles token revocation requests per RFC 7009.
// Clients can only revoke tokens that were issued to them.
func (p *OAuthPlugin) revokeHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		logger := logging.FromContext(ctx)
		if logger == nil {
			logger = logging.NewDevLogger()
		}

		if r.Method != http.MethodPost {
			writeOAuthError(w, http.StatusMethodNotAllowed, "invalid_request", "Method not allowed")
			return
		}

		if !limitRequestForm(w, r) {
			return
		}

		// Authenticate the client
		client, err := p.authenticateClient(r)
		if err != nil {
			writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "Client authentication failed")
			return
		}

		token := r.FormValue("token")
		if token == "" {
			writeOAuthError(w, http.StatusBadRequest, "invalid_request", "Missing token parameter")
			return
		}

		tokenTypeHint := r.FormValue("token_type_hint")

		// Try to find and revoke the token, verifying ownership
		revoked := p.revokeTokenWithOwnershipCheck(ctx, token, tokenTypeHint, client.ID)

		if revoked {
			logger.Info("token revoked", "client_id", client.ID)
		}

		// RFC 7009: Always return 200 OK, even if token was not found
		w.WriteHeader(http.StatusOK)
	})
}

// revokeTokenWithOwnershipCheck attempts to revoke a token after verifying
// it belongs to the requesting client. Returns true if a token was revoked.
func (p *OAuthPlugin) revokeTokenWithOwnershipCheck(ctx context.Context, token, tokenTypeHint, clientID string) bool {
	switch tokenTypeHint {
	case tokenTypeHintRefreshToken:
		return p.tryRevokeRefreshToken(ctx, token, clientID)
	case tokenTypeHintAccessToken:
		return p.tryRevokeAccessToken(ctx, token, clientID)
	default:
		// No hint: try access token first, then refresh token
		if p.tryRevokeAccessToken(ctx, token, clientID) {
			return true
		}
		return p.tryRevokeRefreshToken(ctx, token, clientID)
	}
}

// tryRevokeAccessToken attempts to revoke an access token if it belongs to
// the client. Also removes the paired refresh token (RFC 7009 §2.1
// recommends revoking the full grant).
func (p *OAuthPlugin) tryRevokeAccessToken(ctx context.Context, token, clientID string) bool {
	return p.tryRevoke(ctx, kindAccess, token, clientID)
}

// tryRevokeRefreshToken attempts to revoke a refresh token if it belongs to
// the client. Per RFC 7009 §2.1, revoking a refresh token also invalidates
// the access tokens issued alongside it.
func (p *OAuthPlugin) tryRevokeRefreshToken(ctx context.Context, token, clientID string) bool {
	return p.tryRevoke(ctx, kindRefresh, token, clientID)
}

// tryRevoke removes the record found for the presented token and the record
// of its paired token. The presented token is located by digest; the pair is
// removed by the storage key held in the record, so the raw value of neither
// token reaches the store.
func (p *OAuthPlugin) tryRevoke(ctx context.Context, kind tokenKind, token, clientID string) bool {
	info, key, err := p.tokenStore.lookup(ctx, kind, token)
	if err != nil || info.ClientID != clientID {
		return false
	}
	if err := p.tokenStore.remover(kind)(ctx, key); err != nil {
		return false
	}
	if kind == kindAccess && info.Refresh != "" {
		_ = p.tokenStore.store.RemoveByRefresh(ctx, info.Refresh)
	}
	if kind == kindRefresh && info.Access != "" {
		_ = p.tokenStore.store.RemoveByAccess(ctx, info.Access)
	}
	return true
}

// introspectHandler handles token introspection requests per RFC 7662.
// Clients can only introspect tokens that were issued to them.
func (p *OAuthPlugin) introspectHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		logger := logging.FromContext(ctx)
		if logger == nil {
			logger = logging.NewDevLogger()
		}

		if r.Method != http.MethodPost {
			writeOAuthError(w, http.StatusMethodNotAllowed, "invalid_request", "Method not allowed")
			return
		}

		if !limitRequestForm(w, r) {
			return
		}

		// Authenticate the client
		client, err := p.authenticateClient(r)
		if err != nil {
			writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "Client authentication failed")
			return
		}

		token := r.FormValue("token")
		if token == "" {
			writeOAuthError(w, http.StatusBadRequest, "invalid_request", "Missing token parameter")
			return
		}

		tokenTypeHint := r.FormValue("token_type_hint")

		// Try to find the token
		tokenInfo, kind, found := p.findToken(ctx, token, tokenTypeHint)

		if !found {
			// Token not found - return inactive
			writeIntrospectionResponse(w, logger, map[string]interface{}{"active": false})
			return
		}

		// Verify token ownership - clients can only introspect their own tokens
		if tokenInfo.ClientID != client.ID {
			writeIntrospectionResponse(w, logger, map[string]interface{}{"active": false})
			return
		}

		// Check if token is expired
		expiresAt, isAccessToken := p.getTokenExpiry(tokenInfo, kind)

		if time.Now().After(expiresAt) {
			writeIntrospectionResponse(w, logger, map[string]interface{}{"active": false})
			return
		}

		// Build introspection response
		response := p.buildIntrospectionResponse(tokenInfo, expiresAt, isAccessToken)

		logger.Debug("token introspected", "client_id", client.ID, "active", true)
		writeIntrospectionResponse(w, logger, response)
	})
}

// findToken looks up a token by access or refresh token based on the hint,
// and reports which of the two it turned out to be.
func (p *OAuthPlugin) findToken(ctx context.Context, token, tokenTypeHint string) (TokenInfo, tokenKind, bool) {
	kinds := []tokenKind{kindAccess, kindRefresh} // no hint: access first
	switch tokenTypeHint {
	case tokenTypeHintRefreshToken:
		kinds = []tokenKind{kindRefresh}
	case tokenTypeHintAccessToken:
		kinds = []tokenKind{kindAccess}
	}
	for _, kind := range kinds {
		if info, _, err := p.tokenStore.lookup(ctx, kind, token); err == nil {
			return info, kind, true
		}
	}
	return TokenInfo{}, "", false
}

// getTokenExpiry returns the expiration time and whether it's an access token.
func (p *OAuthPlugin) getTokenExpiry(tokenInfo TokenInfo, kind tokenKind) (time.Time, bool) {
	if kind == kindAccess {
		return tokenInfo.AccessCreateAt.Add(tokenInfo.AccessExpiresIn), true
	}
	return tokenInfo.RefreshCreateAt.Add(tokenInfo.RefreshExpiresIn), false
}

// buildIntrospectionResponse builds the introspection response map.
func (p *OAuthPlugin) buildIntrospectionResponse(tokenInfo TokenInfo, expiresAt time.Time, isAccessToken bool) map[string]interface{} {
	response := map[string]interface{}{
		"active":    true,
		"client_id": tokenInfo.ClientID,
		"exp":       expiresAt.Unix(),
	}

	if tokenInfo.Scope != "" {
		response["scope"] = tokenInfo.Scope
	}

	if tokenInfo.UserID != "" {
		response["sub"] = tokenInfo.UserID
	}

	if isAccessToken {
		response["token_type"] = "Bearer"
		response["iat"] = tokenInfo.AccessCreateAt.Unix()
	} else {
		response["iat"] = tokenInfo.RefreshCreateAt.Unix()
	}

	if p.issuer != "" {
		response["iss"] = p.issuer
	}

	return response
}

// getClientCredentials extracts client credentials from the request.
// Supports both HTTP Basic authentication and form-encoded credentials.
func (p *OAuthPlugin) getClientCredentials(r *http.Request) (clientID, clientSecret string, err error) {
	// Try Basic auth first
	clientID, clientSecret, ok := r.BasicAuth()
	if ok && clientID != "" {
		return clientID, clientSecret, nil
	}

	// Fall back to form-encoded credentials
	if err := r.ParseForm(); err != nil {
		return "", "", err
	}

	clientID = r.FormValue("client_id")
	clientSecret = r.FormValue("client_secret")

	if clientID == "" {
		return "", "", ErrInvalidClient
	}

	return clientID, clientSecret, nil
}

// authenticateClient authenticates a client from request credentials.
// Uses constant-time comparison to prevent timing attacks on client secrets.
func (p *OAuthPlugin) authenticateClient(r *http.Request) (*Client, error) {
	clientID, clientSecret, err := p.getClientCredentials(r)
	if err != nil {
		return nil, ErrInvalidClient
	}

	client, err := p.clientStore.store.GetClient(r.Context(), clientID)
	if err != nil {
		return nil, ErrInvalidClient
	}

	// Public clients don't require secret validation
	if client.Public {
		return client, nil
	}

	// verifyClientSecret compares in constant time, understands hashed stored
	// secrets, and refuses a confidential client with an empty stored secret.
	if !verifyClientSecret(client.Secret, clientSecret) {
		return nil, ErrInvalidClient
	}

	return client, nil
}

// writeIntrospectionResponse writes a JSON introspection response.
func writeIntrospectionResponse(w http.ResponseWriter, logger logging.Logger, response map[string]interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if err := json.NewEncoder(w).Encode(response); err != nil {
		if logger != nil {
			logger.Error("failed to encode introspection response", "error", err)
		}
	}
}
