package oauth

import (
	"context"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/dpup/prefab"
	"github.com/dpup/prefab/errors"
	"github.com/dpup/prefab/plugins/auth"
	"github.com/go-oauth2/oauth2/v4"
	"github.com/go-oauth2/oauth2/v4/manage"
	"github.com/go-oauth2/oauth2/v4/server"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
)

var (
	// ErrOAuthRequired indicates an endpoint requires OAuth bearer-token
	// authentication, but the request was not authenticated via an OAuth token
	// (e.g. it used a first-party session cookie instead).
	ErrOAuthRequired = errors.NewC("oauth: bearer token required", codes.Unauthenticated)

	// ErrMissingScope indicates the request's OAuth token does not carry a
	// required scope.
	ErrMissingScope = errors.NewC("oauth: missing required scope", codes.PermissionDenied)
)

// OAuthPlugin provides OAuth2 authorization server functionality using go-oauth2.
type OAuthPlugin struct {
	manager     *manage.Manager
	server      *server.Server
	clientStore *clientStoreAdapter
	tokenStore  *tokenStoreAdapter

	accessTokenExpiry  time.Duration
	refreshTokenExpiry time.Duration
	authCodeExpiry     time.Duration
	issuer             string
	enforcePKCE        *bool // nil means use config, non-nil means use this value

	staticClients   []Client
	userClientStore ClientStore
	userTokenStore  TokenStore

	// usingMemoryTokenStore is true when no token store was supplied and the
	// default in-memory store is in use. Tracked so Init can warn operators.
	usingMemoryTokenStore bool
	userAuthHandler       server.UserAuthorizationHandler
}

// Builder provides a fluent interface for configuring the OAuth plugin.
type Builder struct {
	plugin *OAuthPlugin
}

// NewBuilder creates a new OAuth plugin builder with sensible defaults.
func NewBuilder() *Builder {
	return &Builder{
		plugin: &OAuthPlugin{
			accessTokenExpiry:  time.Hour,
			refreshTokenExpiry: 14 * 24 * time.Hour, // 2 weeks
			authCodeExpiry:     10 * time.Minute,
			staticClients:      []Client{},
		},
	}
}

// WithClient adds a static OAuth client. Panics if the client configuration is
// invalid (e.g., confidential client with empty secret, redirect URI
// containing control characters). Misconfigured static clients are programmer
// errors that should fail loudly at startup rather than at first request.
func (b *Builder) WithClient(client Client) *Builder {
	if err := client.Validate(); err != nil {
		panic("oauth: invalid static client: " + err.Error())
	}
	if client.CreatedAt.IsZero() {
		client.CreatedAt = time.Now()
	}
	b.plugin.staticClients = append(b.plugin.staticClients, client)
	return b
}

// WithAccessTokenExpiry sets the access token expiration duration.
func (b *Builder) WithAccessTokenExpiry(d time.Duration) *Builder {
	b.plugin.accessTokenExpiry = d
	return b
}

// WithRefreshTokenExpiry sets the refresh token expiration duration.
func (b *Builder) WithRefreshTokenExpiry(d time.Duration) *Builder {
	b.plugin.refreshTokenExpiry = d
	return b
}

// WithAuthCodeExpiry sets the authorization code expiration duration.
func (b *Builder) WithAuthCodeExpiry(d time.Duration) *Builder {
	b.plugin.authCodeExpiry = d
	return b
}

// WithIssuer sets the token issuer.
func (b *Builder) WithIssuer(issuer string) *Builder {
	b.plugin.issuer = issuer
	return b
}

// WithClientStore sets a custom client store for persistent/dynamic client management.
// Use this when you need to store clients in a database or allow users to create clients.
func (b *Builder) WithClientStore(store ClientStore) *Builder {
	b.plugin.userClientStore = store
	return b
}

// WithTokenStore sets a custom token store for persistent token storage.
// Use this when you need to persist tokens across server restarts or in a distributed environment.
func (b *Builder) WithTokenStore(store TokenStore) *Builder {
	b.plugin.userTokenStore = store
	return b
}

// WithEnforcePKCE sets whether PKCE is required for public clients.
// When true, public clients must provide a code_challenge in authorization requests.
// If not set, the value is read from config key "oauth.enforcePkce".
func (b *Builder) WithEnforcePKCE(enforce bool) *Builder {
	b.plugin.enforcePKCE = &enforce
	return b
}

// WithUserAuthorizationHandler overrides how the /oauth/authorize endpoint
// resolves the authenticated user. The default uses auth.IdentityFromContext
// and conflates authentication with consent: any authenticated user's request
// is treated as an approval, which is only safe when every registered client
// is first-party.
//
// For multi-tenant or third-party setups, provide a handler that enforces an
// explicit consent step. The handler receives the raw request and can:
//
//   - Write a redirect to a consent page and return ("", nil) to suppress
//     code issuance for this request while keeping the response valid.
//   - Verify a consent token (e.g., via prefab.VerifyCSRFToken) and return
//     the user's subject on approval.
//   - Return an error to produce an OAuth error redirect to the client.
func (b *Builder) WithUserAuthorizationHandler(h server.UserAuthorizationHandler) *Builder {
	b.plugin.userAuthHandler = h
	return b
}

// Build returns the configured OAuth plugin.
func (b *Builder) Build() *OAuthPlugin {
	p := b.plugin

	clientStore, tokenStore := p.resolveStores()
	p.clientStore = newClientStoreAdapter(clientStore)
	p.tokenStore = newTokenStoreAdapter(tokenStore)
	p.registerStaticClients(clientStore)

	p.manager = p.buildManager()
	p.server = p.buildServer()

	return p
}

// resolveStores returns the user-supplied stores or fresh in-memory defaults.
func (p *OAuthPlugin) resolveStores() (ClientStore, TokenStore) {
	clientStore := p.userClientStore
	if clientStore == nil {
		clientStore = newMemoryClientStore()
	}
	tokenStore := p.userTokenStore
	if tokenStore == nil {
		tokenStore = NewMemoryTokenStore()
		p.usingMemoryTokenStore = true
	}
	return clientStore, tokenStore
}

// registerStaticClients inserts each statically-declared client. On a fresh
// store CreateClient succeeds; on a persistent store the client may already
// exist, so we fall back to Update. Both paths validate the client config.
// Panics if neither succeeds — static client misconfiguration is a bug.
func (p *OAuthPlugin) registerStaticClients(store ClientStore) {
	for i := range p.staticClients {
		client := p.staticClients[i]
		if err := store.CreateClient(context.Background(), &client); err != nil {
			if updateErr := store.UpdateClient(context.Background(), &client); updateErr != nil {
				panic("oauth: failed to register static client " + client.ID + ": " + updateErr.Error())
			}
		}
	}
}

// buildManager creates the go-oauth2 manager with token lifetimes and storage.
func (p *OAuthPlugin) buildManager() *manage.Manager {
	m := manage.NewDefaultManager()
	m.SetAuthorizeCodeTokenCfg(&manage.Config{
		AccessTokenExp:    p.accessTokenExpiry,
		RefreshTokenExp:   p.refreshTokenExpiry,
		IsGenerateRefresh: true,
	})
	m.SetRefreshTokenCfg(&manage.RefreshingConfig{
		AccessTokenExp:     p.accessTokenExpiry,
		RefreshTokenExp:    p.refreshTokenExpiry,
		IsGenerateRefresh:  true,
		IsRemoveAccess:     true,
		IsRemoveRefreshing: true,
	})
	m.SetClientTokenCfg(&manage.Config{
		AccessTokenExp: p.accessTokenExpiry,
	})
	m.SetAuthorizeCodeExp(p.authCodeExpiry)
	m.MapClientStorage(p.clientStore)
	m.MapTokenStorage(p.tokenStore)

	// Custom redirect URI validation — baseURI holds all registered redirect
	// URIs joined by newline (see clientAdapter.GetDomain). Redirect URIs
	// containing control characters are rejected at registration so the
	// newline separator is unambiguous.
	m.SetValidateURIHandler(func(baseURI, redirectURI string) error {
		for _, allowed := range strings.Split(baseURI, "\n") {
			if allowed == redirectURI {
				return nil
			}
		}
		return ErrAccessDenied
	})

	return m
}

// buildServer creates the go-oauth2 server and installs the plugin's grant,
// scope, and user-authorization handlers.
func (p *OAuthPlugin) buildServer() *server.Server {
	srv := server.NewDefaultServer(p.manager)
	srv.SetAllowGetAccessRequest(false)
	srv.SetAllowedGrantType(oauth2.AuthorizationCode, oauth2.Refreshing, oauth2.ClientCredentials)
	srv.SetAllowedResponseType(oauth2.Code)

	// Accept client credentials via either Basic auth or form-encoded fields.
	srv.SetClientInfoHandler(func(r *http.Request) (string, string, error) {
		if clientID, clientSecret, ok := r.BasicAuth(); ok {
			return clientID, clientSecret, nil
		}
		return r.FormValue("client_id"), r.FormValue("client_secret"), nil
	})

	// Enforce the client's scope allowlist on every grant that accepts a scope.
	srv.SetAuthorizeScopeHandler(func(w http.ResponseWriter, r *http.Request) (string, error) {
		return p.validateScopes(r.Context(), r.FormValue("client_id"), r.FormValue("scope"))
	})
	// We return (false, nil) on invalid scope so go-oauth2 emits its standard
	// invalid_scope response rather than surfacing an internal error.
	srv.SetClientScopeHandler(func(tgr *oauth2.TokenGenerateRequest) (bool, error) {
		if _, err := p.validateScopes(tgr.Request.Context(), tgr.ClientID, tgr.Scope); err != nil {
			return false, nil //nolint:nilerr // rejection is signalled via allowed=false
		}
		return true, nil
	})
	// On refresh, the new scope must be a subset of the original grant —
	// prevents scope escalation via refresh_token.
	srv.SetRefreshingScopeHandler(func(tgr *oauth2.TokenGenerateRequest, oldScope string) (bool, error) {
		if tgr.Scope == "" {
			return true, nil
		}
		return isScopeSubset(tgr.Scope, oldScope), nil
	})

	// The default UserAuthorizationHandler treats authentication as consent;
	// integrators override this via WithUserAuthorizationHandler.
	if p.userAuthHandler != nil {
		srv.SetUserAuthorizationHandler(p.userAuthHandler)
	} else {
		srv.SetUserAuthorizationHandler(defaultUserAuthorizationHandler)
	}

	return srv
}

// defaultUserAuthorizationHandler resolves the authenticated user's subject
// directly from the auth context, treating authentication as consent. This is
// only safe when every registered client is first-party.
func defaultUserAuthorizationHandler(w http.ResponseWriter, r *http.Request) (string, error) {
	identity, err := auth.IdentityFromContext(r.Context())
	if err != nil {
		return "", err
	}
	return identity.Subject, nil
}

// isScopeSubset returns true if every scope in requested is present in granted.
// Scopes are space-separated per RFC 6749 §3.3.
func isScopeSubset(requested, granted string) bool {
	allowed := make(map[string]bool)
	for _, s := range strings.Fields(granted) {
		allowed[s] = true
	}
	for _, s := range strings.Fields(requested) {
		if !allowed[s] {
			return false
		}
	}
	return true
}

// Name returns the plugin name.
func (p *OAuthPlugin) Name() string {
	return PluginName
}

// Deps returns the plugin dependencies.
func (p *OAuthPlugin) Deps() []string {
	return []string{auth.PluginName}
}

// Init initializes the OAuth plugin.
func (p *OAuthPlugin) Init(ctx context.Context, r *prefab.Registry) error {
	// Get auth plugin to register identity extractor
	authPlugin, ok := r.Get(auth.PluginName).(*auth.AuthPlugin)
	if !ok {
		return errors.New("failed to get auth plugin")
	}

	// Register OAuth token identity extractor at the front of the chain.
	// The extractor defers JWT-shaped bearers to identityFromAuthHeader but
	// hard-fails on invalid opaque bearers so that a malformed or revoked
	// OAuth token cannot silently fall back to cookie-based authentication.
	authPlugin.PrependIdentityExtractor(p.extractIdentityFromOAuthToken)

	// An OAuth access token is scoped to a client; it must never be exchanged
	// for an unrestricted identity token via AssumeIdentity.
	authPlugin.AddDelegationGuard(func(ctx context.Context) error {
		if _, err := p.extractIdentityFromOAuthToken(ctx); !errors.Is(err, auth.ErrNotFound) {
			return errors.NewC("oauth: access tokens cannot be used to assume identities", codes.PermissionDenied)
		}
		return nil
	})

	if p.usingMemoryTokenStore {
		log.Println("⚠️  WARNING: OAuth token store is in-memory. Tokens are lost " +
			"on restart and are not shared across instances. Configure a persistent " +
			"TokenStore via oauth.WithTokenStore for production.")
	}

	// Set issuer from config if not set. The global "address" key (not
	// "server.address") is the canonical external URL for the service.
	if p.issuer == "" {
		p.issuer = prefab.Config.String("oauth.issuer")
		if p.issuer == "" {
			p.issuer = prefab.Config.String("address")
		}
	}

	return nil
}

// shouldEnforcePKCE returns whether PKCE should be enforced for public clients.
func (p *OAuthPlugin) shouldEnforcePKCE() bool {
	if p.enforcePKCE != nil {
		return *p.enforcePKCE
	}
	return prefab.Config.Bool("oauth.enforcePkce")
}

// ServerOptions returns the server options for the OAuth plugin.
func (p *OAuthPlugin) ServerOptions() []prefab.ServerOption {
	return []prefab.ServerOption{
		prefab.WithHTTPHandler("/oauth/authorize", p.authorizeHandler()),
		prefab.WithHTTPHandler("/oauth/token", p.tokenHandler()),
		prefab.WithHTTPHandler("/oauth/revoke", p.revokeHandler()),
		prefab.WithHTTPHandler("/oauth/introspect", p.introspectHandler()),
		prefab.WithHTTPHandler("/.well-known/oauth-authorization-server", p.metadataHandler()),
		prefab.WithRequestConfig(p.injectOAuthContext),
	}
}

// GetClientStore returns the client store for external management.
func (p *OAuthPlugin) GetClientStore() ClientStore {
	return p.clientStore.store
}

// GetTokenStore returns the token store for external management.
func (p *OAuthPlugin) GetTokenStore() TokenStore {
	return p.tokenStore.store
}

// AddClient adds a client dynamically at runtime. Returns an error if the
// client configuration is invalid or if the store rejects the registration.
func (p *OAuthPlugin) AddClient(client Client) error {
	return p.clientStore.store.CreateClient(context.Background(), &client)
}

// validateScopes validates that the requested scopes are allowed for the client.
// Returns the validated scope string or an error if any scope is not allowed.
func (p *OAuthPlugin) validateScopes(ctx context.Context, clientID, requestedScope string) (string, error) {
	if requestedScope == "" {
		return "", nil
	}

	client, err := p.clientStore.store.GetClient(ctx, clientID)
	if err != nil {
		return "", err
	}

	// If client has no scope restrictions, allow all requested scopes
	if len(client.Scopes) == 0 {
		return requestedScope, nil
	}

	// Build set of allowed scopes for O(1) lookup
	allowedScopes := make(map[string]bool)
	for _, s := range client.Scopes {
		allowedScopes[s] = true
	}

	// Validate each requested scope
	requested := strings.Fields(requestedScope)
	var validated []string
	for _, s := range requested {
		if !allowedScopes[s] {
			return "", ErrInvalidScope
		}
		validated = append(validated, s)
	}

	return strings.Join(validated, " "), nil
}

// injectOAuthContext injects OAuth-specific values into the request context.
func (p *OAuthPlugin) injectOAuthContext(ctx context.Context) context.Context {
	md, _ := metadata.FromIncomingContext(ctx)
	tokenString := extractBearerToken(md)
	if tokenString == "" {
		return ctx
	}

	// Get token info from store
	ti, err := p.tokenStore.GetByAccess(ctx, tokenString)
	if err != nil || ti == nil {
		return ctx
	}

	// Reject expired tokens. Without this check, scopes/client_id from an
	// expired token would still be injected into the context, allowing
	// HasScope-based authorization to succeed after the identity-layer check
	// (which does verify expiry) has failed.
	if ti.GetAccessCreateAt().Add(ti.GetAccessExpiresIn()).Before(time.Now()) {
		return ctx
	}

	// Inject OAuth-specific values
	scope := ti.GetScope()
	scopes := strings.Fields(scope)
	ctx = WithOAuthScopes(ctx, scopes)
	ctx = WithOAuthClientID(ctx, ti.GetClientID())

	return ctx
}

// extractIdentityFromOAuthToken extracts identity from an OAuth access token.
//
// The extractor has three outcomes:
//
//   - No bearer in the request → auth.ErrNotFound (fall through to the next
//     extractor in the chain).
//   - Bearer that looks like a JWT (three dot-separated parts) → auth.ErrNotFound
//     (defer to identityFromAuthHeader, which parses JWTs authoritatively).
//   - Bearer that is opaque (not JWT-shaped) → looked up in the token store.
//     On success, the identity is returned. On failure (unknown or expired
//     token) the extractor returns auth.ErrInvalidToken, a hard error that
//     stops the chain — without this, a stolen-then-revoked bearer would
//     silently fall back to the user's session cookie.
func (p *OAuthPlugin) extractIdentityFromOAuthToken(ctx context.Context) (auth.Identity, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	tokenString := extractBearerToken(md)
	if tokenString == "" {
		return auth.Identity{}, errors.Mark(auth.ErrNotFound, 0)
	}

	// JWT-shaped tokens belong to identityFromAuthHeader; let the chain
	// continue rather than treating an opaque-token lookup miss as definitive.
	if strings.Count(tokenString, ".") == 2 {
		return auth.Identity{}, errors.Mark(auth.ErrNotFound, 0)
	}

	// Opaque bearer — it must resolve here or the request is unauthorized.
	ti, err := p.tokenStore.GetByAccess(ctx, tokenString)
	if err != nil || ti == nil {
		return auth.Identity{}, errors.Mark(auth.ErrInvalidToken, 0)
	}
	if ti.GetAccessCreateAt().Add(ti.GetAccessExpiresIn()).Before(time.Now()) {
		return auth.Identity{}, errors.Mark(auth.ErrInvalidToken, 0)
	}

	accessToken := ti.GetAccess()
	sessionID := accessToken
	if len(accessToken) > 16 {
		sessionID = accessToken[:16]
	}

	return auth.Identity{
		SessionID: sessionID,
		Subject:   ti.GetUserID(),
		Provider:  "oauth:" + ti.GetClientID(),
		AuthTime:  ti.GetAccessCreateAt(),
	}, nil
}

// extractBearerToken extracts a bearer token from metadata. Only the Bearer
// scheme (RFC 6750 §2.1) is recognized; other Authorization schemes return ""
// so we don't spuriously look up non-OAuth credentials in the token store.
func extractBearerToken(md metadata.MD) string {
	authHeader, ok := md["authorization"]
	if !ok || len(authHeader) == 0 || authHeader[0] == "" {
		return ""
	}

	parts := strings.SplitN(authHeader[0], " ", 2)
	if len(parts) == 2 && strings.EqualFold(parts[0], "bearer") {
		return parts[1]
	}
	return ""
}

// Context keys for OAuth-specific values.
type oauthScopesKey struct{}
type oauthClientIDKey struct{}

// WithOAuthScopes adds OAuth scopes to the context.
func WithOAuthScopes(ctx context.Context, scopes []string) context.Context {
	return context.WithValue(ctx, oauthScopesKey{}, scopes)
}

// OAuthScopesFromContext retrieves OAuth scopes from the context.
func OAuthScopesFromContext(ctx context.Context) []string {
	if scopes, ok := ctx.Value(oauthScopesKey{}).([]string); ok {
		return scopes
	}
	return nil
}

// WithOAuthClientID adds the OAuth client ID to the context.
func WithOAuthClientID(ctx context.Context, clientID string) context.Context {
	return context.WithValue(ctx, oauthClientIDKey{}, clientID)
}

// OAuthClientIDFromContext retrieves the OAuth client ID from the context.
func OAuthClientIDFromContext(ctx context.Context) string {
	if clientID, ok := ctx.Value(oauthClientIDKey{}).(string); ok {
		return clientID
	}
	return ""
}

// HasScope checks if the current context has the specified OAuth scope.
func HasScope(ctx context.Context, scope string) bool {
	scopes := OAuthScopesFromContext(ctx)
	for _, s := range scopes {
		if s == scope {
			return true
		}
	}
	return false
}

// HasAnyScope checks if the current context has any of the specified scopes.
func HasAnyScope(ctx context.Context, scopes ...string) bool {
	for _, scope := range scopes {
		if HasScope(ctx, scope) {
			return true
		}
	}
	return false
}

// HasAllScopes checks if the current context has all of the specified scopes.
func HasAllScopes(ctx context.Context, scopes ...string) bool {
	for _, scope := range scopes {
		if !HasScope(ctx, scope) {
			return false
		}
	}
	return true
}

// IsOAuthRequest returns true if the current request is authenticated via OAuth.
func IsOAuthRequest(ctx context.Context) bool {
	return OAuthClientIDFromContext(ctx) != ""
}

// RequireOAuth returns ErrOAuthRequired unless the request was authenticated via
// an OAuth bearer token. Use it to ensure an endpoint is reachable only by OAuth
// clients and not by first-party session cookies.
func RequireOAuth(ctx context.Context) error {
	if !IsOAuthRequest(ctx) {
		return errors.Mark(ErrOAuthRequired, 0)
	}
	return nil
}

// RequireScope returns an error unless the request was authenticated via an
// OAuth bearer token AND that token carries the given scope.
//
// Unlike a bare HasScope check, RequireScope fails closed for first-party
// cookie sessions (which carry no scopes), so it is the correct guard for
// endpoints where an OAuth scope is the authorization boundary. Use the plain
// HasScope/IsOAuthRequest helpers instead when scopes are only meant to
// constrain delegated third-party access and cookie users should retain full
// access.
func RequireScope(ctx context.Context, scope string) error {
	if err := RequireOAuth(ctx); err != nil {
		return err
	}
	if !HasScope(ctx, scope) {
		return errors.Mark(ErrMissingScope, 0).Append(scope).
			WithUserPresentableMessage("oauth: missing required scope: %s", scope)
	}
	return nil
}

// RequireAnyScope returns an error unless the request was authenticated via an
// OAuth bearer token carrying at least one of the given scopes. See RequireScope
// for the fail-closed semantics.
func RequireAnyScope(ctx context.Context, scopes ...string) error {
	if err := RequireOAuth(ctx); err != nil {
		return err
	}
	if !HasAnyScope(ctx, scopes...) {
		return errors.Mark(ErrMissingScope, 0).Append(strings.Join(scopes, " ")).
			WithUserPresentableMessage("oauth: missing required scope: %s", strings.Join(scopes, " "))
	}
	return nil
}

// ParseScopes parses a space-separated scope string into a slice.
func ParseScopes(scopeStr string) []string {
	if scopeStr == "" {
		return nil
	}
	return strings.Fields(scopeStr)
}

// FormatScopes formats a slice of scopes into a space-separated string.
func FormatScopes(scopes []string) string {
	return strings.Join(scopes, " ")
}
