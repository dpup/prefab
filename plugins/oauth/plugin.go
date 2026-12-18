package oauth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dpup/prefab"
	"github.com/dpup/prefab/errors"
	"github.com/dpup/prefab/logging"
	"github.com/dpup/prefab/plugins/auth"
	"github.com/go-oauth2/oauth2/v4"
	oauth2errors "github.com/go-oauth2/oauth2/v4/errors"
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
	legacyRawLookup    *bool // nil means use config, non-nil means use this value

	// missingAuthContextLogged is set once logMissingAuthContext has logged.
	missingAuthContextLogged atomic.Bool

	staticClients []Client
	definedScopes []string // nil means the server does not define a scope set
	// refreshScopeWarned records the clients a refresh scope warning has
	// been logged for, see logRefreshScope.
	refreshScopeWarned sync.Map
	userClientStore    ClientStore
	userTokenStore     TokenStore

	// usingMemoryTokenStore is true when no token store was supplied and the
	// default in-memory store is in use. Tracked so Init can warn operators.
	usingMemoryTokenStore bool
	userAuthHandler       server.UserAuthorizationHandler

	consentRenderer ConsentPageRenderer
	consentKey      []byte // derived key that signs; nil until WithConsentSigningKey or Init provides one
	consentKeySet   bool   // WithConsentSigningKey was called
	// Every derived key that verifies, the signing key first; set by Init.
	// More than one only while a key is being rotated.
	consentVerifyKeys [][]byte
	// The keys passed to WithConsentSigningKeys, before validation and
	// derivation, and whether it was called.
	consentKeyList    [][]byte
	consentKeyListSet bool
	consentUsed       *onceGuard // consent forms that have been submitted
	codeGuard         *onceGuard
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

// WithDefinedScopes declares the complete set of scopes this server issues.
// It is optional. When it is used:
//
//   - a scope outside the set is never granted, to any client, including one
//     with AllowAnyScope (for which "any" then means any defined scope);
//   - startup fails if a client passed to WithClient lists a scope outside
//     the set, which catches a misspelt scope in a registration;
//   - the set is advertised as scopes_supported in the server metadata.
//
// Without it the plugin has no list of valid scopes: each client's Scopes is
// the only limit, and a misspelt entry there is simply a scope no endpoint
// checks for. Calls accumulate. Calling it with no scopes defines an empty
// set, so no scope can be granted at all. Panics on a value that is not a
// valid scope (see Client.Scopes).
func (b *Builder) WithDefinedScopes(scopes ...string) *Builder {
	if b.plugin.definedScopes == nil {
		b.plugin.definedScopes = []string{}
	}
	for _, s := range scopes {
		if !isScopeToken(s) {
			panic(fmt.Sprintf("oauth: WithDefinedScopes: %q is not a valid scope", s))
		}
		if !slices.Contains(b.plugin.definedScopes, s) {
			b.plugin.definedScopes = append(b.plugin.definedScopes, s)
		}
	}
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

// WithIssuer sets the issuer: the externally visible base URL of the
// authorization server, e.g. "https://auth.example.com". It is reported in
// token introspection and is the prefix of every endpoint URL in the metadata
// document. It takes precedence over the "oauth.issuer" config key, which in
// turn takes precedence over the server's "address". The value must be an
// http(s) origin: scheme, host and optional port, with no path, query,
// fragment or credentials; startup fails otherwise (see resolveIssuer). The
// scheme and host are lower-cased. The issuer is never derived from request
// headers.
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

// WithLegacyRawTokenLookup controls the migration fallback for token stores
// that still hold codes and tokens written before v0.7.0, when they were
// stored as raw values rather than digests.
//
// It is off by default: a presented token is looked up by its TokenDigest
// only, so rows written by an earlier version no longer match and the tokens
// they describe stop working. When enabled, a lookup that misses by digest is
// retried with the raw value, and each hit is logged as a warning. Enable it
// only for the time it takes pre-upgrade tokens to expire (the refresh token
// lifetime, 14 days by default), then switch it off.
//
// Residual exposure while it is on: the legacy rows remain usable bearer
// tokens for anybody who can read the store, and the store is sent the raw
// value of any presented code or token whose digest matches no record of any
// kind. That is every pre-upgrade token, plus unknown values and tokens
// issued by this version after their records are gone (expired and deleted,
// rotated or revoked). A token issued by this version that still has a
// record is never sent raw, including when it is presented as the wrong kind
// and when it is removed.
//
// If not set, the value is read from config key "oauth.legacyRawTokenLookup".
func (b *Builder) WithLegacyRawTokenLookup(enabled bool) *Builder {
	b.plugin.legacyRawLookup = &enabled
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
// resolves the signed-in user. The default uses auth.IdentityFromContext.
//
// The handler answers one question: who is the user? It receives the raw
// request and can:
//
//   - Return the user's subject.
//   - Write a response (typically a redirect to a login page) and return
//     ("", nil); nothing further is written and no code is issued.
//   - Return an error, which is reported to the client as access_denied.
//
// It is called on every request to the endpoint that gets that far: the GET
// that starts an authorization and the POST of the consent form. It runs
// only after the client and redirect URI have been validated, the rest of
// the request (response_type, PKCE, scope) has been checked, and the plugin
// has refused requests that carry an Authorization header or a delegated
// identity (see the package documentation); a handler never sees those.
//
// The handler does not decide consent. Unless the client is marked Trusted,
// the plugin asks the returned user to approve the request before any code is
// issued; see WithConsentPage. A handler that also asks for approval is not
// harmful, only redundant for clients that are not Trusted.
//
// A handler must identify the user from a browser session. Do not return a
// subject on the strength of a credential that software can hold on the
// user's behalf.
func (b *Builder) WithUserAuthorizationHandler(h server.UserAuthorizationHandler) *Builder {
	b.plugin.userAuthHandler = h
	return b
}

// WithConsentPage replaces the built-in consent page with the application's
// own. See ConsentPageRenderer for what the page must do. The plugin still
// decides when consent is needed, and still verifies the submitted decision.
func (b *Builder) WithConsentPage(render ConsentPageRenderer) *Builder {
	b.plugin.consentRenderer = render
	return b
}

// WithConsentSigningKey sets the key that authenticates consent forms. All
// instances that serve /oauth/authorize must share it, or an approval
// rendered by one instance is rejected by another and the user is asked
// again. An empty key is an error at startup.
//
// The key is taken from, in order: this option; the "oauth.consentSigningKey"
// config key; the server's CSRF signing key (prefab.WithCSRFSigningKey or
// "server.csrfSigningKey"), from which a separate key is derived. Without
// any of them the server does not start, whether or not any client is ever
// asked for consent; see noConsentSigningKey for the development opt-in.
func (b *Builder) WithConsentSigningKey(key []byte) *Builder {
	b.plugin.consentKey = deriveConsentKey(key)
	b.plugin.consentKeySet = true
	b.plugin.consentKeyList, b.plugin.consentKeyListSet = nil, false
	return b
}

// WithConsentSigningKeys sets the keys that authenticate consent forms, so
// that the key can be rotated without rejecting the consent pages that are
// open in browsers. The first key signs; a form signed with any of the keys
// is accepted. It takes the place of WithConsentSigningKey and comes from the
// same sources, in the same order.
//
// To rotate: add the new key after the current one and deploy that to every
// instance; then move the new key to the front and deploy; then remove the
// old key. A consent form is valid for ten minutes, so the last step can
// follow shortly after.
//
// Every key must pass prefab.ValidateSigningKey, the list must not be empty
// or hold more than prefab.MaxSigningKeys keys, and no key may be listed
// twice: the server does not start otherwise.
//
// Config key: "oauth.consentSigningKeys" (PF__OAUTH__CONSENT_SIGNING_KEYS,
// comma-separated in the environment); "oauth.consentSigningKey" is always
// a single key. When the consent key is derived
// from the server's CSRF signing key and that is a list
// (prefab.WithCSRFSigningKeys), one consent key is derived from each.
func (b *Builder) WithConsentSigningKeys(keys ...[]byte) *Builder {
	b.plugin.consentKeyList = keys
	b.plugin.consentKeyListSet = true
	b.plugin.consentKey, b.plugin.consentKeySet = nil, false
	return b
}

// Build returns the configured OAuth plugin.
func (b *Builder) Build() *OAuthPlugin {
	p := b.plugin

	clientStore, tokenStore := p.resolveStores()
	p.clientStore = newClientStoreAdapter(clientStore)
	p.tokenStore = newTokenStoreAdapter(tokenStore)
	p.tokenStore.legacyRawLookup = p.shouldLookupLegacyRawTokens
	p.checkStaticClientScopes()
	p.registerStaticClients(clientStore)

	p.codeGuard = newCodeRedemptionGuard(p.authCodeExpiry)
	p.tokenStore.codeGuard = p.codeGuard
	p.consentUsed = newConsentUseGuard()
	if p.userAuthHandler == nil {
		p.userAuthHandler = defaultUserAuthorizationHandler
	}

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
//
// The copy handed to the store carries the hashed form of the secret (see
// HashClientSecret), so a persistent ClientStore never holds the plaintext
// secret of a statically-declared client.
func (p *OAuthPlugin) registerStaticClients(store ClientStore) {
	for i := range p.staticClients {
		client := p.staticClients[i]
		client.Secret = HashClientSecret(client.Secret)
		if err := store.CreateClient(context.Background(), &client); err != nil {
			if updateErr := store.UpdateClient(context.Background(), &client); updateErr != nil {
				panic("oauth: failed to register static client " + client.ID + ": " + updateErr.Error())
			}
		}
	}
}

// checkStaticClientScopes panics if a statically declared client lists a
// scope the server does not define (see WithDefinedScopes). It runs in Build
// so the order of the builder calls does not matter.
func (p *OAuthPlugin) checkStaticClientScopes() {
	if p.definedScopes == nil {
		return
	}
	for _, client := range p.staticClients {
		for _, s := range client.Scopes {
			if !slices.Contains(p.definedScopes, s) {
				panic(fmt.Sprintf("oauth: static client %q lists scope %q, which is not one of the scopes "+
					"passed to WithDefinedScopes (%s)", client.ID, s, strings.Join(p.definedScopes, " ")))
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

	// Enforce the client's scope allowlist on every grant that accepts a
	// scope. Each handler also replaces the request's scope with its
	// normalised form, so what is stored is what was validated.
	srv.SetAuthorizeScopeHandler(func(w http.ResponseWriter, r *http.Request) (string, error) {
		return p.validateScopes(r.Context(), r.FormValue("client_id"), r.FormValue("scope"))
	})
	// Client credentials, and a second check when a code is issued. We
	// return (false, nil) on invalid scope so go-oauth2 emits its standard
	// invalid_scope response rather than surfacing an internal error.
	srv.SetClientScopeHandler(func(tgr *oauth2.TokenGenerateRequest) (bool, error) {
		scope, err := p.validateScopes(tgrContext(tgr), tgr.ClientID, tgr.Scope)
		if err != nil {
			return false, nil //nolint:nilerr // rejection is signalled via allowed=false
		}
		tgr.Scope = scope
		return true, nil
	})
	// Refresh. go-oauth2 calls this only when the request names a scope. The
	// token handler has already applied the same rule to every refresh (see
	// authenticateRefreshGrant) and written the resulting scope into the
	// request, so for a grant that has scopes the request always names one
	// by the time it gets here, and this is a second check of it.
	srv.SetRefreshingScopeHandler(func(tgr *oauth2.TokenGenerateRequest, oldScope string) (bool, error) {
		client, err := p.clientStore.store.GetClient(tgrContext(tgr), tgr.ClientID)
		if err != nil || client == nil {
			return false, nil //nolint:nilerr // rejection is signalled via allowed=false
		}
		res, err := p.refreshScope(client, oldScope, tgr.Scope)
		if err != nil {
			return false, nil //nolint:nilerr // rejection is signalled via allowed=false
		}
		tgr.Scope = res.scope
		return true, nil
	})

	// A TokenStore reports "no such code/token" with ErrInvalidGrant (the
	// built-in store does, and custom stores are documented to). go-oauth2
	// does not know that error and would answer 500 server_error, e.g. when
	// an authorization code is presented a second time. Map it to the
	// invalid_grant response the client should see.
	srv.SetInternalErrorHandler(func(err error) *oauth2errors.Response {
		if errors.Is(err, ErrInvalidGrant) {
			return &oauth2errors.Response{
				Error:       oauth2errors.ErrInvalidGrant,
				Description: oauth2errors.Descriptions[oauth2errors.ErrInvalidGrant],
				StatusCode:  oauth2errors.StatusCodes[oauth2errors.ErrInvalidGrant],
			}
		}
		if errors.Is(err, errTokenStoreUnavailable) {
			// Only with the raw-value fallback on: the store failed without
			// saying "not found". The client should try again.
			return &oauth2errors.Response{
				Error:       oauth2errors.ErrTemporarilyUnavailable,
				Description: oauth2errors.Descriptions[oauth2errors.ErrTemporarilyUnavailable],
				StatusCode:  oauth2errors.StatusCodes[oauth2errors.ErrTemporarilyUnavailable],
			}
		}
		return nil
	})

	// The user authorization handler is not installed on the go-oauth2
	// server: the plugin's own authorize handler calls it, after validating
	// the client and redirect URI and before the consent step. go-oauth2's
	// HandleAuthorizeRequest is not used.

	return srv
}

// tgrContext returns the context of the HTTP request behind a token request.
func tgrContext(tgr *oauth2.TokenGenerateRequest) context.Context {
	if tgr.Request == nil {
		return context.Background()
	}
	return tgr.Request.Context()
}

// defaultUserAuthorizationHandler resolves the signed-in user's subject from
// the auth context. It establishes who the user is, not that they agree: the
// authorize handler asks for consent separately.
//
// auth.IdentityFromContext runs the whole extractor chain, which also
// accepts OAuth access tokens, identity tokens in the Authorization header
// and API keys. None of those reaches this function: authorize refuses any
// request with an Authorization header first (see nonSessionCredential).
// What is left is the identity cookie, plus any extractor the application
// registered that reads something other than the Authorization header.
func defaultUserAuthorizationHandler(w http.ResponseWriter, r *http.Request) (string, error) {
	identity, err := auth.IdentityFromContext(r.Context())
	if err != nil {
		return "", err
	}
	return identity.Subject, nil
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

	for _, client := range p.staticClients {
		if client.AllowAnyScope {
			log.Printf("⚠️  WARNING: OAuth client %q has AllowAnyScope set: it is granted every scope it asks for, "+
				"including any scope added later. List the scopes it needs in Client.Scopes instead.", client.ID)
		}
	}

	if err := p.checkEnforcePKCEConfig(); err != nil {
		return err
	}

	issuer, err := resolveIssuer(p.issuer, prefab.Config.String("oauth.issuer"), prefab.Config.String("address"))
	if err != nil {
		return err
	}
	p.issuer = issuer

	consentKeys, err := p.resolveConsentSigningKeys(ctx)
	if err != nil {
		return err
	}
	p.consentKey = consentKeys[0]
	p.consentVerifyKeys = consentKeys

	return nil
}

// resolveConsentSigningKeys picks the keys that authenticate consent forms:
// the first signs, every one verifies. There is more than one only while a
// key is being rotated.
//
// In order: WithConsentSigningKeys or WithConsentSigningKey; the
// "oauth.consentSigningKey" config key (or its list form
// "oauth.consentSigningKeys"); the server's CSRF signing keys, which are
// what WithCSRFSigningKey(s) or "server.csrfSigningKey" resolved to. The keys
// are always derived from the chosen keys with a fixed label, so consent
// tokens and CSRF tokens are never interchangeable.
//
// A key that was supplied but is empty is an error: it usually means a
// secret failed to load, and falling through to another source would hide
// that. With no source at all, see noConsentSigningKey.
func (p *OAuthPlugin) resolveConsentSigningKeys(ctx context.Context) ([][]byte, error) {
	if p.consentKeyListSet {
		keys, err := prefab.ResolveSigningKeys(ctx, consentSigningKeySpec, p.consentKeyList, true)
		if err != nil {
			return nil, err
		}
		return deriveConsentKeys(keys), nil
	}
	if p.consentKeySet {
		if p.consentKey == nil {
			return nil, errors.New("oauth: WithConsentSigningKey was called with an empty key")
		}
		return [][]byte{p.consentKey}, nil
	}
	keys, isSet, err := prefab.ConfigSigningKeys(consentSigningKeySpec)
	if err != nil {
		return nil, err
	}
	if isSet {
		if len(keys) == 1 && prefab.IsBlankSigningKey(string(keys[0])) {
			return nil, errors.Errorf("oauth: config key %s is set but empty", consentSigningKeyConfig)
		}
		// Since v0.7.0 a key that is too short, or plainly a placeholder,
		// stops the server from starting like the other signing keys. So
		// does a list that is empty or repeats a key. ResolveSigningKeys
		// also warns about a single key that looks like a list.
		keys, err = prefab.ResolveSigningKeys(ctx, consentSigningKeySpec, keys, true)
		if err != nil {
			return nil, err
		}
		return deriveConsentKeys(keys), nil
	}
	if keys := prefab.CSRFSigningKeysFromContext(ctx); len(keys) > 0 {
		return deriveConsentKeys(keys), nil
	}
	key, err := noConsentSigningKey(ctx)
	if err != nil {
		return nil, err
	}
	return [][]byte{deriveConsentKey(key)}, nil
}

// consentSigningKeyConfig is the config key for the consent signing key.
const consentSigningKeyConfig = "oauth.consentSigningKey"

// consentSigningKeySpec describes the consent signing key in startup errors.
var consentSigningKeySpec = prefab.SigningKeySpec{
	Name: "OAuth consent", ConfigKey: consentSigningKeyConfig, Option: "oauth.WithConsentSigningKey",
}

// noConsentSigningKey decides what happens when no consent signing key is
// available from any source: WithConsentSigningKey, "oauth.consentSigningKey"
// or the server's CSRF signing key. It is the only place that decision is
// made.
//
// Since v0.7.0 that is a startup error, as for every other signing key: the
// plugin never signs consent forms with a key the operator did not supply.
// The one exception is the ephemeral-keys opt-in for local development and
// tests (prefab.WithEphemeralSigningKeys or "server.ephemeralSigningKeys",
// refused when "address" is not a loopback address), under which a random key
// is generated for this process. A server built with that opt-in normally
// never gets here, because it has an ephemeral CSRF key to derive from.
//
// The key is required whenever the plugin is used, including by a server that
// only issues client-credentials tokens or whose clients are all Trusted and
// so never shows a consent page. Whether a consent form will be rendered is
// not known at startup: it depends on each client, and clients can be added
// to a ClientStore while the server runs. Requiring the key always is the
// rule that cannot leave /oauth/authorize without one.
func noConsentSigningKey(ctx context.Context) ([]byte, error) {
	key, err := prefab.ResolveSigningKey(ctx, consentSigningKeySpec, nil, false)
	if err != nil {
		// ResolveSigningKey names the config key, its environment variable
		// and the option. The CSRF key is the remaining source.
		return nil, errors.Codef(errors.Code(err),
			"%s Alternatively set the server's CSRF signing key, server.csrfSigningKey (environment variable "+
				"PF__SERVER__CSRF_SIGNING_KEY) or prefab.WithCSRFSigningKey: the consent key is derived from it when "+
				"no consent key is set. The OAuth plugin requires one of these keys even if no client is ever asked "+
				"for consent.", err.Error())
	}
	return key, nil
}

// resolveIssuer picks the issuer from, in order, the builder option, the
// "oauth.issuer" config key and the server's "address" config key, and
// validates it. The first non-empty candidate is used: a malformed
// oauth.issuer is an error, not a reason to fall through to address.
//
// The issuer must be an origin: an http or https scheme, a host and an
// optional port. The result is normalised to "scheme://host[:port]" with the
// scheme and host in lower case, so endpoint paths can be appended to it and
// its scheme can be relied on (for instance to mark cookies Secure).
// Credentials, a query and a fragment are rejected, and so is a path:
//
// The plugin serves its endpoints at fixed paths on the host root
// (/oauth/authorize, /.well-known/oauth-authorization-server and so on) and
// scopes the consent cookie and form to /oauth/authorize. An issuer with a
// path would advertise endpoint URLs under that path, where nothing is
// mounted unless a proxy strips the prefix, and then the cookie path and form
// action would not match what the browser sees. Rejecting the path keeps what
// is advertised and what is served the same.
func resolveIssuer(fromBuilder, fromConfig, address string) (string, error) {
	candidates := []struct{ source, value string }{
		{"oauth.WithIssuer", fromBuilder},
		{"config key oauth.issuer", fromConfig},
		{"config key address", address},
	}
	for _, c := range candidates {
		value := strings.TrimSpace(c.value)
		if value == "" {
			continue
		}
		invalid := func(why string) (string, error) {
			return "", errors.Errorf("oauth: issuer %q (from %s) %s; set oauth.issuer to the server's public "+
				"origin, e.g. https://auth.example.com", value, c.source, why)
		}
		if strings.ContainsFunc(value, func(r rune) bool { return r <= ' ' || r == 0x7f }) {
			return invalid("contains a space or control character")
		}
		u, err := url.Parse(value)
		if err != nil {
			return invalid("is not a valid URL")
		}
		scheme := strings.ToLower(u.Scheme)
		if (scheme != "http" && scheme != "https") || u.Opaque != "" || u.Host == "" {
			return invalid("is not an absolute http(s) URL")
		}
		host := strings.ToLower(u.Host)
		if u.Hostname() == "" || !isPlainHostPort(host) {
			return invalid("has a host that is not a plain host name or IP address with an optional port")
		}
		if u.User != nil {
			return invalid("must not contain credentials")
		}
		if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.ContainsAny(value, "?#") {
			return invalid("must not have a query or fragment")
		}
		if u.Path != "" && u.Path != "/" {
			return invalid("must not have a path (" + u.EscapedPath() + "): the OAuth endpoints are served at " +
				"/oauth/... and /.well-known/oauth-authorization-server on the host root, so an issuer under a " +
				"path would advertise URLs that are not served")
		}
		return scheme + "://" + host, nil
	}
	return "", errors.New("oauth: no issuer configured; set oauth.issuer (or address) to the " +
		"server's public origin, e.g. https://auth.example.com")
}

// isPlainHostPort reports whether a lower-cased URL host is a DNS name, an
// IPv4 address or a bracketed IPv6 address, optionally followed by a port,
// and nothing else (no percent-encoding, zone or stray punctuation).
func isPlainHostPort(host string) bool {
	const digits = "0123456789"
	name, port, hasPort := strings.Cut(host, ":")
	nameChars := "abcdefghijklmnopqrstuvwxyz" + digits + "-._"
	if strings.HasPrefix(host, "[") {
		end := strings.Index(host, "]")
		if end < 0 {
			return false
		}
		name, nameChars = host[1:end], "abcdef"+digits+":."
		port, hasPort = strings.CutPrefix(host[end+1:], ":")
		if !hasPort && host[end+1:] != "" {
			return false
		}
	}
	if name == "" || strings.Trim(name, nameChars) != "" {
		return false
	}
	return !hasPort || (port != "" && strings.Trim(port, digits) == "")
}

// shouldEnforcePKCE returns whether PKCE should be enforced for public clients.
func (p *OAuthPlugin) shouldEnforcePKCE() bool {
	if p.enforcePKCE != nil {
		return *p.enforcePKCE
	}
	enforce, _ := enforcePKCEFromConfig()
	return enforce
}

// enforcePKCEConfig is the config key that controls PKCE enforcement.
const enforcePKCEConfig = "oauth.enforcePkce"

// enforcePKCEFromConfig reads the oauth.enforcePkce config key. Enforcement
// is the default and only a value that plainly says "off" turns it off:
//
//   - A missing key means enforce. The registered default is true, but it is
//     only present once prefab.New has loaded config defaults, and a plugin
//     used before or without that must not run unenforced.
//   - The usual spellings of a boolean are accepted in both directions, in
//     any case and with surrounding space: true, t, 1, yes, on; false, f, 0,
//     no, off. (Reading the key with Config.Bool would turn "yes" and "on"
//     into false, switching enforcement off for a configuration that asks
//     for it.)
//   - Anything else, including an empty value, means enforce, and is
//     returned as an error naming the key so that Init can stop the server.
func enforcePKCEFromConfig() (bool, error) {
	if !prefab.Config.Exists(enforcePKCEConfig) {
		return true, nil
	}
	raw := prefab.Config.Get(enforcePKCEConfig)
	if b, ok := raw.(bool); ok {
		return b, nil
	}
	switch strings.ToLower(strings.TrimSpace(fmt.Sprint(raw))) {
	case "true", "t", "1", "yes", "on":
		return true, nil
	case "false", "f", "0", "no", "off":
		return false, nil
	}
	return true, errors.Errorf("oauth: config key %s must be a boolean (true/false, 1/0, t/f, yes/no, on/off), got %q",
		enforcePKCEConfig, fmt.Sprint(raw))
}

// checkEnforcePKCEConfig is the startup check of the oauth.enforcePkce
// value. A value that cannot be read stops the server, unless
// WithEnforcePKCE was used: the option decides then, the config value has
// no effect, and the mistake is only worth a warning.
func (p *OAuthPlugin) checkEnforcePKCEConfig() error {
	_, err := enforcePKCEFromConfig()
	if err == nil {
		return nil
	}
	if p.enforcePKCE != nil {
		log.Printf("⚠️  WARNING: %v. It is ignored because WithEnforcePKCE(%t) was used; fix or remove the config value.",
			err, *p.enforcePKCE)
		return nil
	}
	return err
}

// shouldLookupLegacyRawTokens returns whether lookups may fall back to the
// raw token value. See WithLegacyRawTokenLookup.
func (p *OAuthPlugin) shouldLookupLegacyRawTokens() bool {
	if p.legacyRawLookup != nil {
		return *p.legacyRawLookup
	}
	return prefab.Config.Bool("oauth.legacyRawTokenLookup")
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

// GetTokenStore returns the token store for external management. The store
// is keyed by digest: pass TokenDigest(token), not the token, to its Get and
// Remove methods, and expect digests in the Code, Access and Refresh fields
// of the records it returns.
func (p *OAuthPlugin) GetTokenStore() TokenStore {
	return p.tokenStore.store
}

// AddClient adds a client dynamically at runtime. Returns an error if the
// client configuration is invalid or if the store rejects the registration.
func (p *OAuthPlugin) AddClient(client Client) error {
	return p.clientStore.store.CreateClient(context.Background(), &client)
}

// oauthVerdictKey is the context key of a plugin's oauthVerdict. It names the
// plugin so that one instance's verdict never stands in for another's.
type oauthVerdictKey struct{ plugin *OAuthPlugin }

// oauthVerdict is what the plugin's request config injector found when it
// checked the request's bearer token: err is nil if the token was accepted,
// in which case the injector also attached its client ID and scopes.
//
// The verdict binds the identity extractor. A bearer the injector did not
// accept, for whatever reason, does not authenticate that request later on
// either, so a request never has the token's identity without the token's
// client ID and scopes.
//
// It applies to the bearer the injector saw, on the context the injector
// returned and those derived from it. A context that never went through the
// injector, or whose authorization metadata was replaced with another bearer
// afterwards, is checked by the extractor on its own, as it was in v0.7.0;
// keeping IsOAuthRequest and the scopes in line with the identity on such a
// context is up to the code that built it.
type oauthVerdict struct {
	plugin *OAuthPlugin
	bearer string
	err    error
}

// injectOAuthContext checks the request's bearer token and, if it is an
// access token this server accepts, attaches its client ID and scopes for
// IsOAuthRequest, HasScope and the other helpers. It makes the same check as
// the identity extractor and records the result as an oauthVerdict.
func (p *OAuthPlugin) injectOAuthContext(ctx context.Context) context.Context {
	tokenString := opaqueBearer(ctx)
	if tokenString == "" {
		return ctx
	}

	_, ti, err := p.checkAccessToken(ctx, tokenString)
	ctx = context.WithValue(ctx, oauthVerdictKey{plugin: p}, &oauthVerdict{plugin: p, bearer: tokenString, err: err})
	if err != nil {
		// Nothing is attached for a token that is unknown, expired or
		// blocked, or that could not be checked: otherwise HasScope-based
		// authorization could succeed where the identity check fails.
		if errors.Is(err, auth.ErrNoBlocklist) {
			p.logMissingAuthContext(ctx)
		}
		return ctx
	}

	// Inject OAuth-specific values
	scopes := strings.Fields(ti.Scope)
	ctx = WithOAuthScopes(ctx, scopes)
	ctx = WithOAuthClientID(ctx, ti.ClientID)

	return ctx
}

// logMissingAuthContext reports, once per plugin, that a token was checked in
// a context the auth plugin has not prepared. Request config injectors run in
// plugin dependency order and this plugin depends on the auth plugin, so this
// only happens when the plugin's server options are applied outside
// prefab.WithPlugin, or by a wrapper plugin that does not declare the
// dependency. The token is refused.
func (p *OAuthPlugin) logMissingAuthContext(ctx context.Context) {
	if !p.missingAuthContextLogged.CompareAndSwap(false, true) {
		return
	}
	logging.Errorw(ctx, "oauth: an access token was checked in a request context without the auth plugin's "+
		"blocklist, so it was refused. The auth plugin's request context must be set up before the oauth plugin's.")
}

// opaqueBearer returns the opaque bearer token in the authorization metadata
// of ctx, or "". A bearer that looks like a JWT (three dot-separated parts)
// is the auth plugin's to verify and is never an OAuth access token.
func opaqueBearer(ctx context.Context) string {
	md, _ := metadata.FromIncomingContext(ctx)
	tokenString := extractBearerToken(md)
	if strings.Count(tokenString, ".") == 2 {
		return ""
	}
	return tokenString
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
//
// A bearer the request config injector did not accept is refused with the
// injector's error, without another lookup; see oauthVerdict. One it did
// accept is checked again on every call, so that expiry and revocation take
// effect during a long-lived request.
func (p *OAuthPlugin) extractIdentityFromOAuthToken(ctx context.Context) (auth.Identity, error) {
	// JWT-shaped tokens belong to identityFromAuthHeader; let the chain
	// continue rather than treating an opaque-token lookup miss as definitive.
	tokenString := opaqueBearer(ctx)
	if tokenString == "" {
		return auth.Identity{}, errors.Mark(auth.ErrNotFound, 0)
	}

	if v, ok := ctx.Value(oauthVerdictKey{plugin: p}).(*oauthVerdict); ok && v.plugin == p && v.bearer == tokenString && v.err != nil {
		return auth.Identity{}, v.err
	}

	identity, _, err := p.checkAccessToken(ctx, tokenString)
	return identity, err
}

// checkAccessToken decides whether an opaque bearer token is an access token
// this server accepts right now: known to the token store, not expired, and
// its session not blocked. It is the one check behind both the request
// config injector and the identity extractor.
func (p *OAuthPlugin) checkAccessToken(ctx context.Context, tokenString string) (auth.Identity, TokenInfo, error) {
	// Opaque bearer — it must resolve here or the request is unauthorized.
	ti, _, err := p.tokenStore.lookup(ctx, kindAccess, tokenString)
	if err != nil {
		if errors.Is(err, errTokenStoreUnavailable) {
			// Not "invalid": the store could not say. See tokenStoreAdapter.find.
			return auth.Identity{}, TokenInfo{}, err
		}
		return auth.Identity{}, TokenInfo{}, errors.Mark(auth.ErrInvalidToken, 0)
	}
	if ti.AccessCreateAt.Add(ti.AccessExpiresIn).Before(time.Now()) {
		return auth.Identity{}, TokenInfo{}, errors.Mark(auth.ErrInvalidToken, 0)
	}
	// IsOAuthRequest is "the request has a client ID", so a record without
	// one would authenticate as its user without being an OAuth request. The
	// plugin never stores such a record; refuse one from a custom store.
	if ti.ClientID == "" {
		return auth.Identity{}, TokenInfo{}, errors.Mark(auth.ErrInvalidToken, 0)
	}

	// Honour the auth plugin's blocklist, which is keyed on SessionID, so an
	// application can end an access token before it expires by blocking its
	// session (see SessionIDForTokenDigest). auth's Logout does not do this:
	// it only acts on the identity cookie. The refresh grant checks the same
	// entry, see refreshGrantBlocked.
	sessionID := oauthSessionID(tokenString)
	if blocked, err := auth.IsBlocked(ctx, sessionID); blocked || err != nil {
		if err != nil {
			return auth.Identity{}, TokenInfo{}, err
		}
		return auth.Identity{}, TokenInfo{}, errors.Mark(auth.ErrRevoked, 0)
	}

	return auth.Identity{
		SessionID: sessionID,
		Subject:   ti.UserID,
		Provider:  "oauth:" + ti.ClientID,
		AuthTime:  ti.AccessCreateAt,
	}, ti, nil
}

// oauthSessionIDContext domain-separates session identifiers from the token
// digests kept in the TokenStore.
const oauthSessionIDContext = "prefab/oauth/session-id/v1\x00"

// oauthSessionIDLength is the length of an OAuth SessionID: 22 base64url
// characters, 132 bits of the underlying digest.
const oauthSessionIDLength = 22

// oauthSessionID derives the identity SessionID for an access token.
//
// It is a hash of the token's storage digest, so it is the same on every
// request that presents the token (and on every instance), differs between
// tokens, and changes when the token is refreshed. It reveals nothing usable
// about the token: unlike a token prefix it cannot narrow a guess, and unlike
// the storage digest it is not a key into the TokenStore. Session IDs end up
// in logs and in the blocklist, so both properties matter.
func oauthSessionID(accessToken string) string {
	return SessionIDForTokenDigest(TokenDigest(accessToken))
}

// SessionIDForTokenDigest returns the auth.Identity SessionID of the access
// token with the given TokenDigest, which is the Access field of a stored
// TokenInfo. Use it to block a specific token through the auth plugin's
// blocklist without ever handling the token itself:
//
//	auth.Block(ctx, oauth.SessionIDForTokenDigest(info.Access), expiresAt)
//
// where expiresAt is when the grant's refresh token expires
// (info.RefreshCreateAt.Add(info.RefreshExpiresIn)), or the zero time to keep
// the block indefinitely. An entry that expires before the refresh token does
// lets the refresh token be used again.
//
// A blocked session fails authentication with auth.ErrRevoked, and the
// refresh token issued with that access token is refused and removed when it
// is next presented. Blocking is per access token: to end a grant outright,
// have the client call /oauth/revoke, or remove its records from the
// TokenStore.
//
// The session ID is always derived from a digest. A record written before
// v0.7.0 holds the raw access token in Access; a value that is not
// digest-shaped is therefore hashed first, so the result is the same
// SessionID the token gets when it is presented (see
// WithLegacyRawTokenLookup) and no part of a raw token is ever used directly.
func SessionIDForTokenDigest(accessDigest string) string {
	if !isDigestShaped(accessDigest) {
		accessDigest = TokenDigest(accessDigest)
	}
	sum := sha256.Sum256([]byte(oauthSessionIDContext + accessDigest))
	return base64.RawURLEncoding.EncodeToString(sum[:])[:oauthSessionIDLength]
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
//
// The comparison is exact and case-sensitive: one scope name, not a
// space-separated list, so HasScope(ctx, "read write") is false for a token
// holding read and write (use HasAllScopes). It is false for an empty scope
// name and whenever the request carries no OAuth token, or a token with no
// scopes.
func HasScope(ctx context.Context, scope string) bool {
	if scope == "" {
		return false
	}
	scopes := OAuthScopesFromContext(ctx)
	for _, s := range scopes {
		if s == scope {
			return true
		}
	}
	return false
}

// HasAnyScope checks if the current context has any of the specified scopes.
// It is false when called with no scopes.
func HasAnyScope(ctx context.Context, scopes ...string) bool {
	for _, scope := range scopes {
		if HasScope(ctx, scope) {
			return true
		}
	}
	return false
}

// HasAllScopes checks if the current context has all of the specified scopes.
// It is false when called with no scopes: an empty requirement (for example a
// list read from configuration that turned out to be empty) must not pass
// every request, including those with no OAuth token at all.
func HasAllScopes(ctx context.Context, scopes ...string) bool {
	if len(scopes) == 0 {
		return false
	}
	for _, scope := range scopes {
		if !HasScope(ctx, scope) {
			return false
		}
	}
	return true
}

// IsOAuthRequest returns true if the current request is authenticated via OAuth.
//
// On a context produced by the server's request config injectors: if
// auth.IdentityFromContext ever accepts the request's OAuth access token,
// then IsOAuthRequest is true and OAuthClientIDFromContext and
// OAuthScopesFromContext are that token's, for every call before or after on
// that context and contexts derived from it, unless the application itself
// replaced them with WithOAuthClientID or WithOAuthScopes or replaced the
// bearer in the metadata.
//
// The client ID and scopes are attached when the request starts and stay for
// its duration. They do not show that the token has since expired or been
// revoked; auth.IdentityFromContext does, on every call.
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

// ParseScopes parses a space-separated scope string into a slice. It is a
// lenient helper for application code: it splits on any whitespace and keeps
// duplicates. The token and authorization endpoints do not use it; they
// accept only the space character as a separator and reject malformed scopes.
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
