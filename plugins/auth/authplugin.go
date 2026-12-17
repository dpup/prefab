package auth

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"log"
	"time"

	"github.com/dpup/prefab"
	"github.com/dpup/prefab/errors"
	"github.com/dpup/prefab/logging"
	"github.com/dpup/prefab/plugins/storage"
	"google.golang.org/grpc/codes"
)

// Constant name for identifying the core auth plugin.
const PluginName = "auth"

// AuthOptions allow configuration of the AuthPlugin.
type AuthOption func(*AuthPlugin)

// WithSigningKey sets the signing key to use when signing JWT tokens. The key
// should be at least prefab.MinSigningKeyBytes long.
//
// An empty or whitespace-only key is ignored (with a warning) rather than
// applied: signing with an empty HMAC key would make every identity token
// forgeable. The plugin keeps the
// key from `auth.signingKey`, or a randomly generated one if that is unset.
func WithSigningKey(signingKey string) AuthOption {
	return func(p *AuthPlugin) {
		if prefab.IsBlankSigningKey(signingKey) {
			log.Println("⚠️  WARNING: auth.WithSigningKey called with an empty key; ignoring it. " +
				"Set PF__AUTH__SIGNING_KEY or auth.signingKey in prefab.yaml for production.")
			return
		}
		p.jwtSigningKey = signingKey
	}
}

// WithExpiration sets the expiration to use when signing JWT tokens.
func WithExpiration(expiration time.Duration) AuthOption {
	return func(p *AuthPlugin) {
		p.jwtExpiration = expiration
	}
}

// WithBlockist configures a custom blocklist to use for token revocation.
// Tokens can be revoked by application code and will be revoked during Logout.
// The blocklist is checked during token validation.
func WithBlocklist(bl Blocklist) AuthOption {
	return func(p *AuthPlugin) {
		p.blocklist = bl
	}
}

// WithDelegationEnabled enables or disables identity delegation (admin assume user).
func WithDelegationEnabled(enabled bool) AuthOption {
	return func(p *AuthPlugin) {
		p.delegationEnabled = enabled
	}
}

// WithDelegationRequireReason sets whether a reason is required for delegation.
// Defaults to true for security and audit purposes.
func WithDelegationRequireReason(required bool) AuthOption {
	return func(p *AuthPlugin) {
		p.requireReason = required
	}
}

// WithDelegationExpiration sets a custom expiration duration for delegated tokens.
// If not set, delegated tokens use the same expiration as regular tokens (auth.expiration).
// It's recommended to use shorter durations for delegated tokens (e.g., 1h) for security.
func WithDelegationExpiration(expiration time.Duration) AuthOption {
	return func(p *AuthPlugin) {
		p.delegationExpiration = expiration
	}
}

// WithRedirectAllowlist sets the origins (for example "https://app.example.com")
// that a client-supplied redirect_uri may point at during login and logout, in
// addition to paths on this server and the server's own address. Use this when
// the frontend is served from a different origin than the API.
//
// Config key: `auth.redirectAllowlist`.
func WithRedirectAllowlist(origins ...string) AuthOption {
	return func(p *AuthPlugin) {
		p.redirectAllowlist = origins
	}
}

// WithDelegationGuard adds a guard that every AssumeIdentity call must pass.
// See DelegationGuard. Guards run in addition to, never instead of, the
// built-in checks and the admin checker; any error denies the request.
func WithDelegationGuard(guard DelegationGuard) AuthOption {
	return func(p *AuthPlugin) {
		p.AddDelegationGuard(guard)
	}
}

// WithIdentityValidator configures a custom validation function that checks if a
// target identity exists and is valid before allowing delegation. This allows
// applications to prevent delegation to non-existent or suspended users.
func WithIdentityValidator(validator IdentityValidator) AuthOption {
	return func(p *AuthPlugin) {
		p.identityValidator = validator
	}
}

// WithAdminChecker configures a custom function to check if an identity has
// admin privileges for delegation. When set it is used instead of the authz
// plugin. Without it, the authz plugin (if registered) decides: the caller
// must be allowed DelegationAction on DelegationResource. If neither authz
// plugin nor admin checker is configured, all delegation requests will fail.
func WithAdminChecker(checker AdminChecker) AuthOption {
	return func(p *AuthPlugin) {
		p.adminChecker = checker
	}
}

// Plugin returns a new AuthPlugin.
func Plugin(opts ...AuthOption) *AuthPlugin {
	// Get signing key from config, or generate a random one with a warning
	signingKey := prefab.ConfigString("auth.signingKey")
	if prefab.IsBlankSigningKey(signingKey) {
		signingKey = randomSigningKey()
		log.Println("⚠️  WARNING: Using randomly generated JWT signing key. " +
			"Tokens will be invalidated on server restart. " +
			"Set PF__AUTH__SIGNING_KEY environment variable or auth.signingKey in prefab.yaml for production.")
	}

	ap := &AuthPlugin{
		authService:   &impl{},
		jwtSigningKey: signingKey,
		jwtExpiration: prefab.ConfigMustDuration("auth.expiration"),
		identityExtractors: []IdentityExtractor{
			identityFromAuthHeader,
			identityFromCookie,
		},
		delegationEnabled: prefab.ConfigBool("auth.delegation.enabled"),
		redirectAllowlist: prefab.ConfigStrings("auth.redirectAllowlist"),
		requireReason:     true, // Default to true, can be overridden via config or WithDelegationRequireReason
	}

	// Override with config if set
	if prefab.Config.Exists("auth.delegation.requireReason") {
		ap.requireReason = prefab.ConfigBool("auth.delegation.requireReason")
	}

	// Load delegation expiration from config if set and non-zero
	if prefab.Config.Exists("auth.delegation.expiration") {
		if d := prefab.ConfigDuration("auth.delegation.expiration"); d > 0 {
			ap.delegationExpiration = d
		}
	}

	for _, opt := range opts {
		opt(ap)
	}
	return ap
}

func randomSigningKey() string {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		panic("failed to generate random signing key: " + err.Error())
	}
	return hex.EncodeToString(key)
}

// AuthPlugin exposes plugin interfaces that register and manage the AuthService
// and related functionality.
type AuthPlugin struct {
	authService *impl

	jwtSigningKey      string
	jwtExpiration      time.Duration
	blocklist          Blocklist
	identityExtractors []IdentityExtractor

	// Delegation configuration
	delegationEnabled    bool
	delegationExpiration time.Duration
	requireReason        bool
	adminChecker         AdminChecker
	identityValidator    IdentityValidator
	redirectAllowlist    []string
	delegationGuards     []DelegationGuard
}

// From prefab.Plugin.
func (ap *AuthPlugin) Name() string {
	return PluginName
}

// From prefab.OptionalDependentPlugin.
func (ap *AuthPlugin) OptDeps() []string {
	return []string{
		storage.PluginName,
	}
}

// From prefab.InitializablePlugin.
func (ap *AuthPlugin) Init(ctx context.Context, r *prefab.Registry) error {
	// A malformed allowlist entry can never match, so every login that relies on
	// it would be rejected at runtime. Fail at startup instead.
	for _, entry := range ap.redirectAllowlist {
		if _, err := ParseRedirectOrigin(entry); err != nil {
			return err
		}
	}

	ap.initBlocklist(ctx, r)
	if err := ap.initDelegation(ctx, r); err != nil {
		return err
	}
	ap.warnOnWeakConfig()

	// Inject delegation config into authService
	ap.authService.delegationEnabled = ap.delegationEnabled
	ap.authService.delegationExpiration = ap.delegationExpiration
	ap.authService.requireReason = ap.requireReason
	ap.authService.adminChecker = ap.adminChecker
	ap.authService.identityValidator = ap.identityValidator
	ap.authService.redirectAllowlist = ap.redirectAllowlist
	// Plugins that depend on auth register guards from their own Init, which
	// runs after this one, so the service reads the list at request time.
	ap.authService.delegationGuards = func() []DelegationGuard { return ap.delegationGuards }

	return nil
}

// longLivedTokenThreshold is the identity token lifetime above which running
// without a blocklist is worth a startup warning.
const longLivedTokenThreshold = time.Hour

// warnOnWeakConfig logs startup warnings for configurations that work but
// weaken the security of identity tokens.
func (ap *AuthPlugin) warnOnWeakConfig() {
	prefab.WarnIfWeakSigningKey("JWT", "auth.signingKey", []byte(ap.jwtSigningKey))
	if ap.blocklist == nil && ap.jwtExpiration > longLivedTokenThreshold {
		log.Printf("⚠️  WARNING: auth is running without a token blocklist and auth.expiration is %s. "+
			"Identity tokens cannot be revoked, so a stolen token stays valid until it expires. "+
			"Register a storage plugin or use auth.WithBlocklist to enable revocation, or shorten auth.expiration.",
			ap.jwtExpiration)
	}
}

func (ap *AuthPlugin) initBlocklist(ctx context.Context, r *prefab.Registry) {
	// If a blocklist hasn't been configured, and a storage plugin is registered,
	// then create a default blocklist for revoked tokens.
	if ap.blocklist == nil {
		store, ok := r.Get(storage.PluginName).(*storage.StoragePlugin)
		if store != nil && ok {
			logging.Info(ctx, "auth: initializing blocklist")
			if err := store.InitModel(&BlockedToken{}); err != nil {
				logging.Errorw(ctx, "auth: failed to initialize blocklist model", "error", err)
				return
			}
			ap.blocklist = NewBlocklist(store)
		}
	}
}

func (ap *AuthPlugin) initDelegation(ctx context.Context, r *prefab.Registry) error {
	if !ap.delegationEnabled {
		return nil
	}

	// A custom admin checker takes precedence over the authz plugin.
	if ap.adminChecker != nil {
		return nil
	}

	// Use string key to avoid import cycle - authz plugin registers as "authz"
	authzPlugin := r.Get("authz")
	if authzPlugin == nil {
		// AssumeIdentity will fail with FailedPrecondition.
		logging.Warn(ctx, "auth: delegation is enabled but there is no authz plugin and no admin checker "+
			"(auth.WithAdminChecker); every AssumeIdentity call will be rejected")
		return nil
	}

	authorizer, ok := authzPlugin.(Authorizer)
	if !ok {
		// Delegation was asked for and cannot be authorized: refuse to start
		// rather than run with a feature that silently never works.
		return errors.Codef(codes.FailedPrecondition, "auth: delegation is enabled (auth.delegation.enabled) but the "+
			"registered authz plugin (%T) does not implement auth.Authorizer; configure auth.WithAdminChecker or "+
			"use a plugin that implements AuthorizeAction", authzPlugin)
	}
	ap.adminChecker = authorizerAdminChecker(authorizer)
	logging.Info(ctx, "auth: authz plugin available for delegation authorization")
	return nil
}

// authorizerAdminChecker returns an AdminChecker that asks the authorizer
// whether the caller may perform DelegationAction. Only a nil error is
// "allowed": PermissionDenied is a clean denial and anything else (including
// Unauthenticated and configuration errors) is returned as an error.
func authorizerAdminChecker(authorizer Authorizer) AdminChecker {
	return func(ctx context.Context, _ Identity) (bool, error) {
		err := authorizer.AuthorizeAction(ctx, AuthorizeParams{
			ObjectKey:     DelegationResource,
			ObjectID:      nil,
			Scope:         "",
			Action:        DelegationAction,
			DefaultEffect: 0, // Deny
			Info:          "AssumeIdentity",
		})
		if err != nil {
			// Check if it's a permission denied error
			if errors.Code(err) == codes.PermissionDenied {
				return false, nil
			}
			// Other errors are actual errors
			return false, err
		}
		return true, nil
	}
}

// From prefab.OptionProvider.
func (ap *AuthPlugin) ServerOptions() []prefab.ServerOption {
	return []prefab.ServerOption{
		prefab.WithGRPCService(&AuthService_ServiceDesc, ap.authService),
		prefab.WithGRPCGateway(RegisterAuthServiceHandlerFromEndpoint),
		prefab.WithRequestConfig(injectSigningKey(ap.jwtSigningKey)),
		prefab.WithRequestConfig(injectExpiration(ap.jwtExpiration)),
		prefab.WithRequestConfig(ap.injectBlocklist),
		prefab.WithRequestConfig(ap.injectIdentityExtractors),
	}
}

// AddLoginHandler can be called by other plugins to register login handlers.
func (ap *AuthPlugin) AddLoginHandler(provider string, h LoginHandler) {
	ap.authService.AddLoginHandler(provider, h)
}

// AddIdentityExtractor can be called by other plugins to register identity
// extractors which will be used to authenticate requests.
//
// The AuthPlugin assumes that any identity returned by an extractor has been
// verified, and will not perform any additional verification. Extractors should
// return ErrNotFound if no identity is observed.
func (ap *AuthPlugin) AddIdentityExtractor(provider IdentityExtractor) {
	ap.identityExtractors = append(ap.identityExtractors, provider)
}

// AddDelegationGuard can be called by other plugins (from Init) to register a
// check that every AssumeIdentity call must pass. A plugin that adds an
// identity extractor for credentials that carry less than the user's full
// authority (scoped tokens, API keys) should register a guard that rejects
// requests authenticated that way. See DelegationGuard.
func (ap *AuthPlugin) AddDelegationGuard(guard DelegationGuard) {
	if guard != nil {
		ap.delegationGuards = append(ap.delegationGuards, guard)
	}
}

// PrependIdentityExtractor inserts an extractor at the front of the chain,
// giving it priority over the default JWT-header and cookie extractors. Use
// this when the extractor has authoritative knowledge about a credential
// scheme it can recognize — e.g., an OAuth plugin that should definitively
// accept or reject opaque bearer tokens rather than letting the request fall
// through to cookie-based authentication when the bearer is invalid.
func (ap *AuthPlugin) PrependIdentityExtractor(provider IdentityExtractor) {
	ap.identityExtractors = append([]IdentityExtractor{provider}, ap.identityExtractors...)
}

func (ap *AuthPlugin) injectBlocklist(ctx context.Context) context.Context {
	if ap.blocklist == nil {
		return ctx
	}
	return WithBlockist(ctx, ap.blocklist)
}

func (ap *AuthPlugin) injectIdentityExtractors(ctx context.Context) context.Context {
	return WithIdentityExtractors(ctx, ap.identityExtractors...)
}
