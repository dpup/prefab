package auth

import (
	"context"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/dpup/prefab"
	"github.com/dpup/prefab/errors"
	"github.com/dpup/prefab/internal/keyring"
	"github.com/dpup/prefab/logging"
	"github.com/dpup/prefab/plugins/storage"
	"google.golang.org/grpc/codes"
)

// Constant name for identifying the core auth plugin.
const PluginName = "auth"

// AuthOptions allow configuration of the AuthPlugin.
type AuthOption func(*AuthPlugin)

// WithSigningKey sets the key used to sign identity tokens. The key must pass
// prefab.ValidateSigningKey: at least prefab.MinSigningKeyBytes random bytes,
// for example from `openssl rand -hex 32`.
//
// The key is checked when the plugin is initialized and the server refuses to
// start if it is blank, too short, a sample key or an obvious placeholder.
// A blank key is not ignored: passing one overrides `auth.signingKey` and
// fails, since it normally means a secret did not load.
//
// Config key: `auth.signingKey`.
func WithSigningKey(signingKey string) AuthOption {
	return func(p *AuthPlugin) {
		p.jwtSigningKeys = [][]byte{[]byte(signingKey)}
		p.jwtSigningKeySet = true
	}
}

// WithSigningKeys sets the keys identity tokens are signed and verified with,
// so that the signing key can be rotated without signing every user out. The
// first key signs new tokens; a token signed with any of the keys is accepted.
// WithSigningKeys(key) is the same as WithSigningKey(key).
//
// To rotate: add the new key after the current one and deploy that to every
// instance; then move the new key to the front and deploy; then, once the
// tokens signed with the old key have expired (`auth.expiration`), remove the
// old key. The first step matters when there is more than one instance: an
// instance must be able to verify the new key before any instance signs with
// it. See docs/security.md.
//
// Every key must pass prefab.ValidateSigningKey, the list must not be empty
// or hold more than prefab.MaxSigningKeys keys, and no key may be listed
// twice: the server refuses to start otherwise. Like WithSigningKey this
// overrides the configuration.
//
// Tokens name the key that signed them in a `kid` header, which is derived
// from the key. A token whose `kid` is the ID of a configured key is checked
// against that key only; a token without a `kid` (issued by v0.7.0 or
// earlier), or with one prefab did not derive, against each key in turn.
//
// Config key: `auth.signingKeys` (PF__AUTH__SIGNING_KEYS, comma-separated in
// the environment). `auth.signingKey` is always a single key.
func WithSigningKeys(signingKeys ...string) AuthOption {
	return func(p *AuthPlugin) {
		p.jwtSigningKeys = make([][]byte, len(signingKeys))
		for i, key := range signingKeys {
			p.jwtSigningKeys[i] = []byte(key)
		}
		p.jwtSigningKeySet = true
	}
}

// WithExpiration sets how long identity tokens are valid for. It must be at
// least one second: the server refuses to start otherwise. (A lifetime below a
// second is almost always a number that lost its unit: Go reads a bare 3600 as
// nanoseconds.)
//
// Config key: `auth.expiration` (default 24h).
func WithExpiration(expiration time.Duration) AuthOption {
	return func(p *AuthPlugin) {
		p.jwtExpiration = expiration
		p.jwtExpirationSet = true
	}
}

// WithAudience sets the audience (`aud` claim) that identity tokens are issued
// for and must carry to be accepted. It defaults to the server's address, the
// same value as the issuer, so a token is only good for the service that
// issued it.
//
// Set it when several services share an address or a signing key and must not
// accept each other's tokens, or when the address differs between the
// instances that issue and verify tokens.
//
// A blank audience is not "use the default": like a blank signing key it
// normally means a value failed to render, and the server refuses to start.
// Do not call WithAudience, and leave `auth.audience` unset, for the default.
//
// Config key: `auth.audience`.
func WithAudience(audience string) AuthOption {
	return func(p *AuthPlugin) {
		p.audience = audience
		p.audienceSet = true
	}
}

// WithBlocklist configures a custom blocklist to use for token revocation.
// Tokens can be revoked by application code and will be revoked during Logout.
// The blocklist is checked during token validation.
//
// Without this option the plugin uses a blocklist backed by the storage
// plugin if one is registered, and otherwise an in-memory blocklist whose
// revocations are per-process and lost on restart. See Blocklist for what an
// implementation must guarantee.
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

// signingKeySpec describes the identity token signing key in startup errors.
var signingKeySpec = prefab.SigningKeySpec{
	Name:      "identity token",
	ConfigKey: "auth.signingKey",
	Option:    "auth.WithSigningKey",
}

// Plugin returns a new AuthPlugin.
func Plugin(opts ...AuthOption) *AuthPlugin {
	ap := &AuthPlugin{
		authService: &impl{},
		// The signing key, token lifetime and audience are not read here: Init
		// resolves each from its option or from config, see resolveSigningKeys,
		// resolveExpiration and resolveAudience.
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

// AuthPlugin exposes plugin interfaces that register and manage the AuthService
// and related functionality.
type AuthPlugin struct {
	authService *impl

	// The keys passed to WithSigningKey or WithSigningKeys, if any. They take
	// precedence over `auth.signingKey`.
	jwtSigningKeys   [][]byte
	jwtSigningKeySet bool
	// The signer passed to WithTokenSigner, if any. It replaces the HS256
	// keys altogether.
	tokenSigner      TokenSigner
	tokenSignerSet   bool
	jwtExpiration    time.Duration
	jwtExpirationSet bool
	// The audience passed to WithAudience, if any. It takes precedence over
	// `auth.audience`.
	audience    string
	audienceSet bool
	// What tokens are signed and verified with, set by Init once the option or
	// config value has been validated (or replaced by an ephemeral key):
	// resolvedSigner, and for the default HS256 signer its keys, of which the
	// first signs. resolvedSigningKeys is nil with WithTokenSigner. The
	// resolved lifetime and audience are guarded by the same mutex.
	signingKeyMu        sync.RWMutex
	resolvedSigner      TokenSigner
	resolvedSigningKeys *keyring.Ring
	resolvedAudience    string

	blocklist Blocklist
	// The blocklist that requests use, set by Init. Guarded by signingKeyMu,
	// as is janitor, the background purge of that blocklist (nil if it needs
	// none).
	activeBlocklist    Blocklist
	janitor            *blocklistJanitor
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

	// Fail closed on a missing or weak signing key. Nothing is signed or
	// verified until this has succeeded: the key only reaches request contexts
	// through injectSigningKey, which reads the resolved value.
	signer, ring, err := ap.resolveTokenSigner(ctx)
	if err != nil {
		return err
	}
	expiration, err := ap.resolveExpiration()
	if err != nil {
		return err
	}
	audience, err := ap.resolveAudience()
	if err != nil {
		return err
	}

	// The server address is the issuer of every identity token and, unless
	// auth.audience is set, the audience. An empty one cannot be verified.
	if prefab.ConfigExists("address") && strings.TrimSpace(prefab.ConfigString("address")) == "" {
		return errors.NewC("auth: the server `address` is empty. Identity tokens are issued by, and by default for, "+
			"the server address: set `address` (environment variable PF__ADDRESS) to the server's external URL",
			codes.FailedPrecondition)
	}

	ap.signingKeyMu.Lock()
	ap.resolvedSigner = signer
	ap.resolvedSigningKeys = ring
	ap.jwtExpiration = expiration
	ap.resolvedAudience = audience
	ap.signingKeyMu.Unlock()

	if err := ap.initBlocklist(ctx, r); err != nil {
		return err
	}
	if err := ap.initDelegation(ctx, r); err != nil {
		return err
	}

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

// resolveTokenSigner returns what identity tokens are signed and verified
// with: the signer passed to WithTokenSigner, or else the default HS256
// signer over the configured keys, which are returned as well.
func (ap *AuthPlugin) resolveTokenSigner(ctx context.Context) (TokenSigner, *keyring.Ring, error) {
	if ap.tokenSignerSet {
		if isNilTokenSigner(ap.tokenSigner) {
			return nil, nil, errors.NewC("auth: auth.WithTokenSigner was called with a nil signer", codes.FailedPrecondition)
		}
		if ap.jwtSigningKeySet {
			return nil, nil, errors.NewC("auth: auth.WithTokenSigner cannot be combined with auth.WithSigningKey or "+
				"auth.WithSigningKeys: the token signer replaces the HS256 signing keys. Remove one of them",
				codes.FailedPrecondition)
		}
		for _, key := range []string{signingKeySpec.ConfigKey, signingKeySpec.SigningKeysConfigKey()} {
			if prefab.ConfigExists(key) {
				logging.Warn(logging.EnsureLogger(ctx), "auth: "+key+" is set but not used, because identity tokens "+
					"are signed and verified by the signer passed to auth.WithTokenSigner")
			}
		}
		return ap.tokenSigner, nil, nil
	}
	keys, err := ap.resolveSigningKeys(ctx)
	if err != nil {
		return nil, nil, err
	}
	signer, err := newHS256TokenSigner(keys...)
	if err != nil {
		return nil, nil, err
	}
	return signer, signer.ring, nil
}

// resolveSigningKeys returns the keys identity tokens are signed and verified
// with: those passed to WithSigningKey or WithSigningKeys, or else
// `auth.signingKey` (or its list form `auth.signingKeys`). The first signs.
//
// The config is read here, during Init, and not in Plugin. The ephemeral
// opt-in is also read during Init, and an application may load its config
// after constructing the plugin (prefab.LoadConfigFile, LoadConfigDefaults).
// Reading the key earlier than the opt-in would let such an application start
// on a random key while a real one sat in its config file.
func (ap *AuthPlugin) resolveSigningKeys(ctx context.Context) ([][]byte, error) {
	keys, isSet := ap.jwtSigningKeys, ap.jwtSigningKeySet
	if !isSet {
		// A key that is present but empty counts as set, which is an error
		// rather than "not configured".
		var err error
		if keys, isSet, err = prefab.ConfigSigningKeys(signingKeySpec); err != nil {
			return nil, err
		}
	}
	return prefab.ResolveSigningKeys(ctx, signingKeySpec, keys, isSet)
}

// initBlocklist decides which blocklist revokes tokens. There always is one:
// the one from WithBlocklist, one backed by the storage plugin, or the
// built-in in-memory one.
func (ap *AuthPlugin) initBlocklist(ctx context.Context, r *prefab.Registry) error {
	if ap.blocklist == nil {
		store, ok := r.Get(storage.PluginName).(*storage.StoragePlugin)
		if store != nil && ok {
			logging.Info(ctx, "auth: initializing blocklist")
			// Without the model the blocklist cannot record revocations, and
			// carrying on would leave logout unable to revoke anything.
			if err := store.InitModel(&BlockedToken{}); err != nil {
				return errors.Wrap(err, 0).Append("auth: failed to initialize the blocklist model")
			}
			ap.blocklist = NewBlocklist(store)
		} else {
			log.Println("⚠️  WARNING: auth is using the built-in in-memory token blocklist. " +
				"Revoked tokens (logout) are rejected by this process only and the revocations are lost when it restarts. " +
				"Deployments with more than one instance need a shared blocklist: " +
				"register a storage plugin or use auth.WithBlocklist.")
			ap.blocklist = NewMemoryBlocklist()
		}
	}

	// A blocklist that has to be told to drop expired entries is purged by a
	// background goroutine, from shortly after startup until Shutdown: never on
	// a request. The in-memory blocklist drops its own as it goes.
	var janitor *blocklistJanitor
	if _, inMemory := ap.blocklist.(*memoryBlocklist); !inMemory {
		if purger, ok := ap.blocklist.(BlocklistPurger); ok {
			janitor = startBlocklistJanitor(ctx, purger)
		}
	}

	ap.signingKeyMu.Lock()
	previous := ap.janitor
	ap.activeBlocklist = ap.blocklist
	ap.janitor = janitor
	ap.signingKeyMu.Unlock()
	if previous != nil {
		// Init called again (tests do): one purge loop per plugin.
		_ = previous.stop(ctx)
	}
	return nil
}

// Shutdown stops the background purge of the blocklist. From
// prefab.ShutdownPlugin.
func (ap *AuthPlugin) Shutdown(ctx context.Context) error {
	ap.signingKeyMu.Lock()
	janitor := ap.janitor
	ap.janitor = nil
	ap.signingKeyMu.Unlock()
	if janitor == nil {
		return nil
	}
	return janitor.stop(ctx)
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
		prefab.WithRequestConfig(ap.injectSigningKey),
		prefab.WithRequestConfig(ap.injectExpiration),
		prefab.WithRequestConfig(ap.injectAudience),
		prefab.WithRequestConfig(ap.injectBlocklist),
		prefab.WithRequestConfig(ap.injectIdentityExtractors),
	}
}

// UsesSigningKey reports whether key signs the same tokens as one of the keys
// identity tokens are signed or verified with (every key of a list, not only
// the first). It lets a plugin that signs its own tokens refuse to share an
// identity token key, without the keys themselves being handed out. It
// reports false before the auth plugin has been initialized, and always with
// WithTokenSigner, which has no HS256 keys.
//
// The comparison is on what HMAC-SHA256 does with a key, not on the bytes:
// HMAC pads a key shorter than its block size with zero bytes and replaces a
// longer one by its hash, so K and K followed by a NUL byte, or a 100 byte key
// and its SHA-256 digest, produce identical signatures and count as the same
// key here.
func (ap *AuthPlugin) UsesSigningKey(key []byte) bool {
	ap.signingKeyMu.RLock()
	defer ap.signingKeyMu.RUnlock()
	if ap.resolvedSigningKeys == nil || len(key) == 0 {
		return false
	}
	return ap.resolvedSigningKeys.Contains(key)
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

// injectSigningKey adds the token signer that Init resolved to the request
// context, and for the default signer the key it signs with (see
// SigningKeyFromContext). Before Init has succeeded there is neither, so
// nothing is added and token operations fail with ErrNoSigningKey.
func (ap *AuthPlugin) injectSigningKey(ctx context.Context) context.Context {
	ap.signingKeyMu.RLock()
	signer, ring := ap.resolvedSigner, ap.resolvedSigningKeys
	ap.signingKeyMu.RUnlock()
	if signer == nil {
		return ctx
	}
	if ring != nil {
		ctx = context.WithValue(ctx, signingKey{}, ring.SigningKey())
	}
	return injectTokenSigner(signer)(ctx)
}

// minTokenExpiration is the shortest identity token lifetime the plugin
// accepts. Anything shorter is treated as a configuration mistake.
const minTokenExpiration = time.Second

// resolveExpiration returns the identity token lifetime: the option if one was
// given, otherwise `auth.expiration`, otherwise the default.
//
// The config value is read here, at Init, rather than in Plugin(). Registered
// defaults are only copied into the config by prefab.New, which runs after
// the application has already called auth.Plugin(), so reading it earlier saw
// no value at all unless a config file or environment variable set one.
//
// A lifetime under one second is an error. `auth.expiration: 3600` is 3600
// nanoseconds, and auth.WithExpiration(3600) is the same mistake in Go: both
// would otherwise issue tokens that have expired before the client can use
// them, which shows up as "login does not work" rather than as a config error.
func (ap *AuthPlugin) resolveExpiration() (time.Duration, error) {
	if ap.jwtExpirationSet {
		if ap.jwtExpiration < minTokenExpiration {
			return 0, errors.Codef(codes.FailedPrecondition,
				"auth: invalid expiration %s passed to auth.WithExpiration: identity tokens need a lifetime of at least "+
					"one second. A bare number is nanoseconds: use a unit, e.g. time.Hour", ap.jwtExpiration)
		}
		return ap.jwtExpiration, nil
	}
	if !prefab.ConfigExists("auth.expiration") {
		return defaultTokenExpiration, nil
	}
	expiration := prefab.ConfigDuration("auth.expiration")
	if expiration < minTokenExpiration {
		return 0, errors.Codef(codes.FailedPrecondition,
			"auth: invalid auth.expiration %q: identity tokens need a lifetime of at least one second. "+
				"A bare number is nanoseconds: use a unit, e.g. 1h. "+
				"Set auth.expiration (environment variable PF__AUTH__EXPIRATION) or use auth.WithExpiration",
			prefab.ConfigString("auth.expiration"))
	}
	return expiration, nil
}

// resolveAudience returns the configured token audience: the option if one
// was given, otherwise `auth.audience`. "" means neither was set, and the
// server address is the audience.
//
// An audience that is set but blank is an error, as it is for signing keys:
// PF__AUTH__AUDIENCE= usually means a value failed to render, and silently
// falling back to the address would make this service accept the tokens of
// every other service that shares its key and address.
func (ap *AuthPlugin) resolveAudience() (string, error) {
	audience, isSet, source := ap.audience, ap.audienceSet, "the audience passed to auth.WithAudience"
	if !isSet {
		audience, isSet, source = prefab.ConfigString("auth.audience"), prefab.ConfigExists("auth.audience"), "auth.audience"
	}
	if !isSet {
		return "", nil
	}
	if strings.TrimSpace(audience) == "" {
		return "", errors.Codef(codes.FailedPrecondition,
			"auth: %s is set but blank. Set auth.audience (environment variable PF__AUTH__AUDIENCE) or "+
				"auth.WithAudience to the audience identity tokens are issued for, or leave it unset to use the "+
				"server address", source)
	}
	return audience, nil
}

// injectExpiration adds the token lifetime that Init resolved to the request
// context.
func (ap *AuthPlugin) injectExpiration(ctx context.Context) context.Context {
	ap.signingKeyMu.RLock()
	expiration := ap.jwtExpiration
	ap.signingKeyMu.RUnlock()
	return injectExpiration(expiration)(ctx)
}

// injectAudience adds the configured token audience, if any, to the request
// context. Without one the server address is the audience.
func (ap *AuthPlugin) injectAudience(ctx context.Context) context.Context {
	ap.signingKeyMu.RLock()
	audience := ap.resolvedAudience
	ap.signingKeyMu.RUnlock()
	if audience == "" {
		return ctx
	}
	return injectAudience(audience)(ctx)
}

func (ap *AuthPlugin) injectBlocklist(ctx context.Context) context.Context {
	ap.signingKeyMu.RLock()
	bl := ap.activeBlocklist
	ap.signingKeyMu.RUnlock()
	if bl == nil {
		return ctx
	}
	return WithBlockist(ctx, bl)
}

func (ap *AuthPlugin) injectIdentityExtractors(ctx context.Context) context.Context {
	return WithIdentityExtractors(ctx, ap.identityExtractors...)
}
