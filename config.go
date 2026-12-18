package prefab

import (
	"context"
	"net"
	"sync"
	"time"

	"github.com/dpup/prefab/internal/config"
	"github.com/dpup/prefab/serverutil"
	"github.com/knadh/koanf/parsers/yaml"
	"github.com/knadh/koanf/providers/confmap"
	"github.com/knadh/koanf/providers/env"
	"github.com/knadh/koanf/providers/file"
	"github.com/knadh/koanf/v2"
	"google.golang.org/grpc"
)

// Filename of the standard configuration file.
const ConfigFile = "prefab.yaml"

// ConfigKeyInfo contains metadata about a known configuration key.
// This is re-exported from internal/config for public API use.
type ConfigKeyInfo = config.ConfigKeyInfo

// ConfigInjector is a function that injects configuration into a context.
type ConfigInjector func(context.Context) context.Context

// Config is a global koanf instance used to access application level
// configuration options.
//
// Config is loaded in the following order (later sources override earlier):
// 1. Built-in defaults (in init())
// 2. Auto-discovered prefab.yaml (in init())
// 3. Environment variables with PF__ prefix (in init())
// 4. Additional sources loaded via LoadConfigFile() or LoadConfigDefaults()
//
// Sources loaded in step 4 override the environment. To keep environment
// variables on top, call LoadConfigEnv() after them.
//
// Environment variable transformation:
//   - PF__SERVER__PORT → server.port
//   - PF__SERVER__INCOMING_HEADERS → server.incomingHeaders (underscores become camelCase)
//   - PF__FOO_BAR__BAZ → fooBar.baz
//
// Keys registered with type "[]string" take a comma-separated list from the
// environment: PF__SERVER__INCOMING_HEADERS="x-tenant,x-request-id". See
// RegisterConfigKey.
var Config = koanf.New(".")

const (
	defaultPort = "8000"
	defaultHost = "localhost"
)

func init() {
	// Register all core configuration keys with their defaults (loaded lazily).
	registerCoreConfigKeys()

	// Look for a prefab.yaml file in the current directory or any parent.
	if cfg := config.SearchForConfig(ConfigFile, "."); cfg != "" {
		if err := Config.Load(file.Provider(cfg), yaml.Parser()); err != nil {
			panic("error loading config: " + err.Error())
		}
	}

	// Load environment variables with the prefix PF__.
	if err := loadEnvConfig(); err != nil {
		panic("error loading env config: " + err.Error())
	}
}

// envValues holds the raw value of every PF__ environment variable, by config
// key, as it was loaded into Config. See applyEnvList.
var (
	envValues   = map[string]string{}
	envValuesMu sync.Mutex
)

// LoadConfigEnv loads environment variables with the prefix PF__ into the
// global Config instance, on top of whatever is already there.
//
// The environment is loaded once automatically, before LoadConfigFile and
// LoadConfigDefaults can run, so those sources override it. Call LoadConfigEnv
// after them when the environment should have the last word:
//
//	prefab.LoadConfigFile("./app.yaml")
//	prefab.LoadConfigEnv() // PF__ variables override app.yaml
//	s := prefab.New()
//
// Use this function rather than loading koanf's env provider into Config
// yourself: it splits the values of keys registered with type "[]string" on
// commas (see RegisterConfigKey), which the plain provider does not, so a list
// loaded that way reads as empty until the server is built.
func LoadConfigEnv() {
	if err := loadEnvConfig(); err != nil {
		panic("error loading env config: " + err.Error())
	}
}

// loadEnvConfig loads environment variables with the prefix PF__ into Config.
//
// An environment variable is always a single string. For a key that is
// registered with type "[]string" the value is split on commas, so that
// PF__SERVER__SECURITY__CORS_ORIGINS="https://a.example,https://b.example"
// yields two origins. Values of all other keys are loaded untouched: a comma in
// a secret or any other string is never treated as a separator.
func loadEnvConfig() error {
	loaded := map[string]string{}
	err := Config.Load(env.ProviderWithValue("PF__", ".", func(name, value string) (string, any) {
		key := config.TransformEnv(name)
		loaded[key] = value
		return key, value
	}), nil)
	if err != nil {
		return err
	}

	envValuesMu.Lock()
	for key, value := range loaded {
		envValues[key] = value
	}
	envValuesMu.Unlock()

	// Core keys are registered before the environment is loaded. Keys that
	// plugins and applications register later are handled as they are
	// registered, see RegisterConfigKey.
	applyEnvLists()
	return nil
}

// applyEnvLists converts the environment-provided value of every list key
// into a list. See applyEnvList.
//
// It runs after the environment is loaded, whenever keys are registered, and
// when a server is built (New). The second case matters because plugins
// register their keys in their own init(), which runs after this package has
// read the environment, and their constructors may read the config before
// prefab.New is called. The third catches an application that loaded koanf's
// env provider into Config itself, which puts the raw strings back.
func applyEnvLists() {
	envValuesMu.Lock()
	keys := make([]string, 0, len(envValues))
	for key := range envValues {
		keys = append(keys, key)
	}
	envValuesMu.Unlock()
	for _, key := range keys {
		applyEnvList(key)
	}
}

// isListKey reports whether a key is registered with type "[]string", or is a
// deprecated alias (RegisterDeprecatedKey) of such a key.
func isListKey(key string) bool {
	// Aliases can point at aliases; the bound guards against a cycle.
	for range 8 {
		info, ok := config.LookupConfigKey(key)
		if !ok {
			return false
		}
		if config.IsListType(info.Type) {
			return true
		}
		if !info.Deprecated || info.ReplacedBy == "" {
			return false
		}
		key = info.ReplacedBy
	}
	return false
}

// applyEnvList converts the environment-provided value of a key into a list, if
// the key is a list key (isListKey).
//
// The value is only replaced while it is still the exact string that came from
// the environment. If a later source (LoadConfigFile, LoadConfigDefaults,
// Config.Set) has overridden the key with something else, that value is left
// alone. A later source that sets the key to a string identical to the
// environment value cannot be told apart from the environment value and is
// split too; both sources then agree on the text, so the list is the same.
func applyEnvList(key string) {
	if !isListKey(key) {
		return
	}
	envValuesMu.Lock()
	raw, ok := envValues[key]
	envValuesMu.Unlock()
	if !ok {
		return
	}
	if current, isString := Config.Get(key).(string); !isString || current != raw {
		return
	}
	if err := Config.Set(key, config.SplitList(raw)); err != nil {
		panic("error loading env config for " + key + ": " + err.Error())
	}
}

// RegisterConfigKey registers a known configuration key with metadata.
// This should be called by core code and plugins to document expected config keys.
//
// The Type also decides how an environment variable is read: a key of type
// "[]string" accepts a comma-separated list
// (PF__MYAPP__ALLOWED_HOSTS="a.example.com,b.example.com"). Keys of any other
// type, and keys that are not registered, keep the value as a single string.
// The type is matched without regard to case. A deprecated alias of a list key
// (RegisterDeprecatedKey) is split as well. Register list keys in an init()
// function, or otherwise before the first read.
//
// Set Secret on keys that hold credentials (signing keys, passwords, client
// secrets, connection strings with a password). A secret key can never be
// exposed to templates, whatever `templates.exposeConfig` says.
//
// Example:
//
//	prefab.RegisterConfigKey(prefab.ConfigKeyInfo{
//	    Key:         "auth.signingKey",
//	    Description: "JWT signing key for identity tokens",
//	    Type:        "string",
//	    Secret:      true,
//	})
func RegisterConfigKey(info ConfigKeyInfo) {
	config.RegisterConfigKey(info)
	applyEnvLists()
}

// RegisterConfigKeys registers multiple configuration keys at once.
func RegisterConfigKeys(infos ...ConfigKeyInfo) {
	config.RegisterConfigKeys(infos...)
	// Every environment key is revisited, not only the ones just registered:
	// a deprecated alias may have been waiting for its replacement's type.
	applyEnvLists()
}

// RegisterDeprecatedKey registers a deprecated configuration key and its replacement.
// If the replacement is a list key, a comma-separated environment value of the
// deprecated key is split like the replacement's (see RegisterConfigKey).
//
// Example:
//
//	prefab.RegisterDeprecatedKey("server.security.corsAllowMethods", "server.security.corsAllowedMethods")
func RegisterDeprecatedKey(oldKey, newKey string) {
	config.RegisterDeprecatedKey(oldKey, newKey)
	applyEnvLists()
}

// LoadConfigFile loads additional configuration from a YAML file into the
// global Config instance. Call this before creating the server to load
// application-specific configuration. Values in the file override environment
// variables; call LoadConfigEnv afterwards if the environment should win.
//
// Example:
//
//	prefab.LoadConfigFile("./app.yaml")
//	s := prefab.New()
//	value := prefab.ConfigString("myapp.setting")
func LoadConfigFile(path string) {
	if err := Config.Load(file.Provider(path), yaml.Parser()); err != nil {
		panic("error loading config file '" + path + "': " + err.Error())
	}
}

// LoadConfigDefaults loads default configuration values into the global
// Config instance. Call this before creating the server to provide
// application-specific defaults that can be overridden by files or env vars.
//
// Example:
//
//	prefab.LoadConfigDefaults(map[string]interface{}{
//	    "myapp.cacheRefreshInterval": "5m",
//	    "myapp.maxRetries": 3,
//	})
//	s := prefab.New()
func LoadConfigDefaults(defaults map[string]interface{}) {
	if err := Config.Load(confmap.Provider(defaults, "."), nil); err != nil {
		panic("error loading config defaults: " + err.Error())
	}
}

// Configuration Access Functions
//
// These functions provide a clean API for accessing configuration values.
// They delegate to the underlying Config instance.

// ConfigString returns the string value for the given key.
func ConfigString(key string) string {
	return Config.String(key)
}

// ConfigInt returns the int value for the given key.
func ConfigInt(key string) int {
	return Config.Int(key)
}

// ConfigInt64 returns the int64 value for the given key.
func ConfigInt64(key string) int64 {
	return Config.Int64(key)
}

// ConfigFloat64 returns the float64 value for the given key.
func ConfigFloat64(key string) float64 {
	return Config.Float64(key)
}

// ConfigBool returns the bool value for the given key.
func ConfigBool(key string) bool {
	return Config.Bool(key)
}

// ConfigDuration returns the duration value for the given key.
// Duration strings like "5m", "1h", "30s" are parsed automatically.
func ConfigDuration(key string) time.Duration {
	return Config.Duration(key)
}

// ConfigMustDuration returns the duration value for the given key.
// It panics if the key doesn't exist or the value cannot be parsed.
func ConfigMustDuration(key string) time.Duration {
	return Config.MustDuration(key)
}

// ConfigStrings returns the string slice value for the given key.
func ConfigStrings(key string) []string {
	return Config.Strings(key)
}

// ConfigBytes returns the byte slice value for the given key.
func ConfigBytes(key string) []byte {
	return Config.Bytes(key)
}

// ConfigStringMap returns the string map value for the given key.
func ConfigStringMap(key string) map[string]string {
	return Config.StringMap(key)
}

// ConfigExists checks if the given key exists in the configuration.
func ConfigExists(key string) bool {
	return Config.Exists(key)
}

// ConfigAll returns all configuration as a map.
func ConfigAll() map[string]interface{} {
	return Config.All()
}

// Injects request scoped configuration from plugins.
func configInterceptor(injectors []ConfigInjector) func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (resp any, err error) {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (resp any, err error) {
		return handler(injectConfigs(ctx, injectors), req)
	}
}

//nolint:fatcontext // Lint complains about using context in a loop.
func injectConfigs(ctx context.Context, injectors []ConfigInjector) context.Context {
	ctx = serverutil.WithAddress(ctx, Config.String("address"))
	for _, injector := range injectors {
		ctx = injector(ctx)
	}
	return ctx
}

// registerCoreConfigKeys registers all core Prefab configuration keys with their defaults.
// This is called from init() before any config loading happens.
func registerCoreConfigKeys() {
	registerServerAndTLSConfigKeys()
	registerSecurityConfigKeys()
	config.RegisterConfigKeys(
		ConfigKeyInfo{
			Key: "server.exposeErrorDetails",
			Description: "Return the full text of errors to clients (gRPC, gRPC Gateway and JSON handler " +
				"responses), including wrapped errors. Development only: discloses internal details",
			Type:    "bool",
			Default: false,
		},
		ConfigKeyInfo{
			Key: csrfSigningKeySpec.SigningKeysConfigKey(),
			Description: "List form of server.csrfSigningKey, for rotating the key: a list, or comma-separated in " +
				"the environment. The first key signs, all verify. Set only one of the two",
			Type:   "[]string",
			Secret: true,
		},
		ConfigKeyInfo{
			Key:         ephemeralSigningKeysConfigKey,
			Description: "Development only: generate random per-process signing keys for any signing key that is not set",
			Type:        "bool",
			Default:     "false",
		},
	)
}

// registerServerAndTLSConfigKeys registers general server and TLS configuration keys.
func registerServerAndTLSConfigKeys() {
	config.RegisterConfigKeys(
		// General server configuration
		ConfigKeyInfo{
			Key:         "name",
			Description: "User-facing name that identifies the service",
			Type:        "string",
			Default:     "Prefab Server",
		},
		ConfigKeyInfo{
			Key:         "address",
			Description: "External address for the service (used in URL construction)",
			Type:        "string",
			Default:     "http://" + net.JoinHostPort(defaultHost, defaultPort),
		},

		// Server configuration
		ConfigKeyInfo{
			Key:         "server.host",
			Description: "Host to bind the server to",
			Type:        "string",
			Default:     defaultHost,
		},
		ConfigKeyInfo{
			Key:         "server.port",
			Description: "Port to bind the server to",
			Type:        "int",
			Default:     defaultPort,
		},
		ConfigKeyInfo{
			Key:         "server.incomingHeaders",
			Description: "Safe-list of headers to forward to gRPC services",
			Type:        "[]string",
		},
		ConfigKeyInfo{
			Key:         "server.maxMsgSizeBytes",
			Description: "Maximum gRPC message size in bytes",
			Type:        "int",
		},
		ConfigKeyInfo{
			Key:         "server.csrfSigningKey",
			Description: "Key used to sign CSRF tokens (at least 32 random bytes). Always a single key; see server.csrfSigningKeys for a list",
			Type:        "string",
			Secret:      true,
		},

		// HTTP server limits
		ConfigKeyInfo{
			Key:         "server.readHeaderTimeout",
			Description: "Time allowed for a client to send request headers (0 disables)",
			Type:        "duration",
			Default:     defaultReadHeaderTimeout.String(),
		},
		ConfigKeyInfo{
			Key:         "server.readTimeout",
			Description: "Hard limit for reading a whole request; 0 (default) means none. Non-zero cuts off uploads and client streams",
			Type:        "duration",
		},
		ConfigKeyInfo{
			Key:         "server.writeTimeout",
			Description: "Hard limit for writing a response; 0 (default) means none. Non-zero cuts off SSE and gRPC streams",
			Type:        "duration",
		},
		ConfigKeyInfo{
			Key:         "server.idleTimeout",
			Description: "Time an idle keep-alive connection is kept open (0 disables)",
			Type:        "duration",
			Default:     defaultIdleTimeout.String(),
		},
		ConfigKeyInfo{
			Key:         "server.shutdownGracePeriod",
			Description: "Time Shutdown allows in-flight HTTP requests to finish, and then again for plugins to shut down (must be positive)",
			Type:        "duration",
			Default:     defaultShutdownGracePeriod.String(),
		},
		ConfigKeyInfo{
			Key:         "server.maxHeaderBytes",
			Description: "Maximum size of request headers in bytes (whole number, at least 4096)",
			Type:        "int",
			Default:     defaultMaxHeaderBytes,
		},

		// TLS configuration
		ConfigKeyInfo{
			Key:         "server.tls.minVersion",
			Description: `Minimum TLS version: "1.3", or "1.2" to also accept TLS 1.2 clients (classical key exchange only)`,
			Type:        "string",
			Default:     "1.3",
		},
		ConfigKeyInfo{
			Key:         "server.tls.certFile",
			Description: "Path to TLS certificate file",
			Type:        "string",
		},
		ConfigKeyInfo{
			Key:         "server.tls.keyFile",
			Description: "Path to TLS key file",
			Type:        "string",
		},
	)
}

// registerSecurityConfigKeys registers security headers and CORS configuration keys.
func registerSecurityConfigKeys() {
	// Old spelling, still read when the new key is not set.
	config.RegisterDeprecatedKey("server.security.xFramesOptions", "server.security.xFrameOptions")

	config.RegisterConfigKeys(
		// Security headers configuration
		ConfigKeyInfo{
			Key:         "server.security.xFrameOptions",
			Description: "X-Frame-Options header: DENY, SAMEORIGIN (default) or NONE to send no header",
			Type:        "string",
		},
		ConfigKeyInfo{
			Key:         "server.security.hstsExpiration",
			Description: "HSTS max-age, a duration with a unit (8760h). Unset: 1 year when the server terminates TLS, otherwise off. 0 turns HSTS off",
			Type:        "duration",
		},
		ConfigKeyInfo{
			Key:         "server.security.hstsIncludeSubdomains",
			Description: "Add includeSubDomains to HSTS (off by default; required for hstsPreload)",
			Type:        "bool",
		},
		ConfigKeyInfo{
			Key:         "server.security.hstsPreload",
			Description: "Enable HSTS preload",
			Type:        "bool",
		},

		ConfigKeyInfo{
			Key:         "server.security.contentSecurityPolicy",
			Description: "Content-Security-Policy header value (not sent when empty)",
			Type:        "string",
		},
		ConfigKeyInfo{
			Key:         "server.security.crossOriginOpenerPolicy",
			Description: "Cross-Origin-Opener-Policy header value (not sent when empty)",
			Type:        "string",
		},
		ConfigKeyInfo{
			Key:         "server.security.crossOriginResourcePolicy",
			Description: "Cross-Origin-Resource-Policy header value (not sent when empty)",
			Type:        "string",
		},
		ConfigKeyInfo{
			Key:         "server.security.permissionsPolicy",
			Description: "Permissions-Policy header value (not sent when empty)",
			Type:        "string",
		},

		// CORS configuration
		ConfigKeyInfo{
			Key:         "server.security.corsOrigins",
			Description: "Allowed CORS origins",
			Type:        "[]string",
		},
		ConfigKeyInfo{
			Key:         "server.security.corsAllowMethods",
			Description: "Allowed CORS methods",
			Type:        "[]string",
		},
		ConfigKeyInfo{
			Key:         "server.security.corsAllowHeaders",
			Description: "Allowed CORS headers",
			Type:        "[]string",
		},
		ConfigKeyInfo{
			Key:         "server.security.corsExposeHeaders",
			Description: "CORS headers to expose to the browser",
			Type:        "[]string",
		},
		ConfigKeyInfo{
			Key:         "server.security.corsAllowCredentials",
			Description: "Allow credentials in CORS requests",
			Type:        "bool",
		},
		ConfigKeyInfo{
			Key:         "server.security.corsMaxAge",
			Description: "CORS preflight cache duration",
			Type:        "duration",
		},
	)
}
