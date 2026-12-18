# Configuring Prefab

Prefab provides multiple ways to configure your server:

1. Configuration files (YAML)
2. Environment variables
3. Functional options when creating the server

All configuration is managed through a global `prefab.Config` instance powered by [Koanf](https://github.com/knadh/koanf), which provides a flexible, layered configuration system.

## Configuration Hierarchy

Configuration is **process-global** and loaded eagerly. Sources are applied in this order (later sources override earlier ones):

1. **Prefab's built-in defaults** - Loaded in `init()`, sensible defaults for all prefab settings
2. **Auto-discovered `prefab.yaml`** - Loaded in `init()`, automatically found by searching up the directory tree
3. **Environment variables** - Loaded in `init()`, using the `PF__` prefix
4. **Application defaults** - Loaded via `LoadConfigDefaults()` before creating server
5. **Additional config files** - Loaded via `LoadConfigFile()` before creating server
6. **Functional options** - Options like `WithPort(8080)` applied during server construction

Sources 4 and 5 are loaded after the environment and therefore override it. Call
`LoadConfigEnv()` after them if environment variables should win; see
[Keeping the environment above your own config files](#keeping-the-environment-above-your-own-config-files).

**Important**: Call `LoadConfigDefaults()` and `LoadConfigFile()` **before** creating the server:

```go
// Load config first
prefab.LoadConfigDefaults(map[string]interface{}{
    "myapp.setting": "value",
})
prefab.LoadConfigFile("./app.yaml")

// Then create server
s := prefab.New()

// Config is available
value := prefab.ConfigString("myapp.setting")
```

For testable code, prefer **dependency injection** of config values rather than directly reading from the global config in your business logic.

## Configuration Files

### Auto-Discovery

Prefab automatically searches for a `prefab.yaml` file starting in the current directory and walking up the directory tree. This file is loaded automatically.

```yaml
# prefab.yaml
server:
  host: 0.0.0.0
  port: 8080

auth:
  # signingKey is a secret: supply it with PF__AUTH__SIGNING_KEY rather than
  # committing it. Generate one with `openssl rand -hex 32`.
  expiration: 24h

email:
  from: noreply@example.com
  smtp:
    host: smtp.example.com
    port: 587
    username: user
    password: pass
```

### Additional Config Files

You can load additional configuration files using `LoadConfigFile()` before creating the server:

```go
prefab.LoadConfigFile("./config.yaml")
prefab.LoadConfigFile("./secrets.yaml")  // Can load multiple files

s := prefab.New()
```

This is useful for:
- Separating application config from prefab config
- Loading environment-specific config files
- Keeping secrets in a separate file

## Environment Variables

Prefab automatically reads configuration from environment variables with the `PF__` prefix.

### Naming Convention

Environment variables use the `PF__` prefix and are transformed to dot notation config keys.

**Double underscores (`__`)** separate nested config levels:

| Config Key | Environment Variable |
|------------|---------------------|
| `server.host` | `PF__SERVER__HOST` |
| `server.port` | `PF__SERVER__PORT` |
| `auth.signingKey` | `PF__AUTH__SIGNING_KEY` |
| `auth.google.id` | `PF__AUTH__GOOGLE__ID` |
| `myapp.database.host` | `PF__MYAPP__DATABASE__HOST` |

**Single underscores (`_`)** within a segment are converted to camelCase:

| Environment Variable | Config Key |
|---------------------|------------|
| `PF__SERVER__INCOMING_HEADERS` | `server.incomingHeaders` |
| `PF__MY_APP__CACHE_INTERVAL` | `myApp.cacheInterval` |
| `PF__FOO_BAR__BAZ` | `fooBar.baz` |

**⚠️ Important**: Understand how environment variables map to config keys:

```bash
# If your YAML has camelCase keys:
# myapp:
#   maxRetries: 3

# Then the env var needs underscores before capitals:
export PF__MYAPP__MAX_RETRIES=5  # Correct - maps to myapp.maxRetries

# If your YAML has all lowercase:
# myapp:
#   maxretries: 3

# Then the env var has no underscores:
export PF__MYAPP__MAXRETRIES=5  # Correct - maps to myapp.maxretries
```

**Best practice**: Use snake_case keys in YAML to avoid confusion:

```yaml
# Recommended - snake_case in YAML
myapp:
  max_retries: 3        # Becomes maxRetries internally
                        # Env var: PF__MYAPP__MAX_RETRIES

# This way the YAML structure matches the env var structure
```

**Key insight**: YAML snake_case converts to camelCase internally, which is why using snake_case in YAML is recommended:
- YAML: `max_retries: 3`
- Internal key: `maxRetries`
- Env var: `PF__MYAPP__MAX_RETRIES` (underscores convert to camelCase)
- Code: `ConfigInt("myapp.maxRetries")`

This way the YAML structure matches the environment variable structure.

### Lists

An environment variable holds one string. For a key that is registered with
the type `[]string`, Prefab splits the value on commas, trims spaces around
each item and drops empty items:

```bash
export PF__SERVER__SECURITY__CORS_ORIGINS="https://app.example.com,https://admin.example.com"
export PF__SERVER__INCOMING_HEADERS="x-tenant, x-request-id"
export PF__AUTH__REDIRECT_ALLOWLIST="https://app.example.com"
```

```go
prefab.ConfigStrings("server.security.corsOrigins")
// []string{"https://app.example.com", "https://admin.example.com"}
```

- The environment value replaces the whole list from `prefab.yaml`; lists are
  not merged. An empty value (`PF__SERVER__SECURITY__CORS_ORIGINS=""`) gives an
  empty list.
- Only keys registered as `[]string` are split. Every other value, including
  secrets and keys that are not registered, is kept as one string, so a comma
  in `PF__AUTH__SIGNING_KEY` is safe.
- An item cannot contain a comma. Use a YAML file for such values.
- List keys built into Prefab and its plugins: `server.incomingHeaders`,
  `server.security.corsOrigins`, `server.security.corsAllowMethods`,
  `server.security.corsAllowHeaders`, `server.security.corsExposeHeaders`,
  `auth.redirectAllowlist`, `templates.dirs`, `upload.validTypes`.

To get the same behavior for your own list settings, register the key with its
type in an `init()` function (or otherwise before the first read):

```go
func init() {
    prefab.RegisterConfigKey(prefab.ConfigKeyInfo{
        Key:         "myapp.allowedHosts",
        Description: "Hosts the app may call",
        Type:        "[]string",
    })
}

// PF__MYAPP__ALLOWED_HOSTS="a.example.com,b.example.com"
hosts := prefab.ConfigStrings("myapp.allowedHosts")
```

Without the registration `ConfigStrings` returns an empty list for a value that
came from the environment, because the value is a single string. The type is
matched without regard to case, and a deprecated alias of a list key
(`prefab.RegisterDeprecatedKey`) is split like the key it replaces.

One edge case: if a source loaded after the environment sets a list key to a
*string* that is character-for-character the same as the environment value,
Prefab cannot tell the two apart and splits it. Write lists as YAML lists in
files.

### Keeping the environment above your own config files

The environment is read once, when the program starts. Anything loaded
afterwards with `prefab.LoadConfigFile` or `prefab.LoadConfigDefaults`
overrides it. If environment variables should override your application's
config file, load the environment again with `prefab.LoadConfigEnv`:

```go
prefab.LoadConfigFile("./app.yaml")
prefab.LoadConfigEnv() // PF__ variables now override app.yaml
s := prefab.New()
```

Use `prefab.LoadConfigEnv` rather than loading koanf's `env.Provider` into
`prefab.Config` yourself. The plain provider stores every value as a single
string, so list keys such as `server.security.corsOrigins` read as empty lists
afterwards. Prefab repairs that when the server is built (`prefab.New`) and
whenever a config key is registered, but code that reads the list in between
(a plugin constructor, for example) sees an empty list.

### Example

```bash
# Prefab configuration
export PF__SERVER__PORT=9000
export PF__AUTH__SIGNING_KEY="$(openssl rand -hex 32)"  # generate once, keep it in your secret store
export PF__AUTH__GOOGLE__ID=google-client-id
export PF__AUTH__GOOGLE__SECRET=google-client-secret

# Your application configuration
export PF__MYAPP__DATABASE__HOST=prod-db.example.com
export PF__MYAPP__CACHE_REFRESH_INTERVAL=10m
```

## Functional Options

The most direct way to configure Prefab is with functional options:

```go
s := prefab.New(
    prefab.WithHost("0.0.0.0"),
    prefab.WithPort(8080),
    prefab.WithHTTPHandler("/custom", myHandler),
    prefab.WithStaticFiles("/static/", "./static/"),
    prefab.WithPlugin(myPlugin),
)
```

`prefab.WithListener(ln)` serves on a `net.Listener` that you have already
opened, instead of binding `server.host`:`server.port` (both are then ignored
and taken from the listener). The gateway's loopback connection and SSE
streams dial the listener's address, so use a TCP or Unix socket listener. It
is meant for socket activation and for tests, which can bind `127.0.0.1:0` and
keep the port from the moment it is allocated:

```go
ln, err := net.Listen("tcp", "127.0.0.1:0")
if err != nil {
    return err
}
s := prefab.New(prefab.WithListener(ln)) // the server closes ln when Start returns
```

Functional options override all other configuration sources and are useful for:
- Programmatic configuration
- Testing scenarios
- Values that should never come from config files (like handlers or plugins)

## Extending Configuration for Your Application

One of Prefab's key features is that applications can easily add their own configuration using the same system. This allows your application to benefit from the same YAML/env/functional option support.

### 1. Define Configuration Defaults

Use `LoadConfigDefaults()` to set default values for your application before creating the server:

```go
prefab.LoadConfigDefaults(map[string]interface{}{
    "myapp.database.host": "localhost",
    "myapp.database.port": 5432,
    "myapp.database.name": "myapp_dev",
    "myapp.cacheRefreshInterval": "5m",
    "myapp.maxRetries": 3,
    "myapp.enableFeatureX": false,
})

s := prefab.New()
```

### 2. Add Configuration to YAML Files

Create a config file with your application settings:

```yaml
# config.yaml or prefab.yaml
server:
  port: 8080

# Your application configuration
myapp:
  database:
    host: localhost
    port: 5432
    name: myapp_production

  cacheRefreshInterval: 10m
  maxRetries: 5
  enableFeatureX: true

  features:
    experimental: false
    betaAccess: true
```

Load it before creating the server:

```go
prefab.LoadConfigFile("./config.yaml")

s := prefab.New()

// Config is available
dbHost := prefab.ConfigString("myapp.database.host")
```

### 3. Override with Environment Variables

Users can override any configuration with environment variables:

```bash
export PF__MYAPP__DATABASE__HOST=prod-db.example.com
export PF__MYAPP__CACHE_REFRESH_INTERVAL=15m
export PF__MYAPP__ENABLE_FEATURE_X=true
```

### 4. Access Configuration in Your Code

Access your configuration anywhere using the global `prefab.Config` instance:

```go
import "github.com/dpup/prefab"

func setupDatabase() {
    host := prefab.ConfigString("myapp.database.host")
    port := prefab.ConfigInt("myapp.database.port")
    dbName := prefab.ConfigString("myapp.database.name")

    // Connect to database...
}

func startCacheRefresher() {
    interval := prefab.ConfigDuration("myapp.cacheRefreshInterval")
    ticker := time.NewTicker(interval)
    // ...
}

func isFeatureEnabled() bool {
    return prefab.ConfigBool("myapp.enableFeatureX")
}
```

### Configuration Access Methods

Prefab provides convenient helper functions for accessing configuration:

```go
// String values
apiKey := prefab.ConfigString("myapp.apiKey")

// Numeric values
port := prefab.ConfigInt("myapp.port")
timeout := prefab.ConfigInt64("myapp.timeout")
ratio := prefab.ConfigFloat64("myapp.ratio")

// Boolean values
enabled := prefab.ConfigBool("myapp.featureEnabled")

// Duration values (parses "5m", "1h", "30s", etc.)
interval := prefab.ConfigDuration("myapp.refreshInterval")
// Or require a duration (panics if missing or invalid)
required := prefab.ConfigMustDuration("myapp.required")

// String slices
hosts := prefab.ConfigStrings("myapp.allowedHosts")

// Byte slices
secret := prefab.ConfigBytes("myapp.secret")

// Maps and nested structures
dbConfig := prefab.ConfigStringMap("myapp.database")

// Check if a key exists
if prefab.ConfigExists("myapp.optionalFeature") {
    // ...
}

// Get all config as a map
allConfig := prefab.ConfigAll()

// Advanced: Access the underlying koanf instance directly
prefab.Config.Unmarshal("myapp.database", &myDatabaseConfig)
```

### Complete Example

Here's a complete example showing recommended patterns:

```go
package main

import (
    "log"
    "time"

    "github.com/dpup/prefab"
)

func main() {
    // 1. Set application defaults
    prefab.LoadConfigDefaults(map[string]interface{}{
        "myapp.database.host": "localhost",
        "myapp.database.port": 5432,
        "myapp.cacheRefreshInterval": "5m",
        "myapp.maxRetries": 3,
    })

    // 2. Load environment-specific config
    prefab.LoadConfigFile("./config.yaml")

    // 3. Create server with plugins
    s := prefab.New(
        prefab.WithPlugin(auth.Plugin()),
    )

    // 4. Validate required configuration on startup
    validateConfig()

    // 5. Use config throughout your application
    startBackgroundJobs()

    // 6. Start the server
    if err := s.Start(); err != nil {
        log.Fatal(err)
    }
}

func validateConfig() {
    required := []string{
        "myapp.database.host",
        "myapp.database.name",
    }

    for _, key := range required {
        if !prefab.ConfigExists(key) {
            log.Fatalf("Required configuration missing: %s", key)
        }
    }
}

func startBackgroundJobs() {
    interval := prefab.ConfigDuration("myapp.cacheRefreshInterval")
    go func() {
        ticker := time.NewTicker(interval)
        for range ticker.C {
            refreshCache()
        }
    }()
}

func refreshCache() {
    // Implementation...
}
```

## Configuration and Testability

Configuration in Prefab is **process-global** by design. For testable code:

**❌ Don't** read config directly in business logic:

```go
func ProcessOrder(order Order) error {
    // Hard to test - coupled to global config
    timeout := prefab.ConfigDuration("myapp.orderTimeout")
    return processWithTimeout(order, timeout)
}
```

**✅ Do** inject config values as dependencies:

```go
type OrderProcessor struct {
    timeout time.Duration
}

func NewOrderProcessor() *OrderProcessor {
    return &OrderProcessor{
        timeout: prefab.ConfigDuration("myapp.orderTimeout"),
    }
}

func (p *OrderProcessor) ProcessOrder(order Order) error {
    // Easy to test - timeout can be injected in tests
    return processWithTimeout(order, p.timeout)
}
```

This makes your code testable without needing to manipulate global state.

## Best Practices

### 1. Use Consistent Namespacing

Always prefix your application configuration with a consistent namespace to avoid conflicts:

```yaml
# Good
myapp:
  database:
    host: localhost

# Bad - conflicts with prefab's server config
server:
  myCustomSetting: value
```

### 2. Provide Sensible Defaults

Use `LoadConfigDefaults()` to ensure your application can run with minimal configuration:

```go
prefab.LoadConfigDefaults(map[string]interface{}{
    "myapp.timeout": "30s",
    "myapp.maxConnections": 100,
})
```

### 3. Use Duration Strings

For time-based configuration, use duration strings rather than raw numbers:

```yaml
# Good - clear and explicit
myapp:
  timeout: 30s
  refreshInterval: 5m

# Bad - what unit is this?
myapp:
  timeout: 30
  refreshInterval: 300
```

### 4. Document Your Configuration

Add comments to your YAML files and maintain a configuration reference:

```yaml
myapp:
  # Database connection settings
  database:
    host: localhost  # Database hostname or IP
    port: 5432       # Database port (default: 5432)

  # How often to refresh the cache (default: 5m)
  cacheRefreshInterval: 5m
```

### 5. Separate Secrets

Keep secrets in a separate file that's not checked into version control:

```go
prefab.LoadConfigFile("./config.yaml")      // Checked into git
prefab.LoadConfigFile("./secrets.yaml")     // Not in git (.gitignore)

s := prefab.New()
```

Or use environment variables for secrets in production:

```bash
export PF__MYAPP__DATABASE__PASSWORD=supersecret
export PF__AUTH__SIGNING_KEY="$(openssl rand -hex 32)"  # generate once, keep it in your secret store
```

Signing keys (`auth.signingKey`, `auth.magiclink.signingKey`,
`server.csrfSigningKey`) must be at least 32 random bytes. The server refuses to
start with a missing, short, sample or placeholder key; see
[Signing keys](security.md#signing-keys).

Each signing key also has a list form, of which the first key signs and all
verify, so that a key can be replaced without signing users out. The list
form is a separate, plural key (`auth.signingKeys`, `auth.magiclink.signingKeys`,
`server.csrfSigningKeys`, `oauth.consentSigningKeys`), because the singular
one is always a single key in which a comma is part of the key:

```bash
export PF__AUTH__SIGNING_KEYS="<new key>,<old key>"   # instead of PF__AUTH__SIGNING_KEY
```

See [Rotating a signing key](security.md#rotating-a-signing-key) for the
order of the steps.

### 6. Validate Configuration on Startup

Don't wait for runtime errors - validate configuration when the server starts:

```go
if !prefab.ConfigExists("myapp.requiredSetting") {
    log.Fatal("myapp.requiredSetting is required")
}

if prefab.ConfigInt("myapp.maxRetries") < 1 {
    log.Fatal("myapp.maxRetries must be at least 1")
}
```

## Common Configuration Options

### Server Configuration

```yaml
server:
  host: 0.0.0.0  # Server bind address
  port: 8080     # Server port

  # HTTP server limits (defaults shown). See docs/security.md before setting
  # readTimeout or writeTimeout: they cut off SSE, gRPC streams and uploads.
  readHeaderTimeout: 10s
  idleTimeout: 120s
  maxHeaderBytes: 1048576
  readTimeout: 0
  writeTimeout: 0

  # Graceful shutdown: time for in-flight HTTP requests to finish, then the
  # same again for plugins (event bus, work queue) to drain. Shutdown takes at
  # most twice this value.
  shutdownGracePeriod: 2s

  tls:
    certFile: ./certs/cert.pem
    keyFile: ./certs/key.pem
    # Minimum TLS version. Default "1.3". Set "1.2" only for clients that
    # cannot do TLS 1.3 (they get a classical key exchange). Keep the quotes:
    # unquoted 1.20 is the number 1.2.
    # minVersion: "1.2"

  # Development only: return full error text (including wrapped errors) in
  # gRPC, gRPC Gateway and JSON handler responses instead of the client-safe
  # message. Defaults to false.
  exposeErrorDetails: false

  security:
    xFrameOptions: DENY  # X-Frame-Options: DENY, SAMEORIGIN (default) or NONE

    # CORS settings
    corsOrigins:
      - https://app.example.com
    corsAllowMethods:
      - GET
      - POST
    corsAllowHeaders:
      - x-csrf-protection
    corsAllowCredentials: true
    corsMaxAge: 72h

    # HSTS settings. Unset: one year (without includeSubDomains) when TLS is
    # enabled above, otherwise off. 0 turns HSTS off. Durations need a unit.
    hstsExpiration: 8760h
    hstsIncludeSubdomains: true  # opt-in; required for hstsPreload
    hstsPreload: true

    # Off unless set.
    contentSecurityPolicy: "default-src 'self'; frame-ancestors 'none'"
    crossOriginOpenerPolicy: same-origin
    crossOriginResourcePolicy: same-origin
    permissionsPolicy: "camera=(), microphone=(), geolocation=()"

    # Cookie security. Leave unset when `address` is an https URL or the
    # server terminates TLS itself. Set true behind a TLS-terminating proxy
    # when `address` is not https; set false only for plain-http deployments.
    # secureCookies: true
```

`address` matters for cookies: with an `https://` address cookies are `Secure`
and use the `__Host-` name prefix. An `http://` address yields non-`Secure`
cookies only for localhost; for any other host cookies are `Secure` (with a
startup warning) unless `server.security.secureCookies` is set explicitly. See
[Security: Cookies](security.md#cookies).

See [security.md](security.md) for what each header does and for recommended
values.

### Authentication Configuration

```yaml
auth:
  # signingKey: required, at least 32 random bytes. Set PF__AUTH__SIGNING_KEY.
  expiration: 24h             # Token expiration time
  
  # Google OAuth settings
  google:
    id: your-google-client-id
    secret: your-google-client-secret
    redirectURI: https://your-app.com/auth/google/callback
```

### Email Configuration

```yaml
email:
  from: noreply@example.com
  smtp:
    host: smtp.example.com
    port: 587
    username: user
    password: pass
    # Optional. Defaults shown.
    # requireTLS: true
    # tlsMode: auto
```

| Key | Env | Default | Description |
| --- | --- | --- | --- |
| `email.smtp.requireTLS` | `PF__EMAIL__SMTP__REQUIRE_TLS` | `true` | Only send over a TLS connection whose certificate verifies for `email.smtp.host`. Credentials and message content are never sent before the handshake completes; if TLS cannot be established the send fails. |
| `email.smtp.tlsMode` | `PF__EMAIL__SMTP__TLS_MODE` | `auto` | `auto`: implicit TLS when the port is 465, STARTTLS otherwise. `starttls`: always STARTTLS. `implicit`: TLS from the first byte, for SMTPS on a port other than 465. Any other value is a startup error. |

TLS 1.2 is the minimum version. The certificate is checked against the system
roots; for a relay with a certificate from a private CA use
`email.WithRootCAs(pool)`. There is no option to skip certificate verification.

For a local development SMTP server without TLS (MailHog, Mailpit), opt out
explicitly:

```yaml
email:
  from: dev@example.com
  smtp:
    host: localhost
    port: 1025
    requireTLS: false   # development only: mail may be sent in plain text
```

With `requireTLS: false` a warning is logged at startup and on every send, and
STARTTLS is still used when the server offers it (with certificate
verification). Credentials are not protected by this mode on their own account:
if `username` and `password` are set and the host is anything other than
`localhost` or a loopback address, the plugin still insists on an encrypted
connection and otherwise fails with `email: credentials configured but
connection is not encrypted` without starting any authentication exchange.
Leave the credentials out for a development server.

`username` and `password` are optional in every mode, as a pair (both or
neither), so a relay that authorizes by network address works without them.

**Key spelling is checked.** A key under `email.smtp` that differs from a known
key only in case or separators is a startup error naming the correct spelling,
because a transport-security setting that is silently ignored fails open:

| Written | Result |
| --- | --- |
| `PF__EMAIL__SMTP__REQUIRE_TLS` (maps to `email.smtp.requireTls`) | accepted |
| `email.smtp.requireTLS` or `email.smtp.requireTls` in a file | accepted |
| `PF__EMAIL__SMTP__REQUIRETLS`, `PF__EMAIL__SMTP__REQUIRE__TLS`, `email.smtp.require_tls`, `email.smtp.RequireTLS` | startup error |
| `PF__EMAIL__SMTP__TLSMODE`, `email.smtp.tlsmode`, `email.smtp.tls_mode` | startup error |

`email.smtp.requireTLS` and `email.smtp.requireTls` are two spellings of one
setting, and environment variables do not replace a file key that is spelled
differently. If both are present they must agree; if they disagree startup
fails rather than picking one. A config file whose value should be overridable
with `PF__EMAIL__SMTP__REQUIRE_TLS` must therefore spell the key `requireTls`.
A value that is not a boolean (`requireTLS: nope`) is also a startup error.

The SMTP sender does not support internationalized addresses (SMTPUTF8) or
internationalized domain names; such recipients are rejected with an error. Use
the `xn--` form of the domain.

The client identifies itself in `EHLO` with the host of the server's `address`
setting, or `localhost`, never the machine's host name, and `Message-ID` uses
the domain of the from address.

## Configuration Validation

Prefab automatically validates critical configuration values at server startup to catch misconfigurations early.

### Automatic Validation

When you call `prefab.New()`, the following validations are performed:

- **server.port**: Must be between 1 and 65535
- **server.host**: Cannot be empty
- **server.maxMsgSizeBytes**: Must be positive if set
- **server.readHeaderTimeout**, **server.readTimeout**, **server.writeTimeout**, **server.idleTimeout**: `0` or a non-negative duration with a unit (`10s`); a bare number is rejected
- **server.shutdownGracePeriod**: A positive duration with a unit (`10s`); `0`, a negative value or a bare number is rejected
- **server.maxHeaderBytes**: A whole number of bytes, at least 4096 (`1MB` is rejected)
- **server.tls.minVersion**: Must be `"1.3"` (the default) or `"1.2"`. Only checked when TLS is enabled. Quote it in YAML: an unquoted `1.20` is read as the number 1.2
- **server.security.hstsExpiration**: `0` (turns HSTS off) or a duration of at least `1s` with a unit, such as `8760h`. `31536000` and `1y` are rejected
- **server.security.hstsPreload**: Requires `hstsIncludeSubdomains: true` and an expiration of at least one year
- **server.security.xFrameOptions**: Must be `DENY`, `SAMEORIGIN` or `NONE`. If the deprecated `xFramesOptions` is also set, both must have the same value
- **server.security.corsMaxAge**: `0` or a duration of at least `1s` with a unit
- **server.security.secureCookies**: Must be a boolean (`true`/`false`) if set (an
  empty value counts as unset)

For these keys, a key that is present but empty (`idleTimeout:` with no value,
`""`, or an empty environment variable) is treated as not set and gets its
default. Use an explicit `0` or `NONE` to turn something off.
- **auth.expiration**: Must be positive if set

If any validation fails, the server will panic with a clear error message:

```
Configuration validation failed:
  - server.port: must be between 1 and 65535, got: 70000
  - auth.expiration: must be positive, got: -1h

Fix these errors in prefab.yaml or environment variables and try again.
```

### Required Configuration Values

Use the `ConfigMust*` functions to require configuration values:

```go
// Require a non-empty string
apiKey := prefab.ConfigMustString("myapp.apiKey",
    "Set PF__MYAPP__API_KEY environment variable")

// Require an integer within a range
timeout := prefab.ConfigMustInt("myapp.timeout", 1, 300)

// Require a duration within a range
interval := prefab.ConfigMustDurationRange("myapp.interval",
    time.Second, time.Hour)
```

These functions will panic at startup with helpful error messages if the configuration is missing or invalid.

### Custom Validation

You can add custom validation for your own configuration:

```go
func main() {
    // Validate your config after loading
    if !prefab.ConfigExists("myapp.apiKey") {
        panic("myapp.apiKey is required")
    }

    port := prefab.ConfigInt("myapp.database.port")
    if err := prefab.ValidatePort(port); err != nil {
        panic(fmt.Sprintf("myapp.database.port: %v", err))
    }

    // Now create the server
    s := prefab.New()
    // ...
}
```

### Available Validators

Prefab provides several validators you can use:

```go
// Validate a port number (1-65535)
err := prefab.ValidatePort(8080)

// Validate an integer range
err := prefab.ValidateIntRange(value, min, max)

// Validate a positive integer
err := prefab.ValidatePositiveInt(count)

// Validate a duration range
err := prefab.ValidateDurationRange(duration, min, max)

// Validate a positive duration
err := prefab.ValidatePositiveDuration(timeout)

// Validate a non-negative duration
err := prefab.ValidateNonNegativeDuration(delay)

// Validate a URL
err := prefab.ValidateURL("https://example.com")

// Validate a non-empty string
err := prefab.ValidateNonEmpty(name)
```