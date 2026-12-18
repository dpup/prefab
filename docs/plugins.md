# Prefab Plugins

Prefab uses a plugin architecture to provide modular functionality. Plugins are
server-scoped singletons that add features to the base server, expose
functionality for other plugins, or extend existing plugins.

## Plugin System Overview

Plugins in Prefab implement one or more interfaces:

- `prefab.Plugin`: The required base interface that provides a name for each plugin
- `prefab.DependentPlugin`: Allows plugins to specify other plugins they depend on
- `prefab.OptionalDependentPlugin`: Allows plugins to specify optional dependencies
- `prefab.InitializablePlugin`: Allows plugins to be initialized in dependency order
- `prefab.StartValidatorPlugin`: `ValidateStart(ctx)` is called after every plugin has been initialized and immediately before the server starts listening; returning an error aborts startup. Use it to check the assembled server (for example `prefab.ServerFromContext(ctx)` and `Server.GRPCServiceInfo()`)
- `prefab.OptionProvider`: Allows plugins to modify server behavior, add services, or handlers

### Registration order

Plugins can be passed to `prefab.WithPlugin` in any order. Two things follow the dependency graph (`Deps()`, and those `OptDeps()` that are registered) rather than the order of registration:

- `Init` is called on a plugin after the plugins it depends on.
- Request config injectors (`prefab.WithRequestConfig`) added by a plugin run after every injector of the plugins it depends on, directly or through other plugins. A plugin's injector can therefore read what its dependencies put in the request context.

Everything else runs in the order it was added: gRPC interceptors and HTTP handlers always, and injectors unless the rule below moves them. Injectors always run before interceptors and handlers, on unary RPCs, streaming RPCs and plain HTTP handlers alike.

The rule for injectors: when a plugin is registered before one of its dependencies, all of the dependency's injectors are moved up to just before the plugin's first injector. Nothing else moves and nothing moves later. A moved injector overtakes everything registered between the dependent plugin and it, including application injectors and plugins unrelated to both: with `d` depending on `a`, registering `d`, an application injector, an unrelated plugin `u`, then `a` runs the injectors as `a`, `d`, application, `u`. The ones that did not move keep their order.

An injector that the application adds itself with `prefab.WithRequestConfig` has no dependencies and is never moved, so add it after the plugins whose context it reads:

```go
s := prefab.New(
    prefab.WithPlugin(oauthPlugin),   // depends on auth; registered first, still runs after it
    prefab.WithPlugin(auth.Plugin()),
    prefab.WithRequestConfig(tenantFromBearer), // reads auth's and oauth's context, so it comes after both
)
```

In v0.7.0 and earlier, injectors ran strictly in registration order, and on v0.7.0 the oauth plugin lost its scopes when it was registered before the auth plugin. See the [upgrade guide](upgrading-0.7.md#behaviour-changes-scopes).

If you write a plugin:

- Name every plugin your injector, interceptor or handler needs in `Deps()` (or `OptDeps()`): that is what orders the injectors, and what makes a missing plugin a startup error.
- `Deps()` and `OptDeps()` are called while the server is built (`prefab.New`) as well as at start, so they must not depend on `Init` having run.
- Give the plugin a non-empty `Name()`. A plugin with an empty name cannot be told apart from the application, and its injectors are not ordered.

## Common Plugins

### Authentication (auth)

Provides authentication mechanisms through various providers:

```go
s := prefab.New(
    prefab.WithPlugin(auth.Plugin()),
    // Add at least one authentication provider
    prefab.WithPlugin(google.Plugin()),
    // Optional storage for token persistence
    prefab.WithPlugin(storage.Plugin(sqlite.New("auth.db"))),
)
```

The auth plugin signs identity tokens with `auth.signingKey`
(`PF__AUTH__SIGNING_KEY`), and the server does not start without a key of at
least 32 random bytes. For local development, add
`prefab.WithEphemeralSigningKeys()`. See [Signing keys](security.md#signing-keys).

Authentication providers include:

- Google OAuth (`google.Plugin()`)
- Magic Link email-based auth (`magiclink.Plugin()`)
- Password authentication (`pwdauth.Plugin()`)
- API Key authentication (`apikey.Plugin()`)
- Fake authentication for testing (`fakeauth.Plugin()`) - not for production use

### Authorization (authz)

Provides access control for RPC endpoints:

```go
s := prefab.New(
    prefab.WithPlugin(auth.Plugin()),
    prefab.WithPlugin(pwdauth.Plugin(...)),
    prefab.WithPlugin(authz.Plugin(
        authz.WithPolicy(authz.Allow, roleUser, authz.Action("resources.read")),
        authz.WithObjectFetcher("resource", fetchResource),
        authz.WithRoleDescriber("*", roleDescriber),
    )),
)
```

### Storage

Provides simple CRUD operations:

```go
s := prefab.New(
    prefab.WithPlugin(storage.Plugin(memstore.New())),
    // or
    prefab.WithPlugin(storage.Plugin(sqlite.New("data.db"))),
)
```

The SQLite and PostgreSQL stores build the table prefix, the PostgreSQL schema
and the names of models registered with `InitModel` into SQL. The schema must
match `^[A-Za-z_][A-Za-z0-9_]*$`; prefix and model name may contain only
letters, digits and underscores, and together must form a table name that
starts with a letter or underscore and is at most 63 bytes. A model cannot be
registered as `default`, the shared table. Anything else is rejected at
startup or registration with `storage.ErrInvalidIdentifier`. Prefer
`sqlite.SafeNew` and `postgres.SafeNew`, which return errors, to `New`, which
panics. A PostgreSQL connection failure is reported as a
`*postgres.ConnectError` with a fixed message and a category, never the
driver's text or any part of the connection string. See the [PostgreSQL README](../plugins/storage/postgres/README.md) for
details.

### Email

Enables sending emails (required for magic link authentication):

```go
s := prefab.New(
    prefab.WithPlugin(email.Plugin()),
)
```

Messages are described with the prefab-owned `email.Message` type:

```go
err := emailPlugin.Send(ctx, &email.Message{
    To:      []string{"user@example.com"},
    Subject: "Welcome!",
    HTML:    "<h1>Welcome</h1>",
})
```

Mail is only sent over a verified TLS connection (`email.smtp.requireTLS`,
default `true`): implicit TLS on port 465, mandatory STARTTLS on any other
port. See [Email Configuration](configuration.md#email-configuration).

Validate an address supplied by a user with `email.NormalizeAddress` and use
the value it returns; build `Name <addr>` strings with `email.FormatAddress`.
`email.Message` covers common cases only: for a custom `Message-ID`, `Date`,
`Sender` or `Return-Path`, repeated headers, several `Reply-To` addresses,
streaming attachments or inline images, implement `email.Sender` (with
`email.WithSender` the SMTP settings are not required). The SMTP sender does
not support internationalized addresses (SMTPUTF8/IDN).

### Templates

Provides templating for emails and other content:

```go
s := prefab.New(
    prefab.WithPlugin(templates.Plugin()),
)
```

Templates are parsed with `html/template` and receive your data as `.Data` and
a restricted view of configuration as `.Config`. Only `name` and `address` are
readable by default; expose more with `templates.exposeConfig` or
`templates.WithExposedConfig`:

```yaml
templates:
  exposeConfig:
    - app            # app.version, app.support.email, ...
    - auth.expiration
```

```html
<p>{{.Config.name}} v{{index .Config "app.version"}}</p>
```

How an entry is treated depends on whether it names a key or a prefix:

- **Registered secrets are never exposed.** Keys registered with
  `prefab.ConfigKeyInfo{Secret: true}` (prefab does this for `auth.signingKey`,
  `auth.magiclink.signingKey`, `auth.google.secret`, `email.smtp.password`,
  `server.csrfSigningKey`, `oauth.consentSigningKey` and the list form of each
  signing key, such as `auth.signingKeys`; do it for your own credentials)
  cannot be listed
  (startup error) and are skipped under a prefix.
- **An exact entry (`auth.expiration`) is exposed as it is**, without any check
  of its name or value. Only list keys whose values may appear in output.
- **A prefix entry (`app`) exposes the keys beneath it through a conservative
  filter**: keys whose name looks like a secret (`secret`, `password`, `pass`,
  `pwd`, `token`, `...Key`, `dsn`, `salt`, `pepper`, `webhook`, `cert`,
  `...Auth`, ignoring case and separators) or whose value looks like a
  credential (PEM block, URL with user information, `user:pass@host`,
  `password=`/`api_key=` parameters, `Basic`/`Bearer` values, common token
  prefixes) are skipped, and logged by name when templates load. Add an exact
  entry for a skipped key that is not a secret, such as `app.passwordResetUrl`.
- Only plain values (strings, numbers, booleans, lists and string-keyed maps of
  those) are exposed.
- The allow-list is fixed when the plugin is constructed; values are read on
  every `Render`.

`.Config` is a flat map keyed by the full dotted name: write
`{{index .Config "app.version"}}`, not `{{.Config.app.version}}`.

A template file that reads a literal key that is not exposed fails to load with
an error that names the template and the key; inside a `{{define}}` block this
is logged as a warning instead, since the dot may be other data. The check is
best effort (it does not see computed keys, or `.Config` reached through a
variable, `with`, `range`, a pipeline or `{{template}}`) and is not what
protects configuration: unexposed keys always render as empty. Pass anything
else a template needs through the data given to `Render`.

`Render` and `Load` are safe to call from any number of goroutines. Templates
are parsed into a new set that replaces the old one as a whole, so a render
always uses one complete set, and a `Load` that fails changes nothing.

`templates.alwaysParse: true` is a **development-only** setting (the default is
`false`): every `Render` re-reads and re-parses all template files, so edits
show up without a restart. That is a directory walk and a full parse per
render, and a template file that stops parsing makes every `Render` return the
error until it is fixed. A warning is logged at startup when it is enabled; do
not copy it into a production configuration.

## Creating Custom Plugins

To create a custom plugin:

```go
type myPlugin struct {
    // Plugin state
}

// Required: Plugin name for dependency resolution
func (p *myPlugin) Name() string {
    return "myplugin"
}

// Optional: Specify required dependencies
func (p *myPlugin) Deps() []string {
    return []string{"anotherplugin"}
}

// Optional: Add server options
func (p *myPlugin) ServerOptions() []prefab.ServerOption {
    return []prefab.ServerOption{
        // Register both halves so the plugin also covers streaming RPCs.
        // WithGRPCInterceptor alone only covers unary calls.
        prefab.WithGRPCInterceptors(p.interceptor, p.streamInterceptor),
    }
}

// Optional: Initialize plugin
func (p *myPlugin) Init(ctx context.Context, r *prefab.Registry) error {
    // Access other plugins via registry
    otherPlugin := r.Get("anotherplugin").(AnotherPlugin)
    return nil
}

// Add to server
s := prefab.New(
    prefab.WithPlugin(&myPlugin{}),
)
```

A plugin that signs something of its own can base its key on the server's CSRF signing key: `prefab.CSRFSigningKeyFromContext(ctx)`, called with the context `Init` receives, returns the key the server actually uses (set with `prefab.WithCSRFSigningKey` or `server.csrfSigningKey`), or nil if there is none. Do not sign with it directly; derive a purpose-specific key from it, for example an HMAC of a fixed label. When the CSRF key is being rotated there are several: `prefab.CSRFSigningKeysFromContext(ctx)` returns all of them, the signing key first. Derive a key from each, sign with the first and verify with all, and what the plugin signed survives the rotation.

## Registering Plugin Configuration

Plugins should register their configuration keys to enable typo detection and validation. Register keys in an `init()` function:

```go
package myplugin

import "github.com/dpup/prefab"

const PluginName = "myplugin"

func init() {
    prefab.RegisterConfigKeys(
        prefab.ConfigKeyInfo{
            Key:         "myplugin.apiKey",
            Description: "API key for external service",
            Type:        "string",
            Secret:      true, // never exposed to templates
        },
        prefab.ConfigKeyInfo{
            Key:         "myplugin.timeout",
            Description: "Request timeout",
            Type:        "duration",
        },
    )
}

func Plugin() *MyPlugin {
    return &MyPlugin{
        apiKey:  prefab.ConfigString("myplugin.apiKey"),
        timeout: prefab.ConfigDuration("myplugin.timeout"),
    }
}
```

Prefab will automatically validate loaded config keys at startup and warn about potential typos or unknown keys, helping users catch configuration errors early.
