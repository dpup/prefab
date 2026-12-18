# Templates

The templates plugin provides Go HTML template rendering (`html/template`, auto-escaping) with access to an allow-listed subset of configuration.

## Setup

```go
import (
    "github.com/dpup/prefab"
    "github.com/dpup/prefab/plugins/templates"
)

s := prefab.New(
    prefab.WithPlugin(templates.Plugin()),
)
```

## Configuration

Via YAML:
```yaml
templates:
  alwaysParse: false  # Development only: true reloads templates on every render
  dirs:
    - ./templates
    - ./emails
  exposeConfig:       # Config keys templates may read (see below)
    - app
```

Via environment variables:
```bash
export PF__TEMPLATES__ALWAYS_PARSE=true
export PF__TEMPLATES__DIRS=./templates,./emails
export PF__TEMPLATES__EXPOSE_CONFIG=app,auth.expiration
```

## Template Files

Create `.tmpl` files in configured directories:

```html
<!-- templates/welcome.tmpl -->
<!DOCTYPE html>
<html>
<head>
    <title>Welcome</title>
</head>
<body>
    <h1>Welcome, {{.Data.Name}}!</h1>
    <p>Your account has been created.</p>
    <p>App version: {{index .Config "app.version"}}</p>
</body>
</html>
```

## Rendering Templates

```go
func (s *Server) RenderWelcome(ctx context.Context, user *User) (string, error) {
    templatesPlugin := s.registry.Get("templates").(*templates.TemplatePlugin)

    return templatesPlugin.Render(ctx, "welcome.tmpl", map[string]interface{}{
        "Name":  user.Name,
        "Email": user.Email,
    })
}
```

## Template Data Access

Templates receive a `TemplateData` struct:

```go
type TemplateData struct {
    Data   interface{}            // Your data
    Config map[string]interface{} // Exposed config values, flat, keyed by dotted name
}
```

Access data in templates:
- `.Data.FieldName` - Your passed data
- `{{index .Config "app.setting"}}` - An exposed configuration value
- `{{.Config.name}}` - Works for top-level keys only (the map is flat)

## Exposing Configuration

Templates cannot read arbitrary configuration. `name` and `address` are always
available; anything else must be opted in:

```yaml
templates:
  exposeConfig:
    - app              # exposes app.version, app.support.email, ...
    - auth.expiration  # exposes exactly this key
```

```go
templates.Plugin(templates.WithExposedConfig("app", "auth.expiration"))
```

Rules:

- Wildcards (`*`, `app.*`) and an empty entry are startup errors.
- **Keys registered as secret are never exposed.** Every credential prefab
  reads is registered with `Secret: true` (`auth.signingKey`,
  `auth.magiclink.signingKey`, `auth.google.secret`, `email.smtp.password`,
  `server.csrfSigningKey`, `oauth.consentSigningKey`, and the list form of
  each signing key, such as `auth.signingKeys`). Listing one is a startup error; a prefix entry
  skips it. Mark your own credentials the same way:

  ```go
  prefab.RegisterConfigKey(prefab.ConfigKeyInfo{
      Key: "billing.stripe.restricted", Type: "string", Secret: true,
  })
  ```

- **An exact entry is exposed as it is.** `auth.expiration` or
  `app.passwordResetUrl` listed exactly is taken as a statement that the key is
  meant for templates: its name and value are not checked. Only list keys whose
  values are fit to appear in rendered output.
- **Keys reached through a prefix entry (`app`) are filtered conservatively.**
  A key is skipped when
  - its name, ignoring case, `.`, `_` and `-`, contains `secret`, `password`,
    `passwd`, `pass`, `pwd`, `token`, `signingKey`, `apiKey`, `accessKey`,
    `privateKey`, `encryptionKey`, `masterKey`, `sharedKey`, `credential`,
    `dsn`, `pepper`, `salt`, `webhook` or `cert`; has a segment ending in `key`
    or `keys` (`auth.hmacKey`, `billing.stripe.key`); or ends in `auth`
    (`app.basicAuth`); or
  - its value looks like a credential: a PEM block, a URL with user information
    (`postgres://user:pass@host/db`, `https://token@host/`),
    `user:pass@tcp(host)/db`, a `password=`/`pwd=`/`api_key=`/`token=`/`key=`
    parameter, a `Basic ...`/`Bearer ...` value, a known token prefix
    (`sk_live_`, `ghp_`, `xoxb-`, `AKIA...`, a JWT), or a Slack/Discord webhook
    URL.

  The same applies to map keys and strings nested inside list values. Skipped
  keys are logged once when templates load, by name with the reason and never
  the value, so you can see why something renders empty. If a skipped key is
  not a secret (`app.passwordMinLength`, `auth.tokenLifetime`), add an exact
  entry for it next to the prefix.
- Only plain values are exposed: strings, numbers, booleans, lists and
  string-keyed maps of those. Structs, pointers and typed maps or slices are
  dropped, also for exact entries.
- The allow-list is read once, when `templates.Plugin()` is called. Values are
  read from configuration on every `Render` and filtered each time.

### The load-time check

To keep a missing key from silently rendering as an empty string, template
files are scanned when they load:

- A template **file** that reads a literal key that is not exposed
  (`{{index .Config "billing.plan"}}`, `{{.Config.plan}}`, or the `$.Config`
  forms) fails `Init`/`Load` with an error naming the template, the key and the
  reason, for example `templates: template "x.tmpl" reads config key
  "billing.plan", which is not exposed to templates; add it to
  templates.exposeConfig ...`.
- Inside a `{{define}}` block the same finding is only **logged as a warning**,
  because the dot there is whatever the caller passed to `{{template}}`.
- `{{.Config.app.version}}` reads the key `app` (the map is flat) and renders
  empty; the error or warning says to use `{{index .Config "app.version"}}`.

The scan is a best-effort aid, not the protection: what a template can read is
decided when it renders. It does not see computed keys
(`index .Config .Data.Key`), `.Config` reached through a variable or
parentheses (`$c := .Config`, `(.Config).x`, `index (.Config) "k"`), or
`.Config` passed on (`with .Config`, `range .Config`, `template "x" .Config`,
`.Config | ...`). Those read the same filtered map and render as empty for
keys that are not exposed.

## Common Patterns

### Email Templates

```go
s := prefab.New(
    prefab.WithPlugin(email.Plugin()),
    prefab.WithPlugin(templates.Plugin()),
)

func (s *Server) SendEmail(ctx context.Context, to, templateName string, data interface{}) error {
    body, err := s.templates.Render(ctx, templateName, data)
    if err != nil {
        return err
    }

    return s.email.Send(ctx, &email.Message{
        To:      []string{to},
        Subject: "Hello",
        HTML:    body,
    })
}
```

### Magic Link Authentication

The magic link auth plugin uses templates for email:

```go
s := prefab.New(
    prefab.WithPlugin(auth.Plugin()),
    prefab.WithPlugin(email.Plugin()),
    prefab.WithPlugin(templates.Plugin()),
    prefab.WithPlugin(magiclink.Plugin()),
)
```

### Loading Additional Directories

```go
func (s *Server) Init(ctx context.Context, r *prefab.Registry) error {
    tp := r.Get("templates").(*templates.TemplatePlugin)
    return tp.Load([]string{"./custom-templates"})
}
```

## Development Mode

Set `alwaysParse: true` to reload templates on every render, so that edits show
up without a restart:

```yaml
templates:
  alwaysParse: true  # development only
```

This is a development convenience. Every `Render` walks the template
directories and parses every file, and a file that fails to parse makes every
`Render` return that error until it is fixed. Leave it `false` (the default) in
production; a warning is logged at startup when it is enabled.

## Concurrency

`Render` and `Load` are safe to call from any number of goroutines, with or
without `alwaysParse`. Parsing builds a new template set and swaps it in as a
whole: a render uses the set that was current when it started, `Load` can be
called after templates have been rendered, and a `Load` that fails leaves the
previous templates in place.
