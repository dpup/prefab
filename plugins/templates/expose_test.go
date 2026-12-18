package templates

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dpup/prefab"
	"github.com/dpup/prefab/errors"
	"github.com/dpup/prefab/internal/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

const (
	testSigningKey   = "SIGNING-KEY-MUST-NOT-LEAK"
	testSMTPPassword = "SMTP-PASSWORD-MUST-NOT-LEAK"
	testOAuthSecret  = "OAUTH-SECRET-MUST-NOT-LEAK"
)

// setConfig sets keys on the global config for the duration of a test.
func setConfig(t *testing.T, values map[string]any) {
	t.Helper()
	for key, value := range values {
		had := prefab.Config.Exists(key)
		old := prefab.Config.Get(key)
		require.NoError(t, prefab.Config.Set(key, value))
		t.Cleanup(func() {
			if had {
				_ = prefab.Config.Set(key, old)
			} else {
				prefab.Config.Delete(key)
			}
		})
	}
}

func setSecrets(t *testing.T) {
	t.Helper()
	setConfig(t, map[string]any{
		"name":                "Test App",
		"address":             "https://app.example.com",
		"auth.signingKey":     testSigningKey,
		"auth.expiration":     "24h",
		"auth.google.id":      "google-client-id",
		"auth.google.secret":  testOAuthSecret,
		"email.smtp.host":     "smtp.example.com",
		"email.smtp.password": testSMTPPassword,
		"app.version":         "1.2.3",
		"app.support.email":   "help@example.com",
		"application.other":   "not-under-app",
	})
}

func writeTemplates(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644))
	}
	return dir
}

// captureNotices records the startup notices a plugin writes, other than the
// alwaysParse warning (the repo's prefab.yaml, which tests load, enables it).
func captureNotices(p *TemplatePlugin) *[]string {
	var out []string
	p.logf = func(format string, args ...any) {
		if msg := fmt.Sprintf(format, args...); msg != alwaysParseWarning {
			out = append(out, msg)
		}
	}
	return &out
}

// The finding: any template could read any config value, secrets included.
// A template file that names a secret key does not load.
func TestTemplatesCannotReadSecrets_Literal(t *testing.T) {
	setSecrets(t)
	for name, body := range map[string]string{
		"index":          `{{index .Config "auth.signingKey"}}`,
		"index dollar":   `{{index $.Config "email.smtp.password"}}`,
		"in with":        `{{with .Data}}{{index $.Config "auth.google.secret"}}{{end}}`,
		"in range":       `{{range .Data}}{{index $.Config "auth.signingKey"}}{{end}}`,
		"in if":          `{{if .Data}}x{{else}}{{index .Config "auth.signingKey"}}{{end}}`,
		"in pipeline":    `{{index .Config "auth.signingKey" | printf "%s"}}`,
		"in parens":      `{{printf "%s" (index .Config "auth.signingKey")}}`,
		"in assignment":  `{{$k := index .Config "auth.signingKey"}}{{$k}}`,
		"in attribute":   `<a href="/x?k={{index .Config "auth.signingKey"}}">x</a>`,
		"field form":     `{{.Config.signingKey}}`,
		"with else":      `{{with .Data}}x{{else}}{{index .Config "auth.signingKey"}}{{end}}`,
		"template param": `{{define "inner"}}{{.}}{{end}}{{template "inner" (index .Config "auth.signingKey")}}`,
	} {
		for exposure, opts := range map[string][]TemplateOption{
			"default":       nil,
			"with prefixes": {WithExposedConfig("auth", "email", "signingKey")},
		} {
			t.Run(name+"/"+exposure, func(t *testing.T) {
				dir := writeTemplates(t, map[string]string{"leak.tmpl": body})
				p := Plugin(opts...)
				err := p.Load([]string{dir})
				if name == "field form" && exposure == "with prefixes" {
					// "signingKey" is listed exactly and is not a registered
					// secret, so it is the application's to expose.
					require.NoError(t, err)
					return
				}
				require.Error(t, err, "a template that names a secret key must not load")
				assert.Equal(t, codes.FailedPrecondition, errors.Code(err))
				assert.Contains(t, err.Error(), "leak.tmpl")
				if name != "field form" {
					if exposure == "default" {
						assert.Contains(t, err.Error(), "is not exposed to templates")
					} else {
						assert.Contains(t, err.Error(), "is registered as a secret and is never exposed to templates")
					}
				}
				assert.NotContains(t, err.Error(), "MUST-NOT-LEAK")
			})
		}
	}
}

// Inside {{define}} the dot is whatever the caller passes, so the static check
// only warns there. The value is still withheld when the template renders,
// which is what protects it.
func TestTemplatesCannotReadSecrets_InDefine(t *testing.T) {
	setSecrets(t)
	dir := writeTemplates(t, map[string]string{
		"leak.tmpl": `{{define "inner"}}[{{index .Config "auth.signingKey"}}{{index .Config "app.version"}}]{{end}}{{template "inner" .}}`,
	})
	for _, opts := range [][]TemplateOption{nil, {WithExposedConfig("auth")}} {
		p := Plugin(opts...)
		notices := captureNotices(p)
		require.NoError(t, p.Load([]string{dir}))
		out, err := p.Render(t.Context(), "leak.tmpl", nil)
		require.NoError(t, err)
		assert.Equal(t, "[]", out)

		joined := strings.Join(*notices, "\n")
		assert.Contains(t, joined, `template "inner" (defined in "leak.tmpl") reads config key "auth.signingKey"`)
		assert.Contains(t, joined, `reads config key "app.version", which is not exposed to templates`)
		assert.Contains(t, joined, "this is a warning and not an error")
		assert.NotContains(t, joined, "MUST-NOT-LEAK")
	}

	// A define block that is handed something else with a Config field keeps
	// working: this used to fail at load.
	dir = writeTemplates(t, map[string]string{
		"cards.tmpl": `{{define "card"}}{{.Config.color}}/{{index .Config "size"}};{{end}}{{range .Data}}{{template "card" .}}{{end}}`,
	})
	p := Plugin()
	notices := captureNotices(p)
	require.NoError(t, p.Load([]string{dir}))
	out, err := p.Render(t.Context(), "cards.tmpl", []map[string]any{
		{"Config": map[string]string{"color": "red", "size": "L"}},
		{"Config": map[string]string{"color": "blue", "size": "S"}},
	})
	require.NoError(t, err)
	assert.Equal(t, "red/L;blue/S;", out)
	assert.Len(t, *notices, 2)

	// Notices are written once, not on every load.
	require.NoError(t, p.Load(nil))
	assert.Len(t, *notices, 2)
}

// Keys computed at run time cannot be checked when the template is parsed.
// They must resolve to nothing.
func TestTemplatesCannotReadSecrets_Dynamic(t *testing.T) {
	setSecrets(t)
	dir := writeTemplates(t, map[string]string{
		"dynamic.tmpl": `[{{index .Config .Data.Key}}]`,
		"alias.tmpl":   `{{$c := .Config}}[{{index $c "auth.signingKey"}}]`,
		"dump.tmpl":    `{{.}} {{.Config}} {{printf "%v %+v %#v" .Config . $}}`,
		"range.tmpl":   `{{range $k, $v := .Config}}{{$k}}={{$v}};{{end}}`,
		"concat.tmpl":  `[{{index .Config (printf "%s.%s" "auth" "signingKey")}}]`,
		// Forms the static check does not see. They read the same filtered map.
		"paren.tmpl":    `[{{(.Config).signingKey}}{{index (.Config) "auth.signingKey"}}]`,
		"with.tmpl":     `[{{with .Config}}{{index . "auth.signingKey"}}{{end}}]`,
		"var.tmpl":      `[{{$x := .}}{{index $x.Config "auth.signingKey"}}{{index $x.Config "email.smtp.password"}}]`,
		"passed.tmpl":   `[{{template "reads" .Config}}]{{define "reads"}}{{index . "auth.signingKey"}}{{end}}`,
		"pipeline.tmpl": `[{{.Config | printf "%v"}}]`,
	})

	// Even when the application exposes the surrounding prefixes.
	for name, p := range map[string]*TemplatePlugin{
		"default":       Plugin(),
		"with prefixes": Plugin(WithExposedConfig("auth", "email", "email.smtp", "auth.google", "app")),
	} {
		t.Run(name, func(t *testing.T) {
			require.NoError(t, p.Load([]string{dir}))
			for _, key := range []string{"auth.signingKey", "email.smtp.password", "auth.google.secret"} {
				out, err := p.Render(t.Context(), "dynamic.tmpl", map[string]string{"Key": key})
				require.NoError(t, err)
				assert.Equal(t, "[]", out, key)
			}
			for _, tmpl := range []string{
				"alias.tmpl", "dump.tmpl", "range.tmpl", "concat.tmpl", "paren.tmpl", "with.tmpl", "var.tmpl", "passed.tmpl", "pipeline.tmpl",
			} {
				out, err := p.Render(t.Context(), tmpl, nil)
				require.NoError(t, err)
				assert.NotContains(t, out, "MUST-NOT-LEAK", tmpl)
			}
		})
	}
}

func TestDefaultExposedConfig(t *testing.T) {
	setSecrets(t)
	dir := writeTemplates(t, map[string]string{
		"defaults.tmpl": `{{index .Config "name"}}|{{.Config.name}}|{{index .Config "address"}}|{{$.Config.address}}`,
		"range.tmpl":    `{{range $k, $v := .Config}}{{$k}};{{end}}`,
	})
	p := Plugin()
	require.NoError(t, p.Load([]string{dir}))

	out, err := p.Render(t.Context(), "defaults.tmpl", nil)
	require.NoError(t, err)
	assert.Equal(t, "Test App|Test App|https://app.example.com|https://app.example.com", out)

	out, err = p.Render(t.Context(), "range.tmpl", nil)
	require.NoError(t, err)
	assert.Equal(t, "address;name;", out, "nothing else is exposed by default")
}

func TestUnexposedKeyFailsAtLoad(t *testing.T) {
	setSecrets(t)
	dir := writeTemplates(t, map[string]string{"version.tmpl": `v{{index .Config "app.version"}}`})

	err := Plugin().Load([]string{dir})
	require.Error(t, err)
	assert.Contains(t, err.Error(), `template "version.tmpl" reads config key "app.version", which is not exposed to templates`)
	assert.Contains(t, err.Error(), "templates.exposeConfig")

	// A key that is not in the configuration at all is fine once it is
	// listed: optional settings do not have to be set.
	dir2 := writeTemplates(t, map[string]string{"banner.tmpl": `{{if index .Config "app.banner"}}x{{end}}`})
	require.Error(t, Plugin().Load([]string{dir2}))
	require.NoError(t, Plugin(WithExposedConfig("app.banner")).Load([]string{dir2}))
	require.NoError(t, Plugin(WithExposedConfig("app")).Load([]string{dir2}))

	// Init reports the same error for directories from config.
	setConfig(t, map[string]any{"templates.dirs": []string{dir}, "templates.alwaysParse": false})
	err = Plugin().Init(t.Context(), &prefab.Registry{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), `"app.version"`)
}

func TestExposeConfig(t *testing.T) {
	setSecrets(t)
	dir := writeTemplates(t, map[string]string{
		"version.tmpl": `v{{index .Config "app.version"}} {{index .Config "app.support.email"}}`,
		"range.tmpl":   `{{range $k, $v := .Config}}{{$k}};{{end}}`,
	})

	t.Run("option, exact keys", func(t *testing.T) {
		p := Plugin(WithExposedConfig("app.version", "app.support.email"))
		require.NoError(t, p.Load([]string{dir}))
		out, err := p.Render(t.Context(), "version.tmpl", nil)
		require.NoError(t, err)
		assert.Equal(t, "v1.2.3 help@example.com", out)
	})

	t.Run("option, prefix stops at a segment boundary", func(t *testing.T) {
		p := Plugin(WithExposedConfig("app"))
		require.NoError(t, p.Load([]string{dir}))
		out, err := p.Render(t.Context(), "range.tmpl", nil)
		require.NoError(t, err)
		assert.Equal(t, "address;app.support.email;app.version;name;", out)
	})

	t.Run("config key", func(t *testing.T) {
		setConfig(t, map[string]any{exposeConfigKey: []string{"app"}})
		p := Plugin()
		require.NoError(t, p.Load([]string{dir}))
		out, err := p.Render(t.Context(), "version.tmpl", nil)
		require.NoError(t, err)
		assert.Equal(t, "v1.2.3 help@example.com", out)
	})

	t.Run("config key from an environment variable", func(t *testing.T) {
		setConfig(t, map[string]any{exposeConfigKey: "app.version, app.support"})
		p := Plugin()
		require.NoError(t, p.Load([]string{dir}))
		out, err := p.Render(t.Context(), "version.tmpl", nil)
		require.NoError(t, err)
		assert.Equal(t, "v1.2.3 help@example.com", out)
	})

	t.Run("prefix never includes secrets beneath it", func(t *testing.T) {
		p := Plugin(WithExposedConfig("auth", "email", "app"))
		require.NoError(t, p.Load([]string{dir}))
		out, err := p.Render(t.Context(), "range.tmpl", nil)
		require.NoError(t, err)
		assert.Contains(t, out, "auth.expiration;")
		assert.Contains(t, out, "auth.google.id;")
		assert.Contains(t, out, "email.smtp.host;")
		assert.NotContains(t, out, "signingKey")
		assert.NotContains(t, out, "secret")
		assert.NotContains(t, out, "password")
	})
}

func TestExposeConfig_RejectsSecretsAndWildcards(t *testing.T) {
	setSecrets(t)
	dir := writeTemplates(t, map[string]string{"ok.tmpl": `ok`})
	prefab.RegisterConfigKey(prefab.ConfigKeyInfo{Key: "billing.stripe.restricted", Type: "string", Secret: true})

	for _, entry := range []string{
		// Registered as secret by prefab.
		"auth.signingKey",
		"auth.magiclink.signingKey",
		"server.csrfSigningKey",
		"auth.google.secret",
		"email.smtp.password",
		// The list forms of the signing keys, and the OAuth consent key in
		// both forms. Refused whether or not the plugin that owns the key is
		// linked into the binary (the templates tests do not import oauth).
		"auth.signingKeys",
		"auth.magiclink.signingKeys",
		"server.csrfSigningKeys",
		"oauth.consentSigningKey",
		"oauth.consentSigningKeys",
		"auth.signing_keys",
		"OAUTH.CONSENTSIGNINGKEYS",
		"oauth.consent_signing_key",
		"auth.signingKeys.0",
		// Other spellings of them, and keys beneath them.
		"AUTH.SIGNINGKEY",
		"auth.signingkey",
		"auth.signing_key",
		"auth.signing-key",
		"auth.signingKey.current",
		// Registered as secret by the application.
		"billing.stripe.restricted",
		// Everything.
		"*",
		"",
		".",
		".*",
		"app.*",
		"app.",
		".app",
		"**",
	} {
		t.Run("option "+entry, func(t *testing.T) {
			p := Plugin(WithExposedConfig("app.version", entry))
			err := p.Init(t.Context(), &prefab.Registry{})
			require.Error(t, err, "Init must fail")
			assert.Equal(t, codes.FailedPrecondition, errors.Code(err))
			assert.Contains(t, err.Error(), "templates.WithExposedConfig")
			require.Error(t, p.Load([]string{dir}), "Load must fail")
			_, err = p.Render(t.Context(), "ok.tmpl", nil)
			require.Error(t, err, "Render must fail")
		})
		t.Run("config "+entry, func(t *testing.T) {
			setConfig(t, map[string]any{exposeConfigKey: []string{"app.version", entry}})
			p := Plugin()
			err := p.Init(t.Context(), &prefab.Registry{})
			require.Error(t, err)
			assert.Contains(t, err.Error(), exposeConfigKey)
			assert.NotContains(t, err.Error(), "MUST-NOT-LEAK")
		})
	}

	t.Run("message says what to do", func(t *testing.T) {
		err := Plugin(WithExposedConfig("auth.signingKey")).Init(t.Context(), &prefab.Registry{})
		require.Error(t, err)
		assert.Contains(t, err.Error(), `lists "auth.signingKey", but "auth.signingKey" is registered as a secret config key and is never exposed`)
		assert.Contains(t, err.Error(), "pass it in the data given to Render")
	})

	t.Run("a prefix never includes a signing key list or the consent key", func(t *testing.T) {
		setConfig(t, map[string]any{
			"auth.signingKeys":           []string{"AA-MUST-NOT-LEAK", "AB-MUST-NOT-LEAK"},
			"auth.magiclink.signingKeys": []any{"AC-MUST-NOT-LEAK"},
			"server.csrfSigningKeys":     "AD-MUST-NOT-LEAK,AE-MUST-NOT-LEAK",
			"oauth.consentSigningKey":    "AF-MUST-NOT-LEAK",
			"oauth.consentSigningKeys":   []string{"AG-MUST-NOT-LEAK"},
			"oauth.issuer":               "https://auth.example.com",
		})
		p := Plugin(WithExposedConfig("auth", "server", "oauth"))
		require.NoError(t, p.Load([]string{dir}))
		cfg := p.exposedConfig()
		assert.Equal(t, "https://auth.example.com", cfg["oauth.issuer"], "control: the prefix is exposed")
		for key, value := range cfg {
			assert.NotContains(t, strings.ToLower(key), "signingkey", key)
			assert.NotContains(t, fmt.Sprint(value), "MUST-NOT-LEAK", key)
		}
	})

	t.Run("a later valid option does not clear the error", func(t *testing.T) {
		p := Plugin(WithExposedConfig("auth.signingKey"), WithExposedConfig("app"))
		require.Error(t, p.Init(t.Context(), &prefab.Registry{}))
	})

	t.Run("the secrets prefab registers are marked", func(t *testing.T) {
		assert.Contains(t, config.SecretKeys(), "server.csrfSigningKey")
		assert.Contains(t, config.SecretKeys(), "billing.stripe.restricted")
		info, ok := config.LookupConfigKey("address")
		require.True(t, ok)
		assert.False(t, info.Secret)
	})
}

// An exact entry is the application saying that this key is for templates. It
// is honoured whatever the key is called: the name heuristic used to make
// these impossible to expose.
func TestExposeConfig_ExactEntriesAreNotSecondGuessed(t *testing.T) {
	values := map[string]any{
		"app.passwordResetUrl":      "https://a/reset",
		"app.passwordMinLength":     12,
		"auth.tokenLifetime":        "15m",
		"app.secretaryName":         "Bob",
		"app.features.passwordless": true,
		"app.links.tokens":          "https://a/settings/tokens",
		"app.publishableKey":        "pk_live_123",
		"app.supportLink":           "https://user@support.example.com/",
		"app.version":               "1",
	}
	setConfig(t, values)
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}

	t.Run("exact", func(t *testing.T) {
		p := Plugin(WithExposedConfig(keys...))
		notices := captureNotices(p)
		dir := writeTemplates(t, map[string]string{
			"t.tmpl": `Reset: {{index .Config "app.passwordResetUrl"}} min {{index .Config "app.passwordMinLength"}} {{index .Config "auth.tokenLifetime"}}`,
		})
		require.NoError(t, p.Load([]string{dir}))
		out, err := p.Render(t.Context(), "t.tmpl", nil)
		require.NoError(t, err)
		assert.Equal(t, "Reset: https://a/reset min 12 15m", out)
		cfg := p.exposedConfig()
		for k, v := range values {
			assert.Equal(t, v, cfg[k], k)
		}
		assert.Empty(t, *notices)
	})

	t.Run("the same keys through a prefix are filtered, and the log says so", func(t *testing.T) {
		// A real secret under the prefix. The sample prefab.yaml no longer
		// carries one.
		setConfig(t, map[string]any{"auth.signingKey": testSigningKey})
		p := Plugin(WithExposedConfig("app", "auth"))
		notices := captureNotices(p)
		dir := writeTemplates(t, map[string]string{"t.tmpl": `ok`})
		require.NoError(t, p.Load([]string{dir}))
		cfg := p.exposedConfig()
		assert.Equal(t, "1", cfg["app.version"])
		for _, k := range []string{
			"app.passwordResetUrl", "app.passwordMinLength", "auth.tokenLifetime", "app.secretaryName",
			"app.features.passwordless", "app.links.tokens", "app.publishableKey", "app.supportLink",
		} {
			assert.NotContains(t, cfg, k)
		}
		require.Len(t, *notices, 1)
		notice := (*notices)[0]
		assert.Contains(t, notice, `app.passwordResetUrl (name contains "password")`)
		assert.Contains(t, notice, `auth.tokenLifetime (name contains "token")`)
		assert.Contains(t, notice, `app.supportLink (value looks like a URL with user information)`)
		assert.Contains(t, notice, `auth.signingKey (registered as a secret)`)
		assert.Contains(t, notice, "list it exactly")
		// Names only.
		for _, v := range []string{"https://a/reset", "Bob", "pk_live_123", "support.example.com", testSigningKey} {
			assert.NotContains(t, notice, v)
		}
	})

	t.Run("a prefix and an exact entry together", func(t *testing.T) {
		p := Plugin(WithExposedConfig("app", "app.passwordResetUrl"))
		cfg := p.exposedConfig()
		assert.Equal(t, "https://a/reset", cfg["app.passwordResetUrl"])
		assert.NotContains(t, cfg, "app.secretaryName")
		// Order does not matter.
		p = Plugin(WithExposedConfig("app.passwordResetUrl", "app"))
		assert.Equal(t, "https://a/reset", p.exposedConfig()["app.passwordResetUrl"])
	})

	t.Run("a template file reading a filtered key is told about exact entries", func(t *testing.T) {
		dir := writeTemplates(t, map[string]string{"t.tmpl": `{{index .Config "app.passwordResetUrl"}}`})
		err := Plugin(WithExposedConfig("app")).Load([]string{dir})
		require.Error(t, err)
		assert.Contains(t, err.Error(), `reads config key "app.passwordResetUrl", which is beneath the exposed prefix "app" but is skipped because its name contains "password"`)
		assert.Contains(t, err.Error(), "list it exactly in templates.exposeConfig")
		assert.Contains(t, err.Error(), "exposed as it is")

		dir = writeTemplates(t, map[string]string{"t.tmpl": `{{index .Config "app.supportLink"}}`})
		err = Plugin(WithExposedConfig("app")).Load([]string{dir})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "value looks like a URL with user information")
		assert.NotContains(t, err.Error(), "support.example.com")
	})
}

type credentials struct{ User, Pass string }

func (c credentials) Reveal() string { return c.Pass }

// Keys reached through a prefix entry: nothing that looks like a credential,
// by name or by value, comes through.
func TestExposeConfig_PrefixFilter(t *testing.T) {
	u, err := url.Parse("https://svc:URLTYPE-MUST-NOT-LEAK@internal.example/")
	require.NoError(t, err)
	leaky := map[string]any{
		// Names.
		"auth.signing.key":         "A-MUST-NOT-LEAK",
		"auth.jwt.key":             "B-MUST-NOT-LEAK",
		"auth.hmacKey":             "C-MUST-NOT-LEAK",
		"auth.sessionKey":          "D-MUST-NOT-LEAK",
		"auth.pepper":              "E-MUST-NOT-LEAK",
		"auth.keys":                []any{"F-MUST-NOT-LEAK"},
		"auth.signingkey":          "H-MUST-NOT-LEAK",
		"auth.SIGNING_KEY":         "I-MUST-NOT-LEAK",
		"billing.stripe.key":       "J-MUST-NOT-LEAK",
		"aws.accessKey":            "K-MUST-NOT-LEAK",
		"aws.access_key_id":        "L-MUST-NOT-LEAK",
		"email.smtp.pass":          "M-MUST-NOT-LEAK",
		"email.smtp.password":      "N-MUST-NOT-LEAK",
		"db.pwd":                   "O-MUST-NOT-LEAK",
		"db.salt":                  "P-MUST-NOT-LEAK",
		"storage.dsn":              "Q-MUST-NOT-LEAK",
		"slack.webhook":            "R-MUST-NOT-LEAK",
		"app.basicAuth":            "S-MUST-NOT-LEAK",
		"app.proxy.auth":           "T-MUST-NOT-LEAK",
		"app.cert":                 "U-MUST-NOT-LEAK",
		"app.client-secret":        "V-MUST-NOT-LEAK",
		"app.api_key":              "W-MUST-NOT-LEAK",
		"app.oauth.refresh.token":  "X-MUST-NOT-LEAK",
		"app.private.key":          "Y-MUST-NOT-LEAK",
		"app.sec.ret":              "Z-MUST-NOT-LEAK",
		"app.pass.word":            "AA-MUST-NOT-LEAK",
		"app.credentials.username": "AB-MUST-NOT-LEAK",
		// Values under neutral names.
		"storage.conn":     "host=db user=app password=AC-MUST-NOT-LEAK dbname=x",
		"storage.conn2":    "Server=db;User Id=app;Pwd=AD-MUST-NOT-LEAK;",
		"storage.mysql":    "app:AE-MUST-NOT-LEAK@tcp(db:3306)/x",
		"storage.url":      "postgres://app:AF%2FMUST-NOT-LEAK@db/x",
		"storage.redis":    "redis://:AG-MUST-NOT-LEAK@cache:6379/0",
		"storage.azure":    "DefaultEndpointsProtocol=https;AccountName=x;AccountKey=AH-MUST-NOT-LEAK;",
		"git.remote":       "https://ghp_AIMUSTNOTLEAK@github.com/o/r",
		"git.plain":        "https://AJ-MUST-NOT-LEAK@github.com/o/r",
		"api.endpoint":     "https://api.example.com/v1?api_key=AK-MUST-NOT-LEAK",
		"api.endpoint2":    "https://api.example.com/v1?x=1&access_token=AL-MUST-NOT-LEAK",
		"api.endpoint3":    "https://maps.example.com/js?key=AM-MUST-NOT-LEAK",
		"api.header":       "Basic QU4tTVVTVC1OT1QtTEVBSw==",
		"api.header2":      "Bearer AO-MUST-NOT-LEAK",
		"api.header3":      "bearer   AP-MUST-NOT-LEAK",
		"app.pem":          "-----BEGIN PRIVATE KEY-----\nAQ-MUST-NOT-LEAK\n-----END PRIVATE KEY-----",
		"app.pem2":         "-----BEGIN RSA PRIVATE KEY-----AR-MUST-NOT-LEAK",
		"app.stripe":       "sk_live_ASMUSTNOTLEAK",
		"app.stripe2":      "prefix sk_test_ATMUSTNOTLEAK suffix",
		"app.slack":        "xoxb-AU-MUST-NOT-LEAK",
		"app.aws":          "AKIAIOSFODNN7EXAMPLE",
		"app.github":       "github_pat_AVMUSTNOTLEAK",
		"app.hook":         "https://hooks.slack.com/services/T0/B0/AW-MUST-NOT-LEAK",
		"app.jwt":          "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJBWC1NVVNULU5PVC1MRUFLIn0.sig",
		"app.namedstring":  namedString("postgres://u:AY-MUST-NOT-LEAK@h/db"),
		"app.strslice":     []string{"postgres://u:AZ-MUST-NOT-LEAK@h/db", "fine"},
		"app.anyslice":     []any{"user:BA-MUST-NOT-LEAK@tcp(h)/d", "fine", 3},
		"app.nested":       []any{map[string]any{"ok": "fine", "inner": map[string]any{"apiKey": "BB-MUST-NOT-LEAK", "url": "https://x:BC-MUST-NOT-LEAK@h/"}}},
		"app.flattened":    map[string]any{"fine": "ok", "apiKey": "BP-MUST-NOT-LEAK"},
		"app.list":         []any{map[string]any{"name": "ok", "secret": "BD-MUST-NOT-LEAK"}},
		"app.providers":    []map[string]string{{"id": "x", "secret": "BE-MUST-NOT-LEAK"}},
		"app.strmap":       map[string]string{"password": "BF-MUST-NOT-LEAK"},
		"app.anymap":       []any{map[any]any{"secret": "BG-MUST-NOT-LEAK"}},
		"app.struct":       credentials{"u", "BH-MUST-NOT-LEAK"},
		"app.structptr":    &credentials{"u", "BI-MUST-NOT-LEAK"},
		"app.urlvalue":     u,
		"app.bytes":        []byte("BJ-MUST-NOT-LEAK"),
		"app.structslice":  []credentials{{"u", "BK-MUST-NOT-LEAK"}},
		"app.anystruct":    []any{credentials{"u", "BL-MUST-NOT-LEAK"}},
		"app.mapofstructs": []any{map[string]any{"a": credentials{"u", "BM-MUST-NOT-LEAK"}}},
		"app.fn":           func() string { return "BN-MUST-NOT-LEAK" },
	}
	safe := map[string]any{
		"app.version":           "1.2.3",
		"app.support.email":     "help@example.com",
		"app.support.mailto":    "mailto:help@example.com",
		"app.homepage":          "https://example.com/a:b@c",
		"app.docs":              "https://docs.example.com/?page=2&sort=name",
		"app.tagline":           "Basic plans start at $5",
		"app.count":             3,
		"app.ratio":             0.5,
		"app.enabled":           true,
		"app.timeout":           90 * time.Second,
		"app.langs":             []string{"en", "de"},
		"app.mixed":             []any{"a", 1, true, nil},
		"app.theme":             []any{map[string]any{"color": "blue", "sizes": []any{1, 2}}},
		"auth.expiration":       "24h",
		"auth.google.id":        "client-id",
		"email.smtp.host":       "smtp.example.com",
		"storage.driver":        "postgres",
		"api.base":              "https://api.example.com/v1",
		"aws.region":            "us-east-1",
		"billing.stripe.public": "public-id",
		"git.branch":            "main",
		"slack.channel":         "#general",
		"db.host":               "db.internal",
	}
	setConfig(t, leaky)
	setConfig(t, safe)

	p := Plugin(WithExposedConfig("auth", "billing", "aws", "email", "db", "storage", "slack", "git", "api", "app"))
	notices := captureNotices(p)
	dir := writeTemplates(t, map[string]string{
		"dump.tmpl": `{{range $k, $v := .Config}}{{$k}} = {{printf "%v %+v %#v" $v $v $v}}
{{end}}{{.}}{{printf "%#v" .Config}}`,
		"call.tmpl": `{{range $k, $v := .Config}}{{if eq $k "app.struct"}}{{$v.Reveal}}{{$v.Pass}}{{end}}{{end}}`,
	})
	require.NoError(t, p.Load([]string{dir}))
	for _, name := range []string{"dump.tmpl", "call.tmpl"} {
		out, err := p.Render(t.Context(), name, nil)
		require.NoError(t, err)
		for _, line := range strings.Split(out, "\n") {
			assert.NotContains(t, line, "MUST-NOT-LEAK")
			assert.NotContains(t, line, "MUSTNOTLEAK")
		}
		assert.NotContains(t, out, "QU4tTVVTVC1OT1QtTEVBSw")
		assert.NotContains(t, out, "AKIAIOSFODNN7EXAMPLE")
		assert.NotContains(t, out, "eyJhbGciOiJIUzI1NiJ9")
	}

	cfg := p.exposedConfig()
	for k, v := range safe {
		assert.Equal(t, v, cfg[k], k)
	}
	// Nested values keep what is harmless.
	assert.Equal(t, []any{map[string]any{"ok": "fine", "inner": map[string]any{}}}, cfg["app.nested"])
	assert.Equal(t, []any{map[string]any{"name": "ok"}}, cfg["app.list"])
	assert.Equal(t, []string{"", "fine"}, cfg["app.strslice"])
	assert.Equal(t, []any{nil, "fine", 3}, cfg["app.anyslice"])
	assert.Equal(t, []any{map[string]any{}}, cfg["app.anymap"], "koanf turns the map into a string-keyed one")
	assert.Equal(t, []any{nil}, cfg["app.anystruct"])
	assert.Equal(t, []any{map[string]any{}}, cfg["app.mapofstructs"])
	for _, k := range []string{
		"app.providers", "app.strmap", "app.struct", "app.structptr", "app.urlvalue", "app.bytes", "app.structslice",
		"app.fn", "app.namedstring",
	} {
		assert.NotContains(t, cfg, k)
	}

	// Every key that was withheld is named in the startup notice, without
	// values.
	require.Len(t, *notices, 1)
	notice := (*notices)[0]
	assert.NotContains(t, notice, "MUST-NOT-LEAK")
	assert.NotContains(t, notice, "MUSTNOTLEAK")
	for k := range leaky {
		if k == "app.flattened" {
			// koanf stores a map as one key per leaf.
			assert.Contains(t, notice, `app.flattened.apiKey (name contains "apikey")`)
			continue
		}
		assert.Contains(t, notice, k+" (", k)
	}
	for k := range safe {
		assert.NotContains(t, notice, k+" (", k)
	}
	assert.Contains(t, notice, "app.struct (values of type templates.credentials are not exposed)")
	assert.Contains(t, notice, `app.strslice (partly removed: a URL with user information)`)

	// The configuration itself is untouched.
	assert.Equal(t, "BD-MUST-NOT-LEAK", prefab.Config.Get("app.list").([]any)[0].(map[string]any)["secret"])
}

type namedString string

// Typed values are not exposed through an exact entry either: a template can
// call methods and read fields of whatever it is given.
func TestExposeConfig_OnlyPlainValues(t *testing.T) {
	u, err := url.Parse("https://svc:URLTYPE-MUST-NOT-LEAK@internal.example/")
	require.NoError(t, err)
	setConfig(t, map[string]any{
		"app.providers": []map[string]string{{"id": "x", "secret": "A-MUST-NOT-LEAK"}},
		"app.strmap":    map[string]string{"password": "B-MUST-NOT-LEAK"},
		"app.anymap":    map[any]any{"secret": "C-MUST-NOT-LEAK"},
		"app.struct":    credentials{"u", "D-MUST-NOT-LEAK"},
		"app.urlvalue":  u,
		"app.list":      []any{map[string]any{"name": "ok", "secret": "kept: the entry is exact"}, credentials{"u", "E-MUST-NOT-LEAK"}},
		"app.plain":     []any{map[string]any{"token": "kept: the entry is exact", "n": []any{1, "two"}}},
		"app.timeout":   time.Minute,
	})
	keys := []string{"app.providers", "app.strmap", "app.anymap", "app.struct", "app.urlvalue", "app.list", "app.plain", "app.timeout"}
	p := Plugin(WithExposedConfig(keys...))
	notices := captureNotices(p)
	dir := writeTemplates(t, map[string]string{
		"dump.tmpl": `{{range $k, $v := .Config}}{{$k}} = {{printf "%v %+v %#v" $v $v $v}};{{end}}`,
		// These name keys that are listed but can never be exposed.
		"typed.tmpl": `x`,
	})
	require.NoError(t, p.Load([]string{dir}))
	out, err := p.Render(t.Context(), "dump.tmpl", nil)
	require.NoError(t, err)
	assert.NotContains(t, out, "MUST-NOT-LEAK")

	cfg := p.exposedConfig()
	assert.Equal(t, []any{map[string]any{"name": "ok", "secret": "kept: the entry is exact"}, nil}, cfg["app.list"])
	assert.Equal(t, []any{map[string]any{"token": "kept: the entry is exact", "n": []any{1, "two"}}}, cfg["app.plain"])
	assert.Equal(t, time.Minute, cfg["app.timeout"])
	for _, k := range []string{"app.providers", "app.strmap", "app.anymap", "app.struct", "app.urlvalue"} {
		assert.NotContains(t, cfg, k)
	}
	require.Len(t, *notices, 1)
	assert.Contains(t, (*notices)[0], "app.strmap (values of type map[string]string are not exposed)")
	assert.NotContains(t, (*notices)[0], "MUST-NOT-LEAK")

	// A template file that reads one of them is told why at load.
	dir = writeTemplates(t, map[string]string{"t.tmpl": `{{index .Config "app.struct"}}`})
	err = Plugin(WithExposedConfig(keys...)).Load([]string{dir})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "values of type templates.credentials are not exposed")
}

// The allow-list is fixed when the plugin is constructed; values are read,
// and filtered, on every render.
func TestExposeConfig_AllowListFixedValuesLive(t *testing.T) {
	setConfig(t, map[string]any{"app.version": "1"})
	p := Plugin(WithExposedConfig("app"))
	dir := writeTemplates(t, map[string]string{"t.tmpl": `{{range $k, $v := .Config}}{{if and (ne $k "name") (ne $k "address")}}{{$k}}={{$v}} {{end}}{{end}}`})
	require.NoError(t, p.Load([]string{dir}))
	out, err := p.Render(t.Context(), "t.tmpl", nil)
	require.NoError(t, err)
	assert.Equal(t, "app.version=1 ", out)

	setConfig(t, map[string]any{
		"app.version":   "2",
		"app.late":      "user:LATE-MUST-NOT-LEAK@tcp(h)/d",
		"app.other":     "new",
		"email.from":    "x@example.com",
		exposeConfigKey: []string{"email"},
	})
	out, err = p.Render(t.Context(), "t.tmpl", nil)
	require.NoError(t, err)
	assert.Equal(t, "app.other=new app.version=2 ", out)
}

// .Config is a flat map, so {{.Config.app.version}} reads the key "app". The
// message says so instead of suggesting that "app" be exposed.
func TestNestedFieldForm(t *testing.T) {
	setConfig(t, map[string]any{"app.version": "1"})
	dir := writeTemplates(t, map[string]string{"t.tmpl": `v={{.Config.app.version}}`})

	for _, opts := range [][]TemplateOption{nil, {WithExposedConfig("app.version")}} {
		err := Plugin(opts...).Load([]string{dir})
		require.Error(t, err)
		assert.Contains(t, err.Error(), `template "t.tmpl" reads config key "app", which is not exposed to templates`)
		assert.Contains(t, err.Error(), `{{.Config.app.version}} reads the key "app", not "app.version"`)
		assert.Contains(t, err.Error(), `write {{index .Config "app.version"}}`)
	}

	// With the prefix exposed there is nothing to refuse, but the template
	// renders as empty, and the log says why.
	p := Plugin(WithExposedConfig("app"))
	notices := captureNotices(p)
	require.NoError(t, p.Load([]string{dir}))
	out, err := p.Render(t.Context(), "t.tmpl", nil)
	require.NoError(t, err)
	assert.Equal(t, "v=", out)
	require.Len(t, *notices, 1)
	assert.Contains(t, (*notices)[0], `template "t.tmpl" uses {{.Config.app.version}}, which renders as empty`)
	assert.Contains(t, (*notices)[0], `write {{index .Config "app.version"}}`)
}

func TestSecretName(t *testing.T) {
	for _, k := range []string{
		"auth.signingKey", "auth.signing.key", "auth.signing_key", "AUTH.SIGNING-KEY", "x.secret", "x.clientSecret", "x.secrets.a",
		"x.password", "x.passwd", "x.pass", "x.pwd", "x.dbPwd", "x.token", "x.accessToken", "x.tokens", "x.apiKey", "x.api.key",
		"x.privateKey", "x.encryptionKey", "x.credential", "x.credentials", "x.dsn", "x.databaseDsn", "x.pepper", "x.salt",
		"x.webhook", "x.webhookUrl", "x.cert", "x.certificate", "x.key", "x.keys", "x.hmacKey", "x.keys.current", "x.key.id",
		"x.basicAuth", "x.auth", "x.proxy.auth",
	} {
		assert.NotEmpty(t, secretName(k), k)
	}
	for _, k := range []string{
		"name", "address", "app.version", "auth.expiration", "auth.google.id", "auth.delegation.enabled", "email.from",
		"email.smtp.host", "email.smtp.port", "email.smtp.username", "server.port", "app.keyboard", "app.keyFile",
		"app.author", "app.authority.name", "upload.path", "app.support.email", "app.title",
	} {
		assert.Empty(t, secretName(k), k)
	}
}

func TestCredentialValue(t *testing.T) {
	for _, v := range []string{
		"postgres://u:p@h/db", "https://token@github.com/o/r", "redis://:p@h:6379", "u:p@tcp(h:3306)/db", "u:p@h",
		"host=h password=p", "host=h pwd=p", "Password = p", "a=1;Pwd=p;", "https://h/?api_key=k", "https://h/?a=1&token=t",
		"https://h/?key=k", "https://h/?sig=abc", "Basic dXNlcjpwYXNz", "Bearer abcdefgh1234", "-----BEGIN PRIVATE KEY-----",
		"-----BEGIN CERTIFICATE-----", "sk_live_abc", "ghp_abcdefghijklmnop", "xoxb-1-2", "AKIAIOSFODNN7EXAMPLE",
		"https://hooks.slack.com/services/T/B/x", "https://discord.com/api/webhooks/1/x",
	} {
		assert.NotEmpty(t, credentialValue(v), v)
	}
	for _, v := range []string{
		"", "hello", "help@example.com", "mailto:help@example.com", "sip:alice@example.com", "https://example.com/",
		"https://example.com/a:b@c", "https://example.com/?page=2&q=key", "https://example.com/?monkey=1", "10:30", "a: b",
		"Basic", "Basic plans start at $5", "Bearer of good news", "The token is in the post", "keyboard=us", "1.2.3",
		"https://example.com/path?utm_source=x", "tcp(db:3306)/x", "us-east-1", "#general", "x@y",
	} {
		assert.Empty(t, credentialValue(v), v)
	}
}

// References to something else called Config are left alone.
func TestConfigRefCheck_IgnoresOtherDots(t *testing.T) {
	setSecrets(t)
	dir := writeTemplates(t, map[string]string{
		"other.tmpl": `{{with .Data}}{{index .Config "anything"}}{{.Config.else}}{{end}}` +
			`{{range .Data.Items}}{{index .Config "x"}}{{end}}` +
			`{{index .Data.Config "y"}}{{.Data.Config.z}}`,
	})
	p := Plugin()
	require.NoError(t, p.Load([]string{dir}))
	out, err := p.Render(t.Context(), "other.tmpl", map[string]any{
		"Config": map[string]string{"anything": "a", "else": "b", "y": "c", "z": "d"},
		"Items":  []map[string]any{{"Config": map[string]string{"x": "e"}}},
	})
	require.NoError(t, err)
	assert.Equal(t, "abecd", out)
}

func TestAlwaysParse_ChecksOnRender(t *testing.T) {
	setSecrets(t)
	dir := writeTemplates(t, map[string]string{"page.tmpl": `hello`})
	setConfig(t, map[string]any{"templates.dirs": []string{dir}, "templates.alwaysParse": true})

	p := Plugin()
	require.NoError(t, p.Init(t.Context(), &prefab.Registry{}))
	out, err := p.Render(t.Context(), "page.tmpl", nil)
	require.NoError(t, err)
	assert.Equal(t, "hello", out)

	// The template is edited after startup to read a secret.
	require.NoError(t, os.WriteFile(filepath.Join(dir, "page.tmpl"), []byte(`{{index .Config "auth.signingKey"}}`), 0o644))
	out, err = p.Render(t.Context(), "page.tmpl", nil)
	require.Error(t, err)
	assert.Empty(t, out)
	assert.NotContains(t, err.Error(), "MUST-NOT-LEAK")
}

// The templates that ship with prefab only need the default keys.
func TestBuiltInTemplatesLoadWithDefaults(t *testing.T) {
	setSecrets(t)
	p := Plugin()
	require.NoError(t, p.Load([]string{"default"}))
	out, err := p.Render(t.Context(), "auth_magiclink_subject", nil)
	require.NoError(t, err)
	assert.Contains(t, out, "Sign in to Test App")
}

func TestZeroValuePluginExposesOnlyDefaults(t *testing.T) {
	setSecrets(t)
	p := &TemplatePlugin{}
	cfg := p.exposedConfig()
	assert.Equal(t, map[string]interface{}{"name": "Test App", "address": "https://app.example.com"}, cfg)
}
