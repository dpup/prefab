// Package templates provides plugins access to Go templates.
//
// Configuration:
// |-----------------------------------|-----------------------|
// | Env                               | JSON                  |
// | ----------------------------------|-----------------------|
// | PF__TEMPLATES__ALWAYS_PARSE       | templates.alwaysParse |
// | PF__TEMPLATES__DIRS               | templates.dirs        |
// | PF__TEMPLATES__EXPOSE_CONFIG      | templates.exposeConfig|
// |-----------------------------------|-----------------------|
//
// # Configuration in templates
//
// Templates can read configuration through .Config, but only the keys that the
// application has chosen to expose. `name` and `address` are always available.
// Other keys must be listed in `templates.exposeConfig` or passed to
// WithExposedConfig. .Config is a flat map keyed by the full dotted name:
//
//	{{index .Config "app.version"}}
//	{{.Config.name}}
//
// An entry names a key exactly, or is a prefix that covers every key beneath
// it ("app" covers "app.version" and "app.support.email"). The two are treated
// differently:
//
//   - A key registered as secret (prefab.ConfigKeyInfo.Secret, set for every
//     credential prefab itself reads, such as auth.signingKey,
//     auth.google.secret and email.smtp.password) is never exposed. Listing it
//     is a startup error, and a prefix entry skips it. Applications should
//     register their own credentials the same way.
//   - A key that is listed exactly is exposed as it is. The entry states that
//     the key is meant for templates, so nothing about its name or value is
//     second-guessed: "app.passwordResetUrl" works, and so would a key that
//     holds a credential. Check what an exact entry names.
//   - A key reached only through a prefix entry passes a conservative filter:
//     it is skipped when its name looks like a secret (it contains secret,
//     password, pass, pwd, token, apiKey, dsn, salt, pepper, webhook, cert or
//     similar, has a segment ending in key, or ends in auth; case, '.', '_'
//     and '-' are ignored) or when its value looks like a credential (a PEM
//     block, a URL with user information, user:password@host, a password= or
//     api_key= parameter, a Basic or Bearer value, a well known token prefix).
//     Skipped keys are logged by name when templates are loaded. To expose
//     one that is not a secret, add an exact entry for it.
//
// Only plain values are exposed: strings, numbers, booleans, lists and
// string-keyed maps of those. Other values are dropped.
//
// The allow-list is fixed when the plugin is constructed: later changes to
// `templates.exposeConfig` have no effect. Values are read from the
// configuration on every Render, and are filtered each time.
//
// # Checking templates
//
// A template file that reads a literal key that is not exposed, as
// {{index .Config "key"}} or {{.Config.key}}, fails to load with an error
// naming the template and the key, since it would otherwise render as empty.
// Inside a {{define}} block the same finding is logged as a warning, because
// the dot there is whatever the caller passed. This check is a best-effort aid
// and not what protects configuration: it does not see computed keys or
// .Config reached through a variable, a pipeline, {{with}}, {{range}} or
// {{template}}. Those read the same filtered map and render as empty.
package templates

import (
	"bufio"
	"bytes"
	"context"
	"html/template"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/dpup/prefab"
	"github.com/dpup/prefab/errors"
	"google.golang.org/grpc/codes"
)

func init() {
	prefab.RegisterConfigKeys(
		prefab.ConfigKeyInfo{
			Key:         "templates.alwaysParse",
			Description: "Whether to reparse templates on every execution",
			Type:        "bool",
		},
		prefab.ConfigKeyInfo{
			Key:         "templates.dirs",
			Description: "Directories to load templates from",
			Type:        "[]string",
		},
		prefab.ConfigKeyInfo{
			Key:         exposeConfigKey,
			Description: "Config keys (exposed as they are) or key prefixes (filtered for secret-looking names and values) that templates may read through .Config, in addition to name and address. Keys registered as secret are never exposed",
			Type:        "[]string",
		},
	)
}

// Constant name for identifying the templates plugin.
const PluginName = "templates"

// TemplateOption customizes the configuration of the templates plugin.
type TemplateOption func(*TemplatePlugin)

// WithExposedConfig makes additional configuration keys readable by templates
// through .Config, on top of `name`, `address` and anything listed in
// `templates.exposeConfig`.
//
// An entry that names a key exactly exposes that key as it is, with no check
// of its name or value: only list keys whose values are fit to appear in
// rendered output. An entry that is a prefix exposes the keys beneath it
// ("app" exposes "app.version"), except those whose name or value looks like a
// credential; add an exact entry for a key that the filter skips wrongly.
//
// Keys registered as secret (prefab.ConfigKeyInfo.Secret), for example
// "auth.signingKey" or "email.smtp.password", are never exposed; naming one
// makes Init, Load and Render fail.
func WithExposedConfig(keys ...string) TemplateOption {
	return func(p *TemplatePlugin) {
		if p.configErr == nil {
			p.configErr = validateExposed(keys, "templates.WithExposedConfig")
		}
		p.exposed = append(p.exposed, keys...)
	}
}

// Plugin returns a new TemplatePlugin.
func Plugin(opts ...TemplateOption) *TemplatePlugin {
	p := &TemplatePlugin{
		alwaysParse: prefab.Config.Bool("templates.alwaysParse"),
		dirs:        prefab.Config.Strings("templates.dirs"),
		exposed:     configStrings(exposeConfigKey),
	}
	p.configErr = validateExposed(p.exposed, exposeConfigKey)
	for _, opt := range opts {
		opt(p)
	}
	return p
}

// TemplatePlugin exposes utilities for reading and rendering go templates.
type TemplatePlugin struct {
	alwaysParse bool
	dirs        []string
	templates   *template.Template

	// exposed lists the config keys and prefixes that templates may read, in
	// addition to defaultExposedConfig.
	exposed []string
	// configErr records an invalid allow-list. It is returned by Init, Load
	// and Render so that a misconfigured plugin never renders.
	configErr error

	// logf writes startup notices; nil means the standard logger. reported
	// holds the notices already written, so that each appears once.
	logf     func(format string, args ...any)
	reportMu sync.Mutex
	reported map[string]bool
}

// From prefab.Plugin.
func (p *TemplatePlugin) Name() string {
	return PluginName
}

// From prefab.InitializablePlugin.
func (p *TemplatePlugin) Init(ctx context.Context, r *prefab.Registry) error {
	// Parse templates on initialization.
	return p.parseAll()
}

// finishLoad runs the static check on the parsed templates and writes its
// warnings, and the list of config keys that the allow-list covers but the
// filter withholds, to the log. Each notice is written once per plugin.
func (p *TemplatePlugin) finishLoad() error {
	warnings, err := p.checkConfigRefs()
	if err != nil {
		return err
	}
	if report := p.skippedReport(); report != "" {
		warnings = append(warnings, report)
	}
	p.reportMu.Lock()
	defer p.reportMu.Unlock()
	for _, w := range warnings {
		if p.reported[w] {
			continue
		}
		if p.reported == nil {
			p.reported = map[string]bool{}
		}
		p.reported[w] = true
		if p.logf != nil {
			p.logf("%s", w)
		} else {
			log.Printf("%s", w)
		}
	}
	return nil
}

// Load templates (*.tmpl) contained within the provided directory and all
// sub-directories.
func (p *TemplatePlugin) Load(dirs []string) error {
	if p.configErr != nil {
		return p.configErr
	}
	p.init()
	p.dirs = append(p.dirs, dirs...)
	for _, dir := range p.dirs {
		if err := p.parse(dir); err != nil {
			return err
		}
	}

	return p.finishLoad()
}

// Render executes a template by name with the provided data.
//
// The data parameter is wrapped in a TemplateData struct before being passed to the
// template. Within templates, access your data fields using .Data.FieldName, not
// .FieldName directly. The Config field provides access to the configuration
// values that the application has exposed to templates (see WithExposedConfig),
// as a flat map keyed by the full dotted name. The values are read from the
// configuration, and filtered, on every call; which keys may be exposed was
// fixed when the plugin was constructed.
//
// Example template usage:
//
//	Hello, {{.Data.Name}}!
//	Welcome to {{.Config.name}}
//	App version: {{index .Config "app.version"}}
func (p *TemplatePlugin) Render(ctx context.Context, name string, data interface{}) (string, error) {
	if p.configErr != nil {
		return "", p.configErr
	}
	if p.alwaysParse {
		if err := p.parseAll(); err != nil {
			return "", err
		}
	}
	if p.templates == nil {
		return "", errors.NewC("no templates have been initialized", codes.Internal)
	}
	var b bytes.Buffer
	w := bufio.NewWriter(&b)
	err := p.templates.ExecuteTemplate(w, name, TemplateData{Data: data, Config: p.exposedConfig()})
	if err != nil {
		w.Flush()
		return "", errors.WrapPrefix(err, "template execution failed (hint: data is wrapped, use .Data.FieldName to access fields)", 0)
	}
	w.Flush()

	return b.String(), nil
}

func (p *TemplatePlugin) init() {
	if p.templates == nil || p.alwaysParse {
		p.templates = template.New("").Funcs(template.FuncMap{
			// template functions can be added here.
		})
	}
}

func (p *TemplatePlugin) parseAll() error {
	if p.configErr != nil {
		return p.configErr
	}
	p.init()
	for _, dir := range p.dirs {
		if err := p.parse(dir); err != nil {
			return err
		}
	}
	return p.finishLoad()
}

func (p *TemplatePlugin) parse(dir string) error {
	return filepath.Walk(dir, func(path string, _ os.FileInfo, _ error) error {
		if strings.HasSuffix(path, ".tmpl") {
			if _, err := p.templates.ParseFiles(path); err != nil {
				return err
			}
		}
		return nil
	})
}

// TemplateData is the wrapper struct passed to all templates during rendering.
// Templates should access the original data via .Data and configuration via .Config.
type TemplateData struct {
	// Data contains the user-provided data passed to Render.
	Data interface{}
	// Config contains the configuration values that are exposed to templates:
	// `name`, `address`, and the keys allowed by `templates.exposeConfig` or
	// WithExposedConfig. It is a flat map keyed by the full dotted name, for
	// example "app.version", so nested access ({{.Config.app.version}}) does
	// not work: use {{index .Config "app.version"}}. Keys registered as secret
	// are never included.
	Config map[string]interface{}
}
