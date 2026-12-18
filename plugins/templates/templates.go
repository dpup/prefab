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
//
// # Concurrency
//
// Render, Load and Init may be called from any number of goroutines. Parsing
// always builds a new template set, which is checked and then published as a
// whole; a set that has been published is never parsed into again. Render
// takes the set that is current when it starts and uses only that one, so a
// concurrent Load neither blocks it nor changes what it renders, and a Load
// that fails leaves the previous set, and the previous list of directories,
// in place.
//
// With `templates.alwaysParse` every Render reads and parses all the template
// files into a set of its own, so edits show up without a restart and
// concurrent renders share nothing. A file that does not parse (or that fails
// the check above) makes every Render return that error until it is fixed.
// This costs a directory walk and a full parse per render: it is meant for
// development, and a warning is logged at startup when it is enabled.
package templates

import (
	"bufio"
	"bytes"
	"context"
	"html/template"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/dpup/prefab"
	"github.com/dpup/prefab/errors"
	"google.golang.org/grpc/codes"
)

func init() {
	prefab.RegisterConfigKeys(
		prefab.ConfigKeyInfo{
			Key:         "templates.alwaysParse",
			Description: "Whether to re-read and reparse all templates on every render. Development only: leave false in production",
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

// alwaysParseWarning is logged once when templates.alwaysParse is enabled.
const alwaysParseWarning = "templates: templates.alwaysParse is enabled, so every render re-reads and re-parses all template files. " +
	"This is a development convenience: set templates.alwaysParse to false in production."

// templateSet is one parsed generation of templates. It is built in full by
// build before any other goroutine can see it and nothing is parsed into it
// afterwards, so it can be shared freely: executing a html/template set from
// several goroutines is safe, parsing into one that is in use is not.
type templateSet struct {
	// dirs are the directories the set was parsed from. Never modified.
	dirs []string
	tmpl *template.Template
}

// TemplatePlugin exposes utilities for reading and rendering go templates.
//
// It is safe for concurrent use. See the package documentation.
type TemplatePlugin struct {
	// alwaysParse and dirs come from configuration and are not modified once
	// the plugin is constructed. dirs is only the starting list: directories
	// added by Load live in the current templateSet.
	alwaysParse bool
	dirs        []string

	// current is the published template set, nil until Init or Load succeeds.
	// It is only ever replaced as a whole.
	current atomic.Pointer[templateSet]
	// loadMu serialises Init and Load, which derive the next set from the
	// current one, so that concurrent calls do not lose each other's
	// directories. Render does not take it.
	loadMu sync.Mutex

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
	return p.reload(nil)
}

// Load templates (*.tmpl) contained within the provided directories and all
// their sub-directories, in addition to those already loaded.
//
// All directories are parsed again into a new template set, which replaces the
// current one only if every file parses and passes the configuration check
// described in the package documentation. On error nothing changes. Load may
// be called at any time, including while other goroutines call Render: they
// finish with the set they started with.
func (p *TemplatePlugin) Load(dirs []string) error {
	return p.reload(dirs)
}

// reload parses the current directories plus extra into a new set and
// publishes it.
func (p *TemplatePlugin) reload(extra []string) error {
	if p.configErr != nil {
		return p.configErr
	}
	if p.alwaysParse {
		p.notify([]string{alwaysParseWarning})
	}
	p.loadMu.Lock()
	defer p.loadMu.Unlock()
	set, err := p.build(slices.Concat(p.activeDirs(p.current.Load()), extra))
	if err != nil {
		return err
	}
	p.current.Store(set)
	return nil
}

// activeDirs returns the directories that set was parsed from, or the
// configured ones when nothing has been loaded yet. The result must not be
// modified.
func (p *TemplatePlugin) activeDirs(set *templateSet) []string {
	if set != nil {
		return set.dirs
	}
	return p.dirs
}

// build parses every template under dirs into a new set and runs the static
// check on it. It reads no mutable state of the plugin and the set it returns
// is not yet visible to anyone else, so it may run concurrently with anything.
// On error there is no set.
func (p *TemplatePlugin) build(dirs []string) (*templateSet, error) {
	if p.configErr != nil {
		return nil, p.configErr
	}
	tmpl := template.New("").Funcs(template.FuncMap{
		// template functions can be added here.
	})
	for _, dir := range dirs {
		if err := parseDir(tmpl, dir); err != nil {
			return nil, err
		}
	}
	// The check reads the parse trees, which html/template rewrites the first
	// time a template is executed: it has to happen here, before publication.
	warnings, err := p.checkConfigRefs(tmpl)
	if err != nil {
		return nil, err
	}
	if report := p.skippedReport(); report != "" {
		warnings = append(warnings, report)
	}
	p.notify(warnings)
	return &templateSet{dirs: slices.Clone(dirs), tmpl: tmpl}, nil
}

// notify writes startup notices to the log: the warnings of the static check,
// the list of config keys that the allow-list covers but the filter
// withholds, and the alwaysParse warning. Each notice is written once per
// plugin.
func (p *TemplatePlugin) notify(notices []string) {
	p.reportMu.Lock()
	defer p.reportMu.Unlock()
	for _, w := range notices {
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
//
// Render is safe to call concurrently, with itself and with Load. Each call
// uses the template set that is current when it starts. With
// `templates.alwaysParse` it instead parses the template files into a set of
// its own first, and returns the error if any of them fails to parse.
func (p *TemplatePlugin) Render(ctx context.Context, name string, data interface{}) (string, error) {
	if p.configErr != nil {
		return "", p.configErr
	}
	// The only read of shared state: everything below uses this set.
	set := p.current.Load()
	if p.alwaysParse {
		// A set of this call's own, from the files as they are now. It is not
		// published: other renders build theirs, and the directories are still
		// taken from the set that Init or Load installed.
		fresh, err := p.build(p.activeDirs(set))
		if err != nil {
			return "", err
		}
		set = fresh
	}
	if set == nil {
		return "", errors.NewC("no templates have been initialized", codes.Internal)
	}
	var b bytes.Buffer
	w := bufio.NewWriter(&b)
	err := set.tmpl.ExecuteTemplate(w, name, TemplateData{Data: data, Config: p.exposedConfig()})
	if err != nil {
		return "", errors.WrapPrefix(err, "template execution failed (hint: data is wrapped, use .Data.FieldName to access fields)", 0)
	}
	w.Flush()

	return b.String(), nil
}

// parseDir parses the *.tmpl files under dir into tmpl.
func parseDir(tmpl *template.Template, dir string) error {
	return filepath.Walk(dir, func(path string, _ os.FileInfo, _ error) error {
		if strings.HasSuffix(path, ".tmpl") {
			if _, err := tmpl.ParseFiles(path); err != nil {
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
