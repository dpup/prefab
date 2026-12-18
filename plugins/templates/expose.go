package templates

import (
	"fmt"
	"html/template"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"text/template/parse"

	"github.com/dpup/prefab"
	"github.com/dpup/prefab/errors"
	"github.com/dpup/prefab/internal/config"
	"google.golang.org/grpc/codes"
)

const exposeConfigKey = "templates.exposeConfig"

// defaultExposedConfig lists the configuration keys that every template can
// read. They are the user-facing service name and its external address, which
// the built-in templates use and which appear in responses and emails anyway.
var defaultExposedConfig = []string{"name", "address"}

// secretNameMarkers are matched against the names of configuration keys that
// are reached through a prefix entry of the allow-list. The key is lower-cased
// and '.', '_' and '-' are removed first, so "auth.signing.key",
// "auth.signing_key" and "auth.signingKey" are the same name. A key that
// contains one of the markers is not exposed.
//
// The list is deliberately broad: a false positive costs the developer one
// exact allow-list entry, a false negative leaks a credential.
var secretNameMarkers = []string{
	"signingkey",
	"secret",
	"password",
	"passwd",
	"pass",
	"pwd",
	"token",
	"apikey",
	"accesskey",
	"privatekey",
	"encryptionkey",
	"masterkey",
	"sharedkey",
	"credential",
	"dsn",
	"pepper",
	"salt",
	"webhook",
	"cert",
}

// secretSegmentSuffixes are matched against each dot-separated segment of a
// key: "auth.hmacKey", "billing.stripe.key" and "auth.keys.current" all have a
// segment that ends in "key" or "keys".
var secretSegmentSuffixes = []string{"key", "keys"}

// secretFinalSuffixes are matched against the last segment only, so that
// "app.basicAuth" and "proxy.auth" are skipped while keys beneath "auth" are
// not.
var secretFinalSuffixes = []string{"auth"}

// foldName lower-cases a key or key segment and removes '_' and '-'.
func foldName(s string) string {
	return strings.NewReplacer("_", "", "-", "").Replace(strings.ToLower(s))
}

// secretName returns the marker that makes a key name look like a secret, or
// "". It is the conservative filter applied to keys reached through a prefix
// entry, and to the keys of maps nested inside their values.
func secretName(key string) string {
	folded := foldName(key)
	joined := strings.ReplaceAll(folded, ".", "")
	for _, m := range secretNameMarkers {
		if strings.Contains(joined, m) {
			return m
		}
	}
	segments := strings.Split(folded, ".")
	for _, seg := range segments {
		for _, suffix := range secretSegmentSuffixes {
			if strings.HasSuffix(seg, suffix) {
				return suffix
			}
		}
	}
	for _, suffix := range secretFinalSuffixes {
		if strings.HasSuffix(segments[len(segments)-1], suffix) {
			return suffix
		}
	}
	return ""
}

// credentialPatterns recognise string values that carry a credential whatever
// the key is called. They are applied to values reached through a prefix
// entry.
var credentialPatterns = []struct {
	what string
	re   *regexp.Regexp
}{
	{"a PEM block", regexp.MustCompile(`-----BEGIN [A-Z0-9 ]+-----`)},
	// postgres://user:pass@host/db, https://token@github.com/o/r
	{"a URL with user information", regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.\-]*://[^/?#\s]*@`)},
	// user:pass@tcp(host:3306)/db, user:pass@host
	{"user:password@host", regexp.MustCompile(`^\s*[^\s/?#@:]+:[^\s/?#@]+@`)},
	// "host=db password=x", "?api_key=x", "AccountKey=x;"
	{"a credential parameter", regexp.MustCompile(
		`(?i)(^|[?&;,\s])(password|passwd|pwd|pass|secret|client_?secret|token|access_?token|auth_?token|api_?key|access_?key|` +
			`account_?key|shared_?access_?key|key|sig|signature|auth|authorization)\s*=\s*[^&;\s]`)},
	{"an Authorization header value", regexp.MustCompile(`(?i)^\s*(basic|bearer|token)\s+[A-Za-z0-9+/=._~\-]{8,}\s*$`)},
	{"an API token", regexp.MustCompile(
		`\b(sk_live_|sk_test_|rk_live_|rk_test_|whsec_|ghp_|gho_|ghu_|ghs_|ghr_|github_pat_|glpat-|xox[abeoprs]-|sk-[A-Za-z0-9_\-]{16}|` +
			`AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|AIza[0-9A-Za-z_\-]{30}|SG\.[A-Za-z0-9_\-]{16}|eyJ[A-Za-z0-9_\-]{8,}\.eyJ)`)},
}

// webhookMarkers are substrings of URLs whose path is itself the credential.
// They are matched as plain substrings: this is a detector for secrets in
// values, not a host check, so a marker anywhere in the value counts.
var webhookMarkers = []string{
	"hooks.slack.com/services/",
	"discord.com/api/webhooks/",
	"discordapp.com/api/webhooks/",
}

// addressSchemes are URI schemes of the form "scheme:user@host" that would
// otherwise be read as "user:password@host".
var addressSchemes = regexp.MustCompile(`(?i)^\s*(mailto|sip|sips|xmpp|acct|im):`)

// credentialValue describes why a string looks like it carries a credential,
// or returns "".
func credentialValue(s string) string {
	for _, p := range credentialPatterns {
		if !p.re.MatchString(s) {
			continue
		}
		if p.what == "user:password@host" && addressSchemes.MatchString(s) {
			continue
		}
		return p.what
	}
	lower := strings.ToLower(s)
	for _, m := range webhookMarkers {
		if strings.Contains(lower, m) {
			return "a webhook URL"
		}
	}
	return ""
}

// configStrings reads a list from config, accepting the comma separated form
// that an environment variable provides.
func configStrings(key string) []string {
	if s, ok := prefab.Config.Get(key).(string); ok {
		var out []string
		for _, part := range strings.Split(s, ",") {
			if part = strings.TrimSpace(part); part != "" {
				out = append(out, part)
			}
		}
		return out
	}
	return prefab.Config.Strings(key)
}

// builtinSecrets are the credentials that prefab's own plugins read. The
// plugins register them as secret themselves; they are repeated here so that
// the rule does not depend on which plugins a binary happens to link.
var builtinSecrets = []string{
	"auth.signingKey",
	"auth.signingKeys",
	"auth.magiclink.signingKey",
	"auth.magiclink.signingKeys",
	"auth.google.secret",
	"email.smtp.password",
	"server.csrfSigningKey",
	"server.csrfSigningKeys",
	"oauth.consentSigningKey",
	"oauth.consentSigningKeys",
}

// secretKeys returns the config keys that are never exposed: those registered
// with ConfigKeyInfo.Secret, by prefab or by the application, and
// builtinSecrets.
func secretKeys() []string {
	return append(config.SecretKeys(), builtinSecrets...)
}

// registeredSecret returns the registered secret key (ConfigKeyInfo.Secret)
// that key is, or lies beneath, or "". Names are compared ignoring case, '_'
// and '-', so that a secret set under a slightly different spelling, such as
// the "auth.signingkey" that PF__AUTH__SIGNINGKEY produces, is covered.
func registeredSecret(key string, secrets []string) string {
	folded := foldName(key)
	for _, s := range secrets {
		fs := foldName(s)
		if folded == fs || strings.HasPrefix(folded, fs+".") {
			return s
		}
	}
	return ""
}

// validateExposed checks allow-list entries supplied by the application.
func validateExposed(entries []string, source string) error {
	secrets := secretKeys()
	for _, e := range entries {
		switch {
		case e == "" || strings.Trim(e, ".*") == "":
			return errors.NewC(fmt.Sprintf(
				"templates: %s contains %q; exposing all configuration to templates is not supported, list the keys or prefixes that templates need",
				source, e), codes.FailedPrecondition)
		case strings.ContainsAny(e, "*"):
			return errors.NewC(fmt.Sprintf(
				"templates: %s entry %q: wildcards are not supported; an entry exposes the key itself and every key beneath it (use %q)",
				source, e, strings.TrimRight(e, ".*")), codes.FailedPrecondition)
		case strings.HasPrefix(e, ".") || strings.HasSuffix(e, "."):
			return errors.NewC(fmt.Sprintf(
				"templates: %s entry %q must not start or end with a dot", source, e), codes.FailedPrecondition)
		}
		if s := registeredSecret(e, secrets); s != "" {
			return errors.NewC(fmt.Sprintf(
				"templates: %s lists %q, but %q is registered as a secret config key and is never exposed to templates; "+
					"remove it from the list, and if a template really needs the value pass it in the data given to Render",
				source, e, s), codes.FailedPrecondition)
		}
	}
	return nil
}

// verdict is the outcome of deciding whether a config key is exposed.
type verdict int

const (
	// notListed: no allow-list entry covers the key.
	notListed verdict = iota
	// exposedExact: the key is `name`, `address` or is listed exactly. Its
	// value is exposed as it is.
	exposedExact
	// exposedByPrefix: the key lies beneath a listed prefix and passed the
	// filter. Parts of its value may have been removed.
	exposedByPrefix
	// skippedSecret: the key is registered as secret.
	skippedSecret
	// skippedName: reached through a prefix, name looks like a secret.
	skippedName
	// skippedValue: reached through a prefix, value looks like a credential.
	skippedValue
	// skippedType: the value has a type that is not exposed.
	skippedType
)

// decision records how a key was judged, for error and log messages. It never
// holds a config value.
type decision struct {
	verdict verdict
	// entry is the allow-list entry that covers the key.
	entry string
	// detail is the registered secret, the name marker, the kind of
	// credential the value looked like, or the unsupported type.
	detail string
	// redacted is set when part of an exposed value was removed.
	redacted bool
}

func (d decision) exposed() bool {
	return d.verdict == exposedExact || d.verdict == exposedByPrefix
}

// reason describes a skipped key in a few words.
func (d decision) reason() string {
	switch d.verdict {
	case skippedSecret:
		return "registered as a secret"
	case skippedName:
		return fmt.Sprintf("name contains %q", d.detail)
	case skippedValue:
		return "value looks like " + d.detail
	case skippedType:
		return "values of type " + d.detail + " are not exposed"
	case exposedByPrefix:
		if d.redacted {
			return "partly removed: " + d.detail
		}
	}
	return ""
}

// covering returns the allow-list entry that covers key and whether it names
// the key exactly. An exact entry wins over a prefix.
func (p *TemplatePlugin) covering(key string) (entry string, exact, ok bool) {
	for _, list := range [][]string{defaultExposedConfig, p.exposed} {
		for _, e := range list {
			switch {
			case key == e:
				return e, true, true
			case strings.HasPrefix(key, e+".") && !ok:
				entry, ok = e, true
			}
		}
	}
	return entry, false, ok
}

// decide judges one config key. hasValue is false when only the name is known
// (a key that a template names but that is not in the configuration).
//
// The rules, in order:
//
//  1. A key that no allow-list entry covers is not exposed.
//  2. A key registered as secret is never exposed.
//  3. A key that is listed exactly is exposed as it is: the application has
//     said that this key is meant for templates, so neither its name nor its
//     value is second-guessed.
//  4. A key reached only through a prefix entry is exposed unless its name or
//     its value looks like a credential.
//
// In every case only plain values are exposed, see plainValue.
func (p *TemplatePlugin) decide(key string, value interface{}, hasValue bool, secrets []string) (interface{}, decision) {
	entry, exact, ok := p.covering(key)
	if !ok {
		return nil, decision{verdict: notListed}
	}
	d := decision{entry: entry}
	if s := registeredSecret(key, secrets); s != "" {
		d.verdict, d.detail = skippedSecret, s
		return nil, d
	}
	if !exact {
		if m := secretName(key); m != "" {
			d.verdict, d.detail = skippedName, m
			return nil, d
		}
	}
	if !hasValue {
		if exact {
			d.verdict = exposedExact
		} else {
			d.verdict = exposedByPrefix
		}
		return nil, d
	}
	f := filter{strict: !exact}
	out, keep := f.value(value, true)
	if !keep {
		d.verdict, d.detail = f.verdict, f.detail
		return nil, d
	}
	d.redacted, d.detail = f.redacted, f.detail
	if exact {
		d.verdict = exposedExact
	} else {
		d.verdict = exposedByPrefix
	}
	return out, d
}

// filter copies a config value, keeping only what templates may see.
type filter struct {
	// strict applies the name and value heuristics, for values reached
	// through a prefix entry.
	strict bool

	verdict  verdict
	detail   string
	redacted bool
}

func (f *filter) note(v verdict, detail string, top bool) {
	if top {
		f.verdict = v
	} else {
		f.redacted = true
	}
	// Maps are walked in no particular order: keep the detail that sorts
	// first so that the same value always gives the same message.
	if f.detail == "" || detail < f.detail {
		f.detail = detail
	}
}

// value returns the plain copy of v and whether to keep it. Only plain values
// are exposed: nil, booleans, numbers, strings, []string, []interface{} and
// map[string]interface{} of those. Anything else (structs, pointers, typed
// maps such as map[string]string or map[interface{}]interface{}, slices of
// maps or of other types) is dropped rather than walked, whether the key was
// listed exactly or not: a template can call exported methods and read
// exported fields, which is more than a configuration value should offer.
//
// With strict set, nested map keys whose name looks like a secret are removed
// and strings that look like credentials are dropped.
func (f *filter) value(v interface{}, top bool) (interface{}, bool) {
	switch t := v.(type) {
	case nil, bool, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, float32, float64:
		return v, true
	case string:
		return f.str(t, top)
	case []string:
		out := make([]string, len(t))
		for i, s := range t {
			if kept, keep := f.str(s, false); keep {
				out[i] = kept
			}
		}
		return out, true
	case []interface{}:
		out := make([]interface{}, len(t))
		for i, elem := range t {
			if kept, keep := f.value(elem, false); keep {
				out[i] = kept
			}
		}
		return out, true
	case map[string]interface{}:
		return f.mapValue(t), true
	default:
		return f.other(v, top)
	}
}

func (f *filter) str(s string, top bool) (string, bool) {
	if f.strict {
		if what := credentialValue(s); what != "" {
			f.note(skippedValue, what, top)
			return "", false
		}
	}
	return s, true
}

func (f *filter) mapValue(m map[string]interface{}) map[string]interface{} {
	out := make(map[string]interface{}, len(m))
	for k, elem := range m {
		if f.strict {
			if marker := secretName(k); marker != "" {
				f.note(skippedName, fmt.Sprintf("a nested key whose name contains %q", marker), false)
				continue
			}
		}
		if kept, keep := f.value(elem, false); keep {
			out[k] = kept
		}
	}
	return out
}

// other handles values that are not of a basic type. Named scalar types,
// such as time.Duration, are plain values too; everything else is dropped.
func (f *filter) other(v interface{}, top bool) (interface{}, bool) {
	switch rv := reflect.ValueOf(v); rv.Kind() {
	case reflect.Bool, reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Float32, reflect.Float64:
		return v, true
	case reflect.String:
		s, keep := f.str(rv.String(), top)
		return s, keep
	default:
		f.note(skippedType, fmt.Sprintf("%T", v), top)
		return nil, false
	}
}

// exposedConfig builds the map that templates see as .Config: the allow-listed
// subset of the flattened configuration. Values are read from the
// configuration each time, so a value that changes after startup is judged
// again; the allow-list itself is fixed when the plugin is constructed.
func (p *TemplatePlugin) exposedConfig() map[string]interface{} {
	out := map[string]interface{}{}
	secrets := secretKeys()
	for key, value := range prefab.Config.All() {
		if v, d := p.decide(key, value, true, secrets); d.exposed() {
			out[key] = v
		}
	}
	return out
}

// skippedReport lists, by name only, the config keys that an allow-list entry
// covers but that are not exposed, or only partly, with the reason for each.
func (p *TemplatePlugin) skippedReport() string {
	secrets := secretKeys()
	var lines []string
	for key, value := range prefab.Config.All() {
		_, d := p.decide(key, value, true, secrets)
		if d.verdict == notListed {
			continue
		}
		if r := d.reason(); r != "" {
			lines = append(lines, fmt.Sprintf("%s (%s)", key, r))
		}
	}
	if len(lines) == 0 {
		return ""
	}
	sort.Strings(lines)
	return "templates: these config keys are covered by " + exposeConfigKey + " or templates.WithExposedConfig but are not exposed " +
		"to templates, or only in part, and read as empty: " + strings.Join(lines, "; ") + ". Keys reached through a prefix entry are " +
		"filtered conservatively by name and value. If one of them is not a secret, list it exactly: exact entries are exposed as " +
		"they are, without this filter. Keys registered as secret and values that are not plain data can never be exposed."
}

// The static check.
//
// checkConfigRefs looks for templates that read a literal configuration key
// that will not be there, because that otherwise renders as an empty string,
// which is easy to miss. It is a convenience for developers and not a
// security boundary: what a template can read is decided by exposedConfig
// when the template is rendered, whatever the template says.
//
// It recognises `index .Config "key"`, `.Config.key` and the `$.Config` forms
// of both, where "." is the data passed to Render. For a template file such a
// reference to a key that is not exposed is an error. Inside a {{define}}
// block the dot is whatever the caller passes to {{template}}, which may be
// something else that happens to have a Config field, so there it is reported
// as a warning.
//
// It does not see: keys computed at run time (`index .Config .Data.Key`,
// `index .Config (print "a." "b")`), .Config reached through a variable or a
// parenthesised expression (`$c := .Config`, `$d := .` then `$d.Config`,
// `(.Config).key`, `index (.Config) "key"`), .Config passed on (`with
// .Config`, `range .Config`, `template "x" .Config`, `.Config | ...`), or a
// reference to "." inside {{with}} and {{range}}. All of those read from the
// same filtered map and render as empty for keys that are not exposed.
//
// It must be given a set that has not been executed yet: it reads the parse
// trees, which html/template rewrites on first execution.
func (p *TemplatePlugin) checkConfigRefs(set *template.Template) (warnings []string, err error) {
	secrets := secretKeys()
	all := prefab.Config.All()
	tmpls := set.Templates()
	sort.Slice(tmpls, func(i, j int) bool { return tmpls[i].Name() < tmpls[j].Name() })
	for _, t := range tmpls {
		if t.Tree == nil || t.Tree.Root == nil {
			continue
		}
		// A template that ParseFiles created for the file itself has the
		// file's base name; anything else in the file came from {{define}}.
		defined := t.Tree.ParseName != t.Name()
		for _, ref := range configRefs(t.Tree.Root, true, nil) {
			value, hasValue := all[ref.key]
			_, d := p.decide(ref.key, value, hasValue, secrets)
			msg := refMessage(t, ref, d)
			if msg == "" {
				continue
			}
			if !defined && !d.exposed() {
				return nil, errors.NewC("templates: "+msg, codes.FailedPrecondition)
			}
			if defined {
				msg += " (inside {{define}} the dot may not be the data passed to Render, so this is a warning and not an error)"
			}
			warnings = append(warnings, "templates: "+msg)
		}
	}
	return warnings, nil
}

// refMessage describes what is wrong with a reference, or returns "".
func refMessage(t *template.Template, ref configRef, d decision) string {
	name := fmt.Sprintf("template %q", t.Name())
	if file := t.Tree.ParseName; file != "" && file != t.Name() {
		name += fmt.Sprintf(" (defined in %q)", file)
	}
	// {{.Config.app.version}} reads the key "app" of a flat map and then the
	// field "version" of the result. It never reads "app.version".
	nested := ""
	if ref.rest != "" {
		nested = fmt.Sprintf(" Note that {{.Config.%s.%s}} reads the key %q, not %q: .Config is a flat map keyed by the full dotted name, "+
			"so write {{index .Config %q}}.", ref.key, ref.rest, ref.key, ref.key+"."+ref.rest, ref.key+"."+ref.rest)
	}
	how := "add it to " + exposeConfigKey + " (or use templates.WithExposedConfig), or pass the value in the data given to Render"
	switch d.verdict {
	case exposedExact, exposedByPrefix:
		if ref.rest == "" {
			return ""
		}
		return fmt.Sprintf("%s uses {{.Config.%s.%s}}, which renders as empty.%s", name, ref.key, ref.rest, nested)
	case skippedSecret:
		return fmt.Sprintf("%s reads config key %q, which is registered as a secret and is never exposed to templates; "+
			"if the template really needs the value pass it in the data given to Render.%s", name, ref.key, nested)
	case skippedName, skippedValue:
		return fmt.Sprintf("%s reads config key %q, which is beneath the exposed prefix %q but is skipped because its %s. "+
			"Keys reached through a prefix are filtered conservatively. If %q is not a secret, list it exactly in %s: "+
			"an exact entry is exposed as it is, without this filter.%s",
			name, ref.key, d.entry, d.reason(), ref.key, exposeConfigKey, nested)
	case skippedType:
		return fmt.Sprintf("%s reads config key %q, which cannot be exposed to templates because %s; "+
			"pass the value in the data given to Render.%s", name, ref.key, d.reason(), nested)
	default:
		return fmt.Sprintf("%s reads config key %q, which is not exposed to templates; %s.%s", name, ref.key, how, nested)
	}
}

// configField is the name of the TemplateData field that holds configuration.
const configField = "Config"

// configRef is a literal read of a config key found in a template.
type configRef struct {
	// key is the key looked up in the .Config map.
	key string
	// rest is what follows the key in the field form: for
	// {{.Config.app.version}} key is "app" and rest is "version".
	rest string
}

// configRefs walks a parse tree and returns the literal config keys it reads.
// dotIsRoot tracks whether "." still refers to the TemplateData passed to
// Render; inside {{with}} and {{range}} only the "$" form is considered.
func configRefs(node parse.Node, dotIsRoot bool, out []configRef) []configRef {
	switch n := node.(type) {
	case *parse.CommandNode:
		if key, ok := indexedConfigKey(n, dotIsRoot); ok {
			out = append(out, configRef{key: key})
		}
	case *parse.FieldNode:
		if dotIsRoot && len(n.Ident) >= 2 && n.Ident[0] == configField {
			out = append(out, configRef{key: n.Ident[1], rest: strings.Join(n.Ident[2:], ".")})
		}
	case *parse.VariableNode:
		if len(n.Ident) >= 3 && n.Ident[0] == "$" && n.Ident[1] == configField {
			out = append(out, configRef{key: n.Ident[2], rest: strings.Join(n.Ident[3:], ".")})
		}
	}
	same, scoped := childNodes(node)
	for _, c := range same {
		out = configRefs(c, dotIsRoot, out)
	}
	for _, c := range scoped {
		out = configRefs(c, false, out)
	}
	return out
}

// childNodes returns the children of a node: those evaluated with the same
// "." as the node, and those evaluated with a new one.
func childNodes(node parse.Node) (same, scoped []parse.Node) {
	switch n := node.(type) {
	case *parse.ListNode:
		if n != nil {
			same = n.Nodes
		}
	case *parse.ActionNode:
		same = pipeNodes(n.Pipe)
	case *parse.PipeNode:
		same = pipeNodes(n)
	case *parse.CommandNode:
		same = n.Args
	case *parse.ChainNode:
		same = []parse.Node{n.Node}
	case *parse.TemplateNode:
		same = pipeNodes(n.Pipe)
	case *parse.IfNode:
		same = branchNodes(n.Pipe, n.List, n.ElseList)
	case *parse.WithNode:
		same = branchNodes(n.Pipe, nil, n.ElseList)
		scoped = branchNodes(nil, n.List, nil)
	case *parse.RangeNode:
		same = branchNodes(n.Pipe, nil, n.ElseList)
		scoped = branchNodes(nil, n.List, nil)
	}
	return same, scoped
}

func pipeNodes(p *parse.PipeNode) []parse.Node {
	if p == nil {
		return nil
	}
	out := make([]parse.Node, 0, len(p.Cmds))
	for _, c := range p.Cmds {
		out = append(out, c)
	}
	return out
}

func branchNodes(pipe *parse.PipeNode, lists ...*parse.ListNode) []parse.Node {
	out := pipeNodes(pipe)
	for _, l := range lists {
		if l != nil {
			out = append(out, l)
		}
	}
	return out
}

// indexedConfigKey matches `index .Config "key"` and `index $.Config "key"`.
func indexedConfigKey(n *parse.CommandNode, dotIsRoot bool) (string, bool) {
	if len(n.Args) < 3 {
		return "", false
	}
	if id, ok := n.Args[0].(*parse.IdentifierNode); !ok || id.Ident != "index" {
		return "", false
	}
	switch target := n.Args[1].(type) {
	case *parse.FieldNode:
		if !dotIsRoot || len(target.Ident) != 1 || target.Ident[0] != configField {
			return "", false
		}
	case *parse.VariableNode:
		if len(target.Ident) != 2 || target.Ident[0] != "$" || target.Ident[1] != configField {
			return "", false
		}
	default:
		return "", false
	}
	key, ok := n.Args[2].(*parse.StringNode)
	if !ok {
		return "", false
	}
	return key.Text, true
}
