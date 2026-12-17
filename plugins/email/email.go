// Package email provides an interface for plugins and application code to send
// email. Messages are sent over SMTP using
// [go-mail](https://github.com/wneessen/go-mail).
//
// SMTP can be configured using global configuration, either as ENV or from
// a configuration file.
//
// |-------------------------------|-----------------------|
// | Env                           | JSON                  |
// | ------------------------------|-----------------------|
// | PF__EMAIL__FROM               | email.from            |
// | PF__EMAIL__SMTP__HOST         | email.smtp.host       |
// | PF__EMAIL__SMTP__PORT         | email.smtp.port       |
// | PF__EMAIL__SMTP__USERNAME     | email.smtp.username   |
// | PF__EMAIL__SMTP__PASSWORD     | email.smtp.password   |
// | PF__EMAIL__SMTP__REQUIRE_TLS  | email.smtp.requireTLS |
// | PF__EMAIL__SMTP__TLS_MODE     | email.smtp.tlsMode    |
// |-------------------------------|-----------------------|
//
// # Transport security
//
// By default (`email.smtp.requireTLS: true`) mail is only sent over a TLS
// protected connection. The server certificate is verified against the system
// roots for the configured host name, TLS 1.2 is the minimum version, and
// neither credentials nor message content are transmitted before the TLS
// handshake has completed. If TLS cannot be established the send fails.
//
// `email.smtp.tlsMode` selects how TLS is established:
//
//   - "auto" (default): implicit TLS when the port is 465, STARTTLS otherwise.
//   - "starttls": connect in plain text and upgrade with STARTTLS. The send
//     fails if the server does not offer STARTTLS.
//   - "implicit": TLS from the first byte (SMTPS), for servers that use a port
//     other than 465 for it.
//
// Setting `email.smtp.requireTLS: false` is intended for local development
// servers such as MailHog or Mailpit. A warning is logged at startup and on
// each send, and messages may then be transmitted in plain text. Credentials
// are still only used on an encrypted connection, unless the SMTP host is
// `localhost` or a loopback address: with a user name and password configured
// for any other host, a send over a connection that is not encrypted fails.
//
// The user name and password are optional (set both or neither), so that a
// relay which authorizes by network address can be used.
//
// # Configuration key spelling
//
// A setting that is spelled wrongly must not be silently ignored when it
// controls transport security, so the keys under `email.smtp` are checked when
// the plugin is constructed. A key that differs from a known key only in case
// or separators (`email.smtp.requiretls`, `email.smtp.tls_mode`, the result of
// `PF__EMAIL__SMTP__REQUIRETLS`) is a startup error that names the correct
// spelling. `email.smtp.requireTls`, which is what the environment variable
// `PF__EMAIL__SMTP__REQUIRE_TLS` produces, is accepted as a second spelling of
// `email.smtp.requireTLS`; if both are present they must agree.
//
// # Limitations
//
// The SMTP sender does not support internationalized addresses (SMTPUTF8) or
// internationalized domain names: an address with non-ASCII characters in the
// local part or domain is rejected. Convert the domain to its `xn--` form
// first. Display names, subjects and bodies may contain any UTF-8 text.
package email

import (
	"context"
	"crypto/x509"
	"fmt"
	"log"
	"net"
	"sort"
	"strconv"
	"strings"

	"github.com/dpup/prefab"
	"github.com/dpup/prefab/errors"
	"github.com/dpup/prefab/logging"
)

func init() {
	prefab.RegisterConfigKeys(
		prefab.ConfigKeyInfo{
			Key:         "email.from",
			Description: "Default from address for emails",
			Type:        "string",
		},
		prefab.ConfigKeyInfo{
			Key:         "email.smtp.host",
			Description: "SMTP server hostname",
			Type:        "string",
		},
		prefab.ConfigKeyInfo{
			Key:         "email.smtp.port",
			Description: "SMTP server port",
			Type:        "int",
		},
		prefab.ConfigKeyInfo{
			Key:         "email.smtp.username",
			Description: "SMTP authentication username",
			Type:        "string",
		},
		prefab.ConfigKeyInfo{
			Key:         "email.smtp.password",
			Description: "SMTP authentication password",
			Type:        "string",
			Secret:      true,
		},
		// No Default is registered for requireTLS: a default written to the
		// configuration under one spelling would be indistinguishable from an
		// explicit value when the other spelling is set from the environment.
		// The plugin defaults to true when neither is present.
		prefab.ConfigKeyInfo{
			Key:         requireTLSKey,
			Description: "Only send mail over a verified TLS connection (default true). Set to false only for local development SMTP servers",
			Type:        "bool",
		},
		prefab.ConfigKeyInfo{
			Key:         requireTLSEnvKey,
			Description: "Spelling of email.smtp.requireTLS produced by the PF__EMAIL__SMTP__REQUIRE_TLS environment variable",
			Type:        "bool",
		},
		prefab.ConfigKeyInfo{
			Key:         "email.smtp.tlsMode",
			Description: "How TLS is established: auto (implicit TLS on port 465, otherwise STARTTLS), starttls, or implicit",
			Type:        "string",
			Default:     string(TLSModeAuto),
		},
	)
}

// Constant name for identifying the email plugin.
const PluginName = "email"

const (
	requireTLSKey = "email.smtp.requireTLS"

	// requireTLSEnvKey is the key that PF__EMAIL__SMTP__REQUIRE_TLS maps to:
	// environment variable segments are camel-cased, which cannot produce
	// consecutive capitals.
	requireTLSEnvKey = "email.smtp.requireTls"
)

// TLSMode selects how the SMTP connection is protected with TLS.
type TLSMode string

const (
	// TLSModeAuto uses implicit TLS when the SMTP port is 465 and STARTTLS
	// for every other port. This is the default.
	TLSModeAuto TLSMode = "auto"

	// TLSModeSTARTTLS connects in plain text and upgrades the connection with
	// the STARTTLS command before anything else is sent.
	TLSModeSTARTTLS TLSMode = "starttls"

	// TLSModeImplicit performs the TLS handshake immediately after connecting
	// (SMTPS, conventionally port 465).
	TLSModeImplicit TLSMode = "implicit"
)

// implicitTLSPort is the port registered for SMTP submission over implicit TLS
// (RFC 8314).
const implicitTLSPort = 465

// Sender delivers a message. The default implementation sends over SMTP. A
// custom implementation can be supplied with WithSender, to deliver mail
// through a provider API or to capture messages in tests.
//
// Messages passed to a Sender by EmailPlugin.Send have a from address and have
// passed Message.Validate.
type Sender interface {
	Send(ctx context.Context, msg *Message) error
}

// EmailOptions customize the configuration of the email plugin.
type EmailOption func(*EmailPlugin)

// WithSMTP configures the SMTP server to use. The username and password are
// optional: pass both, or two empty strings for a relay that does not
// authenticate clients.
func WithSMTP(host string, port int, username, password string) EmailOption {
	return func(p *EmailPlugin) {
		p.smtpHost = host
		p.smtpPort = port
		p.smtpUsername = username
		p.smtpPassword = password
	}
}

// WithFrom configures the default from address.
func WithFrom(from string) EmailOption {
	return func(p *EmailPlugin) {
		p.from = from
	}
}

// WithSender configures a custom Sender implementation, to deliver mail
// through a provider API or to capture messages in tests. With a custom Sender
// the SMTP settings (host, port, credentials, TLS) are not used and need not
// be configured; only a from address is required.
func WithSender(sender Sender) EmailOption {
	return func(p *EmailPlugin) {
		p.sender = sender
	}
}

// WithRequireTLS overrides `email.smtp.requireTLS`. When true, which is the
// default, mail is only sent over a verified TLS connection. Pass false only
// for local development SMTP servers that do not support TLS; a warning is
// logged at startup and on every send.
//
// The option replaces the configured value, including one that could not be
// parsed. It does not excuse a misspelled key under `email.smtp`, which
// remains a startup error.
func WithRequireTLS(require bool) EmailOption {
	return func(p *EmailPlugin) {
		p.requireTLS = require
		p.requireTLSErr = nil
	}
}

// WithTLSMode overrides `email.smtp.tlsMode`.
func WithTLSMode(mode TLSMode) EmailOption {
	return func(p *EmailPlugin) {
		p.tlsMode = mode
	}
}

// WithRootCAs sets the certificate authorities used to verify the SMTP
// server's certificate, in place of the system roots. Use it when the mail
// relay presents a certificate issued by a private CA. The certificate must
// still be valid for the configured SMTP host.
func WithRootCAs(pool *x509.CertPool) EmailOption {
	return func(p *EmailPlugin) {
		p.rootCAs = pool
	}
}

// Plugin returns a new EmailPlugin.
func Plugin(opts ...EmailOption) *EmailPlugin {
	cfg := prefab.Config
	p := &EmailPlugin{
		from:         cfg.String("email.from"),
		smtpHost:     cfg.String("email.smtp.host"),
		smtpPort:     cfg.Int("email.smtp.port"),
		smtpUsername: cfg.String("email.smtp.username"),
		smtpPassword: cfg.String("email.smtp.password"),
		tlsMode:      TLSMode(strings.ToLower(strings.TrimSpace(cfg.String("email.smtp.tlsMode")))),
		heloName:     heloNameFor(cfg.String("address")),
	}
	p.keyErr = checkSMTPKeySpelling(cfg.Cut(smtpConfigPrefix).Keys())
	p.requireTLS, p.requireTLSErr = readRequireTLS(cfg.Exists, cfg.Get)
	for _, opt := range opts {
		opt(p)
	}
	return p
}

const smtpConfigPrefix = "email.smtp"

// smtpSettings are the keys the plugin reads below `email.smtp`. A setting can
// have more than one accepted spelling; the first is the documented one.
var smtpSettings = []struct {
	spellings []string
	env       string
}{
	{[]string{"host"}, "PF__EMAIL__SMTP__HOST"},
	{[]string{"port"}, "PF__EMAIL__SMTP__PORT"},
	{[]string{"username"}, "PF__EMAIL__SMTP__USERNAME"},
	{[]string{"password"}, "PF__EMAIL__SMTP__PASSWORD"},
	{[]string{"requireTLS", "requireTls"}, "PF__EMAIL__SMTP__REQUIRE_TLS"},
	{[]string{"tlsMode"}, "PF__EMAIL__SMTP__TLS_MODE"},
}

// normalizeKey folds the differences that people and environment variable
// mapping introduce into a key: case and the separators "_", "-" and ".".
func normalizeKey(key string) string {
	return strings.NewReplacer("_", "", "-", "", ".", "").Replace(strings.ToLower(key))
}

// checkSMTPKeySpelling reports keys below `email.smtp` (given relative to it,
// flattened with ".") that are not read by the plugin but would be if they
// were spelled differently. Such a key is almost certainly a setting the
// operator believes is in effect.
func checkSMTPKeySpelling(children []string) error {
	sort.Strings(children)
	for _, child := range children {
		for _, setting := range smtpSettings {
			if child == "" || normalizeKey(child) != normalizeKey(setting.spellings[0]) {
				continue
			}
			exact := false
			for _, spelling := range setting.spellings {
				exact = exact || child == spelling
			}
			if !exact {
				return errors.New(fmt.Sprintf(
					"email: config key %s.%s is not recognized and would be ignored: spell it %s.%s (environment variable %s)",
					smtpConfigPrefix, child, smtpConfigPrefix, setting.spellings[0], setting.env))
			}
		}
	}
	return nil
}

// readRequireTLS reads `email.smtp.requireTLS` and its environment spelling.
// The default is true. Values are parsed strictly, because koanf reads an
// unparsable bool as false, and both spellings must agree when both are set:
// the result is true whenever an error is returned.
func readRequireTLS(exists func(string) bool, get func(string) any) (bool, error) {
	var (
		value   bool
		seenKey string
	)
	for _, key := range []string{requireTLSKey, requireTLSEnvKey} {
		if !exists(key) {
			continue
		}
		v, err := parseBool(get(key))
		if err != nil {
			return true, errors.New("email: " + key + " must be true or false")
		}
		if seenKey != "" && v != value {
			return true, errors.New(fmt.Sprintf(
				"email: %s is %t but %s (the spelling set by PF__EMAIL__SMTP__REQUIRE_TLS) is %t: set only one of them, "+
					"or make them agree. A config file that should be overridable from the environment must spell the key %s",
				seenKey, value, key, v, requireTLSEnvKey))
		}
		value, seenKey = v, key
	}
	if seenKey == "" {
		return true, nil
	}
	return value, nil
}

func parseBool(v any) (bool, error) {
	switch b := v.(type) {
	case bool:
		return b, nil
	case string:
		return strconv.ParseBool(strings.TrimSpace(b))
	default:
		return false, fmt.Errorf("unsupported type %T", v)
	}
}

// EmailPlugin exposes the ability to send emails.
type EmailPlugin struct {
	from         string
	smtpHost     string
	smtpPort     int
	smtpUsername string
	smtpPassword string
	requireTLS   bool
	tlsMode      TLSMode
	rootCAs      *x509.CertPool
	sender       Sender

	// heloName is the name given in EHLO.
	heloName string
	// dialContext replaces the network dialer in tests.
	dialContext func(ctx context.Context, network, address string) (net.Conn, error)

	// keyErr records a misspelled key under `email.smtp`, and requireTLSErr
	// an unusable `email.smtp.requireTLS` value, found when the plugin was
	// constructed. Both are reported by Init and by Send.
	keyErr        error
	requireTLSErr error
}

// From prefab.Plugin.
func (p *EmailPlugin) Name() string {
	return PluginName
}

// From prefab.InitializablePlugin.
func (p *EmailPlugin) Init(ctx context.Context, r *prefab.Registry) error {
	if p.from == "" {
		return errors.New("email: config missing from adddress")
	}
	if _, err := parseAddress("from", p.from); err != nil {
		return errors.New("email: email.from is not a valid email address")
	}
	if err := p.configError(); err != nil {
		return err
	}
	if p.sender != nil {
		// A custom Sender does not use the SMTP settings.
		return nil
	}
	if err := p.checkSMTPConfig(); err != nil {
		return err
	}
	if !p.requireTLS {
		log.Printf("⚠️  WARNING: email.smtp.requireTLS is false. Mail sent to %s:%d may be transmitted without encryption "+
			"and without verifying the server. Use this only with a local development SMTP server.", p.smtpHost, p.smtpPort)
	}
	return nil
}

// configError returns the configuration error recorded at construction, if
// any. It applies whichever Sender is used: the configuration is wrong and the
// operator's intent is unknown.
func (p *EmailPlugin) configError() error {
	if p.keyErr != nil {
		return p.keyErr
	}
	return p.requireTLSErr
}

// checkSMTPConfig validates the settings used by the built-in SMTP sender.
func (p *EmailPlugin) checkSMTPConfig() error {
	if p.smtpHost == "" {
		return errors.New("email: config missing smtp host")
	}
	if p.smtpPort == 0 {
		return errors.New("email: config missing smtp port")
	}
	if _, err := p.implicitTLS(); err != nil {
		return err
	}
	// Credentials are optional, for relays that authorize by network address,
	// but half a pair is a mistake.
	if (p.smtpUsername == "") != (p.smtpPassword == "") {
		return errors.New("email: set both email.smtp.username and email.smtp.password, or neither")
	}
	return nil
}

// implicitTLS reports whether the TLS handshake happens immediately on
// connect (true) or through STARTTLS (false).
func (p *EmailPlugin) implicitTLS() (bool, error) {
	switch p.tlsMode {
	case "", TLSModeAuto:
		return p.smtpPort == implicitTLSPort, nil
	case TLSModeSTARTTLS:
		return false, nil
	case TLSModeImplicit:
		return true, nil
	default:
		return false, errors.New(fmt.Sprintf(
			"email: email.smtp.tlsMode %q is not supported, use %q, %q or %q",
			string(p.tlsMode), TLSModeAuto, TLSModeSTARTTLS, TLSModeImplicit))
	}
}

// Send an email.
//
// If msg.From is empty the default from address is used. The message is
// validated with Message.Validate before it is handed to the Sender; msg itself
// is not modified.
//
// Send fails, whichever Sender is in use, when the plugin's configuration was
// found to be invalid at construction (a misspelled `email.smtp` key or an
// unusable `email.smtp.requireTLS` value).
func (p *EmailPlugin) Send(ctx context.Context, msg *Message) error {
	if err := p.configError(); err != nil {
		return err
	}
	if msg == nil {
		return invalidf("message is nil")
	}
	m := *msg
	if m.From == "" {
		m.From = p.from
	}
	if err := m.Validate(); err != nil {
		return err
	}
	m.Attachments = trimContentTypes(m.Attachments)

	// Use injected sender if available, otherwise send over SMTP.
	sender := p.sender
	if sender == nil {
		s, err := p.newSMTPSender()
		if err != nil {
			return err
		}
		sender = s
	}

	logging.Info(ctx, "Sending mail")
	return sender.Send(ctx, &m)
}
