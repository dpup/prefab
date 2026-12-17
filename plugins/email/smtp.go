package email

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	stderrors "errors"
	"net"
	"net/url"
	"strings"

	"github.com/dpup/prefab/errors"
	"github.com/dpup/prefab/logging"
	mail "github.com/wneessen/go-mail"
)

// smtpSender is the default Sender. It opens a connection for each message.
type smtpSender struct {
	host        string
	port        int
	username    string
	password    string
	requireTLS  bool
	implicitTLS bool
	rootCAs     *x509.CertPool
	heloName    string
	dialContext func(ctx context.Context, network, address string) (net.Conn, error)
}

func (p *EmailPlugin) newSMTPSender() (*smtpSender, error) {
	if err := p.checkSMTPConfig(); err != nil {
		return nil, err
	}
	implicit, err := p.implicitTLS()
	if err != nil {
		return nil, err
	}
	helo := p.heloName
	if helo == "" {
		helo = defaultHELOName
	}
	return &smtpSender{
		host:        p.smtpHost,
		port:        p.smtpPort,
		username:    p.smtpUsername,
		password:    p.smtpPassword,
		requireTLS:  p.requireTLS,
		implicitTLS: implicit,
		rootCAs:     p.rootCAs,
		heloName:    helo,
		dialContext: p.dialContext,
	}, nil
}

// defaultHELOName is the name given in EHLO when the server's public address
// is not configured or is not a host name.
const defaultHELOName = "localhost"

// heloNameFor returns the name the SMTP client gives in EHLO. The library
// default is the machine's host name, which tells the mail relay (and, through
// Received headers, recipients) an internal name. The host of the server's
// configured public `address` is used instead when it is a host name, and
// "localhost" otherwise.
func heloNameFor(serverAddress string) string {
	serverAddress = strings.TrimSpace(serverAddress)
	if !strings.Contains(serverAddress, "://") {
		serverAddress = "//" + serverAddress
	}
	u, err := url.Parse(serverAddress)
	if err != nil {
		return defaultHELOName
	}
	host := strings.ToLower(u.Hostname())
	if !isHostname(host, false) {
		return defaultHELOName
	}
	return host
}

// isLoopbackHost reports whether host is "localhost" or a loopback IP address
// literal. Names are not resolved: a name that merely resolves to a loopback
// address today is not treated as local.
func isLoopbackHost(host string) bool {
	if strings.EqualFold(strings.TrimSuffix(host, "."), "localhost") {
		return true
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

// authNeedsEncryption reports whether credentials are configured that must
// not be used on a connection that is not encrypted. The exception for
// loopback hosts lets a local development server that asks for a login work.
func (s *smtpSender) authNeedsEncryption() bool {
	return s.username != "" && !isLoopbackHost(s.host)
}

// clientOptions translates the sender's settings into go-mail options.
//
// With requireTLS the connection is either implicit TLS, or STARTTLS under
// go-mail's TLSMandatory policy, which fails the dial when the server does not
// advertise STARTTLS or the handshake fails. In both cases go-mail issues AUTH
// only after the handshake has completed. No fallback port is configured.
//
// Without requireTLS the policy is opportunistic, except when credentials are
// configured for a host that is not local: no authentication exchange, of any
// mechanism, is started on an unencrypted connection to another machine, so
// the policy is mandatory there as well and the send fails instead.
func (s *smtpSender) clientOptions() []mail.Option {
	opts := []mail.Option{
		mail.WithPort(s.port),
		mail.WithHELO(s.heloName),
		// Certificates are verified for the configured host. InsecureSkipVerify
		// is never set, also when TLS is not required: if a development server
		// offers STARTTLS its certificate must still be valid.
		mail.WithTLSConfig(&tls.Config{
			ServerName: s.host,
			MinVersion: tls.VersionTLS12,
			RootCAs:    s.rootCAs,
		}),
	}
	if s.dialContext != nil {
		opts = append(opts, mail.WithDialContextFunc(s.dialContext))
	}
	switch {
	case s.implicitTLS:
		opts = append(opts, mail.WithSSL())
	case s.requireTLS || s.authNeedsEncryption():
		opts = append(opts, mail.WithTLSPolicy(mail.TLSMandatory))
	default:
		opts = append(opts, mail.WithTLSPolicy(mail.TLSOpportunistic))
	}
	if s.username != "" {
		// Auto-discovery picks a mechanism the server advertises, in go-mail's
		// order of preference. On an unencrypted connection, which is only
		// reached here for a loopback host, it considers challenge-response
		// mechanisms only, so PLAIN and LOGIN are not used without TLS.
		opts = append(opts,
			mail.WithSMTPAuth(mail.SMTPAuthAutoDiscover),
			mail.WithUsername(s.username),
			mail.WithPassword(s.password),
		)
	}
	return opts
}

// noSTARTTLSText is how go-mail reports that the server did not advertise
// STARTTLS under the mandatory policy. It has no sentinel error for it.
const noSTARTTLSText = "does not support STARTTLS"

// Send implements Sender.
func (s *smtpSender) Send(ctx context.Context, msg *Message) error {
	m, err := buildMsg(msg)
	if err != nil {
		return err
	}
	if !s.requireTLS {
		logging.Warnw(ctx, "email: sending without requiring TLS (email.smtp.requireTLS is false)",
			"smtp.host", s.host, "smtp.port", s.port)
	}
	client, err := mail.NewClient(s.host, s.clientOptions()...)
	if err != nil {
		return errors.WrapPrefix(err, "email: smtp client configuration", 0)
	}
	if err := client.DialAndSendWithContext(ctx, m); err != nil {
		if !s.requireTLS && stderrors.Is(err, mail.ErrNoSupportedAuthDiscovered) {
			return errors.WrapPrefix(err, "email: the SMTP server offers no authentication mechanism that is usable without TLS; "+
				"remove email.smtp.username and email.smtp.password for a local development server, or enable TLS", 0)
		}
		if !s.requireTLS && s.authNeedsEncryption() && strings.Contains(err.Error(), noSTARTTLSText) {
			return errors.WrapPrefix(err, "email: credentials configured but connection is not encrypted: "+
				"email.smtp.requireTLS is false and the SMTP server does not offer STARTTLS, and a user name and password "+
				"are only sent to a host other than localhost over TLS. Remove email.smtp.username and "+
				"email.smtp.password, or use a server that supports TLS", 0)
		}
		return errors.WrapPrefix(err, "email: send failed", 0)
	}
	return nil
}

// messageID returns a unique Message-ID value, without angle brackets, in the
// domain of the from address.
func messageID(from string) (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", errors.WrapPrefix(err, "email: generating message id", 0)
	}
	domain := defaultHELOName
	if at := strings.LastIndexByte(from, '@'); at >= 0 && at < len(from)-1 {
		domain = from[at+1:]
	}
	return hex.EncodeToString(b[:]) + "@" + domain, nil
}

// buildMsg converts a Message to a go-mail message. Addresses are passed as
// parsed values so that they are not parsed a second time by different rules.
func buildMsg(msg *Message) (*mail.Msg, error) {
	parsed, err := msg.parse()
	if err != nil {
		return nil, err
	}
	if err := parsed.requireASCIIAddresses(); err != nil {
		return nil, err
	}

	m := mail.NewMsg(mail.WithNoDefaultUserAgent())
	// go-mail would otherwise generate a Message-ID that ends in the machine's
	// host name. The domain of the from address is used instead.
	id, err := messageID(parsed.from.Address)
	if err != nil {
		return nil, err
	}
	m.SetMessageIDWithValue(id)
	m.FromMailAddress(parsed.from)
	if len(parsed.to) > 0 {
		m.ToMailAddress(parsed.to...)
	}
	if len(parsed.cc) > 0 {
		m.CcMailAddress(parsed.cc...)
	}
	if len(parsed.bcc) > 0 {
		m.BccMailAddress(parsed.bcc...)
	}
	if parsed.replyTo != nil {
		m.ReplyToMailAddress(parsed.replyTo)
	}
	m.Subject(msg.Subject)
	for name, value := range msg.Headers {
		m.SetGenHeader(mail.Header(name), value)
	}

	switch {
	case msg.Text != "" && msg.HTML != "":
		m.SetBodyString(mail.TypeTextPlain, msg.Text)
		m.AddAlternativeString(mail.TypeTextHTML, msg.HTML)
	case msg.HTML != "":
		m.SetBodyString(mail.TypeTextHTML, msg.HTML)
	default:
		m.SetBodyString(mail.TypeTextPlain, msg.Text)
	}

	for _, a := range msg.Attachments {
		var fileOpts []mail.FileOption
		if ct := strings.TrimSpace(a.ContentType); ct != "" {
			fileOpts = append(fileOpts, mail.WithFileContentType(mail.ContentType(ct)))
		}
		m.AttachReadSeeker(a.Filename, bytes.NewReader(a.Data), fileOpts...)
	}
	return m, nil
}
