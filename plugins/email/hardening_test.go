package email

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	netmail "net/mail"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/dpup/prefab"
	"github.com/dpup/prefab/errors"
	"github.com/dpup/prefab/internal/config"
	"github.com/dpup/prefab/logging"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

// A key under email.smtp that is not read, but differs from one that is only
// in case or separators, must stop the server rather than be ignored: the
// operator believes the setting is in effect.
func TestSMTPKeySpelling(t *testing.T) {
	base := []EmailOption{
		WithFrom("test@example.com"),
		WithSMTP("smtp.example.com", 587, "user", "pass"),
	}
	ctx := logging.EnsureLogger(t.Context())

	t.Run("environment variables map to accepted spellings", func(t *testing.T) {
		assert.Equal(t, requireTLSEnvKey, config.TransformEnv("PF__EMAIL__SMTP__REQUIRE_TLS"))
		assert.Equal(t, "email.smtp.tlsMode", config.TransformEnv("PF__EMAIL__SMTP__TLS_MODE"))
		for _, s := range smtpSettings {
			assert.Contains(t, s.spellings, strings.TrimPrefix(config.TransformEnv(s.env), smtpConfigPrefix+"."), s.env)
		}
	})

	misspelled := []struct {
		env, key, correct, correctEnv string
		value                         any
	}{
		{"PF__EMAIL__SMTP__REQUIRETLS", "", "email.smtp.requireTLS", "PF__EMAIL__SMTP__REQUIRE_TLS", "true"},
		{"PF__EMAIL__SMTP__requireTLS", "", "email.smtp.requireTLS", "PF__EMAIL__SMTP__REQUIRE_TLS", "true"},
		{"PF__EMAIL__SMTP__REQUIRE__TLS", "", "email.smtp.requireTLS", "PF__EMAIL__SMTP__REQUIRE_TLS", "true"},
		{"", "email.smtp.require_tls", "email.smtp.requireTLS", "PF__EMAIL__SMTP__REQUIRE_TLS", true},
		{"", "email.smtp.require-tls", "email.smtp.requireTLS", "PF__EMAIL__SMTP__REQUIRE_TLS", true},
		{"", "email.smtp.RequireTLS", "email.smtp.requireTLS", "PF__EMAIL__SMTP__REQUIRE_TLS", true},
		{"", "email.smtp.REQUIRETLS", "email.smtp.requireTLS", "PF__EMAIL__SMTP__REQUIRE_TLS", false},
		{"PF__EMAIL__SMTP__TLSMODE", "", "email.smtp.tlsMode", "PF__EMAIL__SMTP__TLS_MODE", "implicit"},
		{"PF__EMAIL__SMTP__TLS__MODE", "", "email.smtp.tlsMode", "PF__EMAIL__SMTP__TLS_MODE", "implicit"},
		{"", "email.smtp.tlsmode", "email.smtp.tlsMode", "PF__EMAIL__SMTP__TLS_MODE", "implicit"},
		{"", "email.smtp.tls_mode", "email.smtp.tlsMode", "PF__EMAIL__SMTP__TLS_MODE", "implicit"},
		{"", "email.smtp.TLSMode", "email.smtp.tlsMode", "PF__EMAIL__SMTP__TLS_MODE", "implicit"},
		{"PF__EMAIL__SMTP__USER_NAME", "", "email.smtp.username", "PF__EMAIL__SMTP__USERNAME", "u"},
		{"", "email.smtp.Host", "email.smtp.host", "PF__EMAIL__SMTP__HOST", "h"},
	}
	for _, tc := range misspelled {
		key := tc.key
		if key == "" {
			key = config.TransformEnv(tc.env)
		}
		t.Run(tc.env+key, func(t *testing.T) {
			// The file opts out of TLS; the misspelled key tries to opt back in.
			setConfig(t, requireTLSKey, false)
			setConfig(t, key, tc.value)
			p := Plugin(base...)

			err := p.Init(t.Context(), &prefab.Registry{})
			require.Error(t, err)
			assert.Contains(t, err.Error(), key)
			assert.Contains(t, err.Error(), "spell it "+tc.correct+" ")
			assert.Contains(t, err.Error(), tc.correctEnv)

			// Send refuses too, also when Init was never called.
			err = p.Send(ctx, &Message{To: []string{"a@example.com"}, Text: "b"})
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.correct)

			// Options do not excuse a misspelled key, and neither does a
			// custom sender.
			s := &mockSender{}
			p = Plugin(append(base, WithRequireTLS(true), WithTLSMode(TLSModeAuto), WithSender(s))...)
			require.Error(t, p.Init(t.Context(), &prefab.Registry{}))
			require.Error(t, p.Send(ctx, &Message{To: []string{"a@example.com"}, Text: "b"}))
			assert.False(t, s.called)
		})
	}

	t.Run("unrelated keys are not an error", func(t *testing.T) {
		setConfig(t, "email.smtp.timeout", "5s")
		setConfig(t, "email.smtp.tls.minVersion", "1.3")
		p := Plugin(base...)
		require.NoError(t, p.Init(t.Context(), &prefab.Registry{}))
	})

	t.Run("no default is written under either spelling", func(t *testing.T) {
		// A registered default would make PF__EMAIL__SMTP__REQUIRE_TLS=false
		// disagree with a value nobody set.
		_, hasDefault := config.DefaultConfigs()[requireTLSKey]
		assert.False(t, hasDefault)
		_, hasDefault = config.DefaultConfigs()[requireTLSEnvKey]
		assert.False(t, hasDefault)
	})

	t.Run("null value fails closed", func(t *testing.T) {
		setConfig(t, requireTLSKey, nil)
		p := Plugin(base...)
		assert.True(t, p.requireTLS)
	})

	t.Run("WithRequireTLS replaces an unusable value", func(t *testing.T) {
		setConfig(t, requireTLSKey, "nope")
		p := Plugin(append(base, WithRequireTLS(true))...)
		require.NoError(t, p.Init(t.Context(), &prefab.Registry{}))
	})
}

// A custom Sender does not use SMTP, so SMTP settings are not required.
func TestCustomSenderDoesNotNeedSMTPConfig(t *testing.T) {
	ctx := logging.EnsureLogger(t.Context())
	for _, k := range []string{"email.smtp.host", "email.smtp.port", "email.smtp.username", "email.smtp.password"} {
		had := prefab.Config.Get(k)
		prefab.Config.Delete(k)
		t.Cleanup(func() { _ = prefab.Config.Set(k, had) })
	}
	s := &mockSender{}
	p := Plugin(WithFrom("a@example.com"), WithSender(s))
	require.NoError(t, p.Init(ctx, &prefab.Registry{}))
	require.NoError(t, p.Send(ctx, &Message{To: []string{"x@example.com"}, Text: "b"}))
	assert.True(t, s.called)

	// An invalid tlsMode is irrelevant to it as well.
	p = Plugin(WithFrom("a@example.com"), WithSender(&mockSender{}), WithTLSMode("bogus"))
	require.NoError(t, p.Init(ctx, &prefab.Registry{}))

	// The from address is still required.
	p = Plugin(WithFrom(""), WithSender(&mockSender{}))
	require.Error(t, p.Init(ctx, &prefab.Registry{}))

	// Without a custom sender the SMTP settings are required, by Init and Send.
	p = Plugin(WithFrom("a@example.com"))
	require.Error(t, p.Init(ctx, &prefab.Registry{}))
	err := p.Send(ctx, &Message{To: []string{"x@example.com"}, Text: "b"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "smtp host")
}

// A configuration error found at construction is enforced by Send for every
// sender, as the field's documentation says.
func TestSendEnforcesConfigError(t *testing.T) {
	ctx := logging.EnsureLogger(t.Context())
	setConfig(t, requireTLSKey, "nope")
	s := &mockSender{}
	p := Plugin(WithFrom("a@example.com"), WithSender(s))
	err := p.Send(ctx, &Message{To: []string{"x@example.com"}, Text: "b"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), requireTLSKey)
	assert.False(t, s.called)
}

// dialTo returns a dialer that connects to the fake server whatever host the
// plugin is configured with, so tests can use a host that is not loopback.
func dialTo(host string, port int) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, net.JoinHostPort(host, fmt.Sprint(port)))
	}
}

const remoteHost = "mail.example.test"

// With requireTLS off, credentials are still only used on an encrypted
// connection unless the server is local: no mechanism, challenge-response
// included, is started in plain text with another machine.
func TestSMTP_RequireTLSFalse_NoAuthOnUnencryptedRemoteConnection(t *testing.T) {
	newPlugin := func(srv *fakeSMTP, user, pass string, opts ...EmailOption) *EmailPlugin {
		host, port := srv.start()
		p := Plugin(append([]EmailOption{
			WithFrom("sender@example.com"),
			WithSMTP(remoteHost, 2525, user, pass),
			WithRequireTLS(false),
			WithTLSMode(TLSModeAuto),
		}, opts...)...)
		p.dialContext = dialTo(host, port)
		return p
	}

	for _, mechs := range []string{"CRAM-MD5", "PLAIN LOGIN CRAM-MD5", "SCRAM-SHA-256 CRAM-MD5", "PLAIN LOGIN", ""} {
		t.Run("plain text server offering "+mechs, func(t *testing.T) {
			srv := &fakeSMTP{t: t, authMechs: mechs}
			p := newPlugin(srv, testUser, testPass)
			require.NoError(t, p.Init(t.Context(), &prefab.Registry{}))
			err := p.Send(logging.EnsureLogger(t.Context()), testMessage())
			require.Error(t, err)
			assert.Contains(t, err.Error(), "credentials configured but connection is not encrypted")
			assert.Contains(t, err.Error(), "email.smtp.username")

			plain, secure, messages := srv.snapshot()
			assert.Empty(t, messages)
			assert.Empty(t, secure)
			assertNothingSensitiveInPlain(t, plain)
			assert.False(t, hasPrefixLine(plain, "AUTH"), "%v", plain)
		})
	}

	t.Run("STARTTLS answered but not performed", func(t *testing.T) {
		srv := &fakeSMTP{t: t, advertiseSTARTTLS: true, startTLS: startTLSNoUpgrade, authMechs: "CRAM-MD5"}
		srv.timeout = 2 * time.Second
		p := newPlugin(srv, testUser, testPass)
		require.Error(t, p.Send(logging.EnsureLogger(t.Context()), testMessage()))
		plain, _, messages := srv.snapshot()
		assert.Empty(t, messages)
		assertNothingSensitiveInPlain(t, plain)
	})

	t.Run("authenticates once STARTTLS has succeeded", func(t *testing.T) {
		ca := newTestCA(t)
		srv := &fakeSMTP{
			t:                 t,
			advertiseSTARTTLS: true,
			tlsConfig:         &tls.Config{Certificates: []tls.Certificate{ca.serverCert(t, nil, []string{remoteHost})}, MinVersion: tls.VersionTLS12},
			authMechs:         "CRAM-MD5",
			authMechsTLS:      "PLAIN",
		}
		p := newPlugin(srv, testUser, testPass, WithRootCAs(ca.pool))
		require.NoError(t, p.Send(logging.EnsureLogger(t.Context()), testMessage()))
		plain, secure, messages := srv.snapshot()
		require.Len(t, messages, 1)
		assertNothingSensitiveInPlain(t, plain)
		assert.True(t, hasPrefixLine(secure, "AUTH PLAIN"))
	})

	t.Run("without credentials plain text delivery to a remote host still works", func(t *testing.T) {
		srv := &fakeSMTP{t: t, authMechs: "CRAM-MD5"}
		p := newPlugin(srv, "", "")
		require.NoError(t, p.Send(logging.EnsureLogger(t.Context()), testMessage()))
		plain, _, messages := srv.snapshot()
		require.Len(t, messages, 1)
		assert.False(t, hasPrefixLine(plain, "AUTH"))
	})
}

func TestIsLoopbackHost(t *testing.T) {
	for _, h := range []string{"localhost", "LOCALHOST", "localhost.", "127.0.0.1", "127.8.9.10", "::1", "[::1]"} {
		assert.True(t, isLoopbackHost(h), h)
	}
	for _, h := range []string{
		"", "smtp.example.com", "localhost.example.com", "notlocalhost", "10.0.0.1", "192.168.1.1", "0.0.0.0",
		"169.254.1.1", "mailhog", "host.docker.internal", "127.0.0.1.example.com", "::ffff:10.0.0.1",
	} {
		assert.False(t, isLoopbackHost(h), h)
	}
}

// A TLS relay that authorizes by network address works without credentials.
func TestSMTP_RequireTLS_WithoutCredentials(t *testing.T) {
	ca := newTestCA(t)
	srv := &fakeSMTP{
		t:                 t,
		advertiseSTARTTLS: true,
		tlsConfig:         &tls.Config{Certificates: []tls.Certificate{ca.localhostCert(t)}, MinVersion: tls.VersionTLS12},
		authMechsTLS:      "PLAIN LOGIN",
	}
	host, port := srv.start()
	p := Plugin(
		WithFrom("sender@example.com"),
		WithSMTP(host, port, "", ""),
		WithRequireTLS(true),
		WithTLSMode(TLSModeAuto),
		WithRootCAs(ca.pool),
	)
	require.NoError(t, p.Init(t.Context(), &prefab.Registry{}))
	require.NoError(t, p.Send(logging.EnsureLogger(t.Context()), testMessage()))

	plain, secure, messages := srv.snapshot()
	require.Len(t, messages, 1)
	assert.Equal(t, []bool{true}, srv.msgTLS)
	assertNothingSensitiveInPlain(t, plain)
	assert.False(t, hasPrefixLine(secure, "AUTH"))
}

// The machine's host name is not disclosed in EHLO.
func TestSMTP_EHLOName(t *testing.T) {
	assert.Equal(t, "localhost", heloNameFor(""))
	assert.Equal(t, "localhost", heloNameFor("http://localhost:8000"))
	assert.Equal(t, "app.example.com", heloNameFor("https://App.Example.com:8443/base"))
	assert.Equal(t, "app.example.com", heloNameFor("app.example.com:8443"))
	assert.Equal(t, "app.example.com", heloNameFor("app.example.com"))
	for _, address := range []string{
		"https://10.1.2.3:8000", "https://[::1]:8000", "https://bücher.example", "https://exa mple.com",
		"https://-bad.example.com", "://", "https://a_b.example.com", "https://example.com\r\nMAIL FROM:<x@y.z>",
	} {
		assert.Equal(t, "localhost", heloNameFor(address), address)
	}

	machine, err := os.Hostname()
	require.NoError(t, err)

	for address, want := range map[string]string{"": "localhost", "https://app.example.com": "app.example.com"} {
		setConfig(t, "address", address)
		ca := newTestCA(t)
		srv := &fakeSMTP{
			t:                 t,
			advertiseSTARTTLS: true,
			tlsConfig:         &tls.Config{Certificates: []tls.Certificate{ca.localhostCert(t)}, MinVersion: tls.VersionTLS12},
			authMechsTLS:      "PLAIN",
		}
		host, port := srv.start()
		p := Plugin(
			WithFrom("sender@example.com"),
			WithSMTP(host, port, testUser, testPass),
			WithRequireTLS(true),
			WithTLSMode(TLSModeAuto),
			WithRootCAs(ca.pool),
		)
		require.NoError(t, p.Send(logging.EnsureLogger(t.Context()), testMessage()))
		plain, secure, messages := srv.snapshot()
		require.Len(t, messages, 1)
		ehlo := 0
		for _, line := range append(append([]string{}, plain...), secure...) {
			if strings.HasPrefix(line, "EHLO") || strings.HasPrefix(line, "HELO") {
				ehlo++
				assert.Equal(t, "EHLO "+want, line)
			}
			if machine != "localhost" {
				assert.NotContains(t, line, machine)
			}
		}
		assert.Equal(t, 2, ehlo, "EHLO before and after STARTTLS")
		if machine != "localhost" {
			assert.NotContains(t, messages[0], machine, "the host name is not in Message-ID either")
		}
		assert.Regexp(t, `\r\nMessage-ID: <[0-9a-f]{32}@example\.com>\r\n`, messages[0])
	}
}

func TestNormalizeAddress(t *testing.T) {
	accepted := map[string]string{
		"user@example.com":                 "user@example.com",
		"User@Example.COM":                 "User@example.com",
		"user+tag@example.com":             "user+tag@example.com",
		"first.last@sub.example.co.uk":     "first.last@sub.example.co.uk",
		"o'brien@example.com":              "o'brien@example.com",
		"user@xn--bcher-kva.example":       "user@xn--bcher-kva.example",
		"user@123.example.com":             "user@123.example.com",
		"a@b.c":                            "a@b.c",
		strings.Repeat("a", 64) + "@x.com": strings.Repeat("a", 64) + "@x.com",
	}
	for in, want := range accepted {
		got, err := NormalizeAddress(in)
		require.NoError(t, err, in)
		assert.Equal(t, want, got)

		// The result is stable and is what ParseAddress and Send see.
		again, err := NormalizeAddress(got)
		require.NoError(t, err)
		assert.Equal(t, got, again)
		bare, name, err := ParseAddress(got)
		require.NoError(t, err)
		assert.Equal(t, got, bare)
		assert.Empty(t, name)
	}

	for _, in := range rejectedUserAddresses() {
		got, err := NormalizeAddress(in)
		require.Error(t, err, "%q", in)
		assert.Empty(t, got)
		assert.Equal(t, codes.InvalidArgument, errors.Code(err))
	}
}

// rejectedUserAddresses are inputs that NormalizeAddress, and so magic-link
// login, must refuse.
func rejectedUserAddresses() []string {
	return []string{
		"",
		"user",
		"user@",
		"@example.com",
		"a@b@c.com",
		"user@corp.com@evil.test",
		// Invisible and look-alike characters.
		"u\u200bser@example.com",    // zero width space
		"user@example.com\u200b",    // zero width space
		"admin@corp.com\u00a0",      // no-break space
		"\ufeffuser@example.com",    // byte order mark
		"user@example.com\u2060",    // word joiner
		"us\u202eer@example.com",    // right-to-left override
		"ａｄｍｉｎ@corp.com",            // fullwidth local part
		"admin@ｃｏｒｐ.com",            // fullwidth domain
		"user@exa\u00admple.com",    // soft hyphen
		"user@bücher.example",       // internationalized domain
		"jörg@example.com",          // internationalized local part
		"user@example.com\xff",      // invalid UTF-8
		"user@example\u3002com",     // ideographic full stop
		"user@example.com\u0000",    // NUL
		"user@example.com\x7f",      // DEL
		"user@example.com\r\nBcc:x", // header injection
		// White space.
		" user@example.com",
		"user@example.com ",
		"us er@example.com",
		"user@exam ple.com",
		"user@example.com\t",
		// Not a bare address.
		"<user@example.com>",
		"Jane <user@example.com>",
		"user(c)@example.com",
		"user@example.com(c)",
		"user@example.com, other@example.com",
		`"a"@b.com`,
		`"a b"@b.com`,
		`"victim@evil.test"@corp.com`,
		`"@evil.test:user"@corp.com`,
		// Local part.
		"a..b@example.com",
		".a@example.com",
		"a.@example.com",
		"a:b@example.com",
		"a;b@example.com",
		"a,b@example.com",
		`a\b@example.com`,
		"a[b]@example.com",
		strings.Repeat("a", 65) + "@example.com",
		// Domain.
		"user@[127.0.0.1]",
		"user@[IPv6:::1]",
		"user@127.0.0.1",
		"user@localhost",
		"user@com",
		"user@-example.com",
		"user@example-.com",
		"user@example.-com",
		"user@example..com",
		"user@.com",
		"user@example.com.",
		"user@exa_mple.com",
		"user@example.com:25",
		"user@example.com/path",
		"user@" + strings.Repeat("a", 64) + ".com",
		"user@" + strings.Repeat("a", 5000) + ".com",
		"user@" + strings.Repeat("a.", 130) + "com",
	}
}

func TestFormatAddress(t *testing.T) {
	names := []string{
		"Jane Doe",
		"Doe, Jane",
		"Jane (Acme)",
		"Jane (Acme, Inc.) Doe",
		"Dr. O'Brien Jr.",
		`Jane "JD" Doe`,
		`back\slash`,
		"jane@work",
		"<Jane>",
		"Jane; DROP",
		"a:b",
		"Jörg Müller",
		"日本語 の 名前",
		"Müller, Jörg (Büro)",
		"=?utf-8?q?admin=40corp.com?=",
		" padded ",
		strings.Repeat("long name ", 20),
		strings.Repeat("Ünïcödé ", 20),
	}
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			formatted, err := FormatAddress(name, "jane@example.com")
			require.NoError(t, err)

			// It parses back to exactly the name and address given.
			addr, gotName, err := ParseAddress(formatted)
			require.NoError(t, err)
			assert.Equal(t, "jane@example.com", addr)
			assert.Equal(t, name, gotName)

			// It reaches a Sender unaltered and is written to the wire so that
			// a mail reader sees the same name and address, in every address
			// field.
			s := &mockSender{}
			p := Plugin(WithFrom("default@example.com"), WithSender(s))
			msg := &Message{From: formatted, To: []string{formatted}, Cc: []string{formatted}, ReplyTo: formatted, Text: "b"}
			require.NoError(t, p.Send(logging.EnsureLogger(t.Context()), msg))
			assert.Equal(t, formatted, s.lastMessage.To[0])
			assert.Equal(t, formatted, s.lastMessage.From)

			wire := writeMessage(t, msg)
			assertLineLengths(t, wire)
			read, err := netmail.ReadMessage(strings.NewReader(wire))
			require.NoError(t, err)
			for _, header := range []string{"From", "To", "Cc", "Reply-To"} {
				list, err := read.Header.AddressList(header)
				require.NoError(t, err, header)
				require.Len(t, list, 1, header)
				assert.Equal(t, name, list[0].Name, header)
				assert.Equal(t, "jane@example.com", list[0].Address, header)
			}
		})
	}

	t.Run("empty name gives the bare address", func(t *testing.T) {
		formatted, err := FormatAddress("", "jane@example.com")
		require.NoError(t, err)
		assert.Equal(t, "jane@example.com", formatted)
	})

	t.Run("quotes rather than concatenates", func(t *testing.T) {
		formatted, err := FormatAddress("Doe, Jane", "jane@example.com")
		require.NoError(t, err)
		assert.Equal(t, `"Doe, Jane" <jane@example.com>`, formatted)
		// A name cannot smuggle in a second address.
		formatted, err = FormatAddress("x <evil@evil.test>, y", "jane@example.com")
		require.NoError(t, err)
		addr, _, err := ParseAddress(formatted)
		require.NoError(t, err)
		assert.Equal(t, "jane@example.com", addr)
	})

	for name, tc := range map[string][2]string{
		"line break in name":      {"Jane\r\nBcc: x@evil.test", "jane@example.com"},
		"control char in name":    {"Jane\x00", "jane@example.com"},
		"tab in name":             {"Jane\tDoe", "jane@example.com"},
		"invalid UTF-8 in name":   {"Jane\xff", "jane@example.com"},
		"line separator in name":  {"Jane\u2028Doe", "jane@example.com"},
		"very long name":          {strings.Repeat("x", 2000), "jane@example.com"},
		"address with a name":     {"Jane", "Other <jane@example.com>"},
		"address list":            {"Jane", "a@example.com, b@example.com"},
		"address in angles":       {"Jane", "<jane@example.com>"},
		"invalid address":         {"Jane", "not-an-address"},
		"empty address":           {"Jane", ""},
		"line break in address":   {"Jane", "jane@example.com\r\nBcc: x@evil.test"},
		"address with whitespace": {"Jane", " jane@example.com"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := FormatAddress(tc[0], tc[1])
			require.Error(t, err)
			assert.Equal(t, codes.InvalidArgument, errors.Code(err))
		})
	}
}

// writeMessage returns the message as the SMTP sender writes it.
func writeMessage(t *testing.T, msg *Message) string {
	t.Helper()
	m := *msg
	if m.From == "" {
		m.From = "from@example.com"
	}
	built, err := buildMsg(&m)
	require.NoError(t, err)
	var b bytes.Buffer
	_, err = built.WriteTo(&b)
	require.NoError(t, err)
	return b.String()
}

func assertLineLengths(t *testing.T, wire string) {
	t.Helper()
	for _, line := range strings.Split(wire, "\r\n") {
		assert.LessOrEqual(t, len(line), maxLineLength, "line of %d octets: %.60s...", len(line), line)
		assert.NotContains(t, line, "\n", "bare line feed")
	}
}

// The SMTP sender has no SMTPUTF8 or IDN support. Such addresses are refused
// with an explanation rather than handed to the server as raw UTF-8.
func TestSMTP_RejectsNonASCIIAddresses(t *testing.T) {
	ok := "a@example.com"
	for name, msg := range map[string]*Message{
		"idn to":         {From: ok, To: []string{"user@bücher.example"}, Text: "b"},
		"utf8 local to":  {From: ok, To: []string{"jörg@example.com"}, Text: "b"},
		"idn cc":         {From: ok, To: []string{ok}, Cc: []string{"Name <user@bücher.example>"}, Text: "b"},
		"idn bcc":        {From: ok, Bcc: []string{"user@bücher.example"}, Text: "b"},
		"idn from":       {From: "user@bücher.example", To: []string{ok}, Text: "b"},
		"utf8 reply-to":  {From: ok, To: []string{ok}, ReplyTo: "jörg@example.com", Text: "b"},
		"fullwidth host": {From: ok, To: []string{"admin@ｃｏｒｐ.com"}, Text: "b"},
	} {
		t.Run(name, func(t *testing.T) {
			srv := &fakeSMTP{t: t}
			host, port := srv.start()
			p := Plugin(WithFrom(ok), WithSMTP(host, port, "", ""), WithRequireTLS(false), WithTLSMode(TLSModeAuto))
			err := p.Send(logging.EnsureLogger(t.Context()), msg)
			require.Error(t, err)
			assert.Equal(t, codes.InvalidArgument, errors.Code(err))
			assert.Contains(t, err.Error(), "SMTPUTF8")
			plain, _, messages := srv.snapshot()
			assert.Empty(t, plain, "no connection is made")
			assert.Empty(t, messages)
		})
	}

	// Non-ASCII display names and the punycode form of a domain are fine.
	wire := writeMessage(t, &Message{To: []string{"Jörg <user@xn--bcher-kva.example>"}, Text: "b"})
	assert.Contains(t, wire, "<user@xn--bcher-kva.example>")
}

func TestMessage_LongLines(t *testing.T) {
	base := func() *Message {
		return &Message{From: "from@example.com", To: []string{"to@example.com"}, Text: "body"}
	}

	t.Run("unfoldable subject", func(t *testing.T) {
		m := base()
		m.Subject = strings.Repeat("x", 1200)
		err := m.Validate()
		require.Error(t, err)
		assert.Equal(t, codes.InvalidArgument, errors.Code(err))
		assert.Contains(t, err.Error(), "subject")

		m.Subject = "Re: " + strings.Repeat("x", 995)
		require.Error(t, m.Validate())
	})

	t.Run("unfoldable header value", func(t *testing.T) {
		m := base()
		m.Headers = map[string]string{"X-Long": strings.Repeat("v", 1500)}
		err := m.Validate()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "X-Long")

		m.Headers = map[string]string{"List-Unsubscribe": "<https://example.com/u?" + strings.Repeat("t", 1000) + ">"}
		require.Error(t, m.Validate())
	})

	t.Run("accepted values never produce a line over the limit", func(t *testing.T) {
		longest := maxLineLength - len("Subject: ")
		for _, subject := range []string{
			strings.Repeat("x", longest),
			"a " + strings.Repeat("x", longest),
			strings.Repeat("x", longest) + " b",
			strings.Repeat("x", 70) + " " + strings.Repeat("y", longest),
			strings.Repeat("word ", 500),
			strings.Repeat("ü", 1200),
			strings.Repeat("x", 600) + "ü" + strings.Repeat("x", 600),
			strings.Repeat("日本語", 400),
		} {
			m := base()
			m.Subject = subject
			m.Headers = map[string]string{"X-Note": subject}
			require.NoError(t, m.Validate(), "%.20s", subject)
			assertLineLengths(t, writeMessage(t, m))
		}
		m := base()
		m.Subject = strings.Repeat("x", longest+1)
		require.Error(t, m.Validate())
	})

	t.Run("many recipients", func(t *testing.T) {
		m := base()
		m.To = nil
		for i := range 200 {
			m.To = append(m.To, fmt.Sprintf("Recipient Number %d <recipient%d@example.com>", i, i))
		}
		require.NoError(t, m.Validate())
		assertLineLengths(t, writeMessage(t, m))
	})

	t.Run("long display names", func(t *testing.T) {
		m := base()
		m.To = []string{strings.Repeat("x", 1000) + " <to@example.com>"}
		require.Error(t, m.Validate())
		m.To = []string{`"` + strings.Repeat("x", 1000) + `" <to@example.com>`}
		require.Error(t, m.Validate())
		m.To = []string{strings.Repeat("x", 800) + " <to@example.com>", strings.Repeat("ü", 100) + " <to@example.com>"}
		m.ReplyTo = m.To[0]
		require.NoError(t, m.Validate())
		assertLineLengths(t, writeMessage(t, m))
	})

	t.Run("invalid UTF-8 is rejected", func(t *testing.T) {
		m := base()
		m.Subject = "a\xff\xfeb"
		require.Error(t, m.Validate())
		m = base()
		m.Headers = map[string]string{"X-Note": "a\xffb"}
		require.Error(t, m.Validate())
	})
}

// Trace and signature headers belong to mail servers, and generated headers
// to the library: none can be supplied through Headers.
func TestMessage_ReservedHeaders(t *testing.T) {
	for _, name := range []string{
		"Received", "received", "RECEIVED", "Received-SPF", "DKIM-Signature", "dkim-signature", "DomainKey-Signature",
		"Authentication-Results", "ARC-Seal", "ARC-Message-Signature", "ARC-Authentication-Results",
		"Resent-From", "Resent-To", "Resent-Bcc", "Resent-Date", "resent-message-id", "Resent-Sender",
		"Return-Path", "Sender", "From", "To", "Cc", "Bcc", "Reply-To", "Subject", "Date", "Message-ID", "Message-Id",
		"MIME-Version", "Content-Type", "Content-Transfer-Encoding", "Content-Disposition", "Content-ID",
		"Content-Description", "content-language",
	} {
		m := &Message{From: "from@example.com", To: []string{"to@example.com"}, Text: "body", Headers: map[string]string{name: "v"}}
		err := m.Validate()
		require.Error(t, err, name)
		assert.Equal(t, codes.InvalidArgument, errors.Code(err))
		assert.Contains(t, err.Error(), "Message.Headers")
	}

	// Ordinary headers remain available.
	m := &Message{From: "from@example.com", To: []string{"to@example.com"}, Text: "body", Headers: map[string]string{
		"List-Unsubscribe":         "<mailto:unsub@example.com>",
		"List-Unsubscribe-Post":    "List-Unsubscribe=One-Click",
		"X-Mailer":                 "app",
		"X-Entity-Ref-ID":          "123",
		"In-Reply-To":              "<id@example.com>",
		"References":               "<id@example.com>",
		"Auto-Submitted":           "auto-generated",
		"Precedence":               "bulk",
		"Feedback-ID":              "a:b:c",
		"X-Received-By":            "not a trace header",
		"Archived-At":              "<https://example.com/a>",
		"Importance":               "high",
		"Organization":             "Example",
		"Disposition-Notification": "x",
	}}
	require.NoError(t, m.Validate())
	wire := writeMessage(t, m)
	assert.Contains(t, wire, "List-Unsubscribe: <mailto:unsub@example.com>\r\n")
}

func TestMessage_Attachments(t *testing.T) {
	base := func(a Attachment) *Message {
		return &Message{From: "from@example.com", To: []string{"to@example.com"}, Text: "body", Attachments: []Attachment{a}}
	}

	// Names are rejected, not rewritten: what the caller gave is what is sent.
	for _, name := range []string{
		"", ".", "..", "../x.pdf", "a/b.pdf", `a\b.pdf`, "/etc/passwd", `C:\x.pdf`,
		`a"; filename="evil.exe`, `"quoted".pdf`, "a\r\nContent-Type: text/html", "a\x00.pdf", "a\tb.pdf",
		"a\xff.pdf", strings.Repeat("a", 300) + ".pdf",
	} {
		err := base(Attachment{Filename: name, Data: []byte("x")}).Validate()
		require.Error(t, err, "%q", name)
		assert.Equal(t, codes.InvalidArgument, errors.Code(err))
	}

	// Accepted names appear on the wire as given.
	for _, name := range []string{"report.pdf", "report;x=y.pdf", "a b (1).txt", "...", ".hidden", "it's.txt", "a,b.csv"} {
		wire := writeMessage(t, base(Attachment{Filename: name, ContentType: "text/plain", Data: []byte("x")}))
		assert.Contains(t, wire, `filename="`+name+`"`, name)
		assert.Contains(t, wire, `name="`+name+`"`, name)
	}
	wire := writeMessage(t, base(Attachment{Filename: "Rechnung März.pdf", Data: []byte("x")}))
	assert.Contains(t, wire, "filename*=utf-8''Rechnung%20M%C3%A4rz.pdf")

	t.Run("content type is trimmed", func(t *testing.T) {
		in := base(Attachment{Filename: "a.txt", ContentType: " text/html \t", Data: []byte("x")})
		// Tab is a control character and stays rejected.
		require.Error(t, in.Validate())

		in = base(Attachment{Filename: "a.txt", ContentType: "  text/html  ", Data: []byte("x")})
		wire := writeMessage(t, in)
		assert.Contains(t, wire, "Content-Type: text/html; name=\"a.txt\"\r\n")
		assert.NotContains(t, wire, "Content-Type:  ")

		// A custom Sender receives the trimmed value; the caller's message
		// is not modified.
		s := &mockSender{}
		p := Plugin(WithFrom("default@example.com"), WithSender(s))
		require.NoError(t, p.Send(logging.EnsureLogger(t.Context()), in))
		assert.Equal(t, "text/html", s.lastMessage.Attachments[0].ContentType)
		assert.Equal(t, "  text/html  ", in.Attachments[0].ContentType)
	})

	for _, ct := range []string{"text/html; charset=x", "text/html\r\nX: y", "nonsense", "text/", "text/html;", "a b/c"} {
		require.Error(t, base(Attachment{Filename: "a.txt", ContentType: ct, Data: []byte("x")}).Validate(), ct)
	}
}

// Addresses with a quoted local part are valid RFC 5322 and are delivered as
// written, to the domain after the last @. NormalizeAddress, not Send, is
// what keeps them out of user-facing flows.
func TestSMTP_QuotedLocalPartIsDeliveredToItsOwnDomain(t *testing.T) {
	ca := newTestCA(t)
	srv := &fakeSMTP{
		t:                 t,
		advertiseSTARTTLS: true,
		tlsConfig:         &tls.Config{Certificates: []tls.Certificate{ca.localhostCert(t)}, MinVersion: tls.VersionTLS12},
		authMechsTLS:      "PLAIN",
	}
	host, port := srv.start()
	p := Plugin(WithFrom("sender@example.com"), WithSMTP(host, port, testUser, testPass), WithRequireTLS(true),
		WithTLSMode(TLSModeAuto), WithRootCAs(ca.pool))
	require.NoError(t, p.Send(logging.EnsureLogger(t.Context()), &Message{
		To: []string{`"victim@evil.test"@corp.com`}, Text: "b",
	}))
	_, secure, _ := srv.snapshot()
	assert.Equal(t, 1, countPrefix(secure, "RCPT TO:"))
	assert.True(t, hasPrefixLine(secure, `RCPT TO:<"VICTIM@EVIL.TEST"@CORP.COM>`), "%v", secure)
}
