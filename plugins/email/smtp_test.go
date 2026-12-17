package email

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"log"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dpup/prefab"
	"github.com/dpup/prefab/logging"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testUser = "smtp-user"
	testPass = "s3cr3t-smtp-password"
)

// testCA issues server certificates for the fake SMTP server.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "prefab test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &testCA{cert: cert, key: key, pool: pool}
}

// serverCert issues a certificate valid for the given IP addresses and DNS
// names.
func (ca *testCA) serverCert(t *testing.T, ips []net.IP, names []string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "fake smtp"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  ips,
		DNSNames:     names,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	require.NoError(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func (ca *testCA) localhostCert(t *testing.T) tls.Certificate {
	return ca.serverCert(t, []net.IP{net.ParseIP("127.0.0.1")}, nil)
}

type startTLSBehavior int

const (
	startTLSOK        startTLSBehavior = iota
	startTLSReject                     // reply 454 to STARTTLS
	startTLSNoUpgrade                  // reply 220 but keep talking plain text
)

// fakeSMTP is a minimal SMTP server that records everything the client sends
// and whether it arrived before or after a TLS handshake.
type fakeSMTP struct {
	t *testing.T

	// Behaviour.
	tlsConfig         *tls.Config // nil: no TLS support at all
	implicitTLS       bool        // handshake on connect
	advertiseSTARTTLS bool
	startTLS          startTLSBehavior
	authMechs         string // advertised before TLS
	authMechsTLS      string // advertised after TLS
	timeout           time.Duration

	ln net.Listener

	mu       sync.Mutex
	plain    []string // lines received without TLS
	secure   []string // lines received over TLS
	messages []string // DATA payloads
	msgTLS   []bool   // whether each message arrived over TLS
	wg       sync.WaitGroup
}

func (s *fakeSMTP) start() (host string, port int) {
	s.t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(s.t, err)
	s.ln = ln
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				defer conn.Close()
				timeout := s.timeout
				if timeout == 0 {
					timeout = 10 * time.Second
				}
				_ = conn.SetDeadline(time.Now().Add(timeout))
				s.serve(conn)
			}()
		}
	}()
	s.t.Cleanup(func() {
		ln.Close()
		s.wg.Wait()
	})
	addr := ln.Addr().(*net.TCPAddr)
	return "127.0.0.1", addr.Port
}

func (s *fakeSMTP) record(isTLS bool, line string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if isTLS {
		s.secure = append(s.secure, line)
	} else {
		s.plain = append(s.plain, line)
	}
}

func (s *fakeSMTP) serve(conn net.Conn) {
	isTLS := false
	if s.implicitTLS {
		tc := tls.Server(conn, s.tlsConfig)
		if err := tc.Handshake(); err != nil {
			return
		}
		conn = tc
		isTLS = true
	}
	r := bufio.NewReader(conn)
	write := func(line string) { _, _ = conn.Write([]byte(line + "\r\n")) }
	read := func() (string, bool) {
		line, err := r.ReadString('\n')
		if err != nil {
			if line != "" {
				s.record(isTLS, strings.TrimRight(line, "\r\n"))
			}
			return "", false
		}
		line = strings.TrimRight(line, "\r\n")
		s.record(isTLS, line)
		return line, true
	}

	write("220 fake.test ESMTP")
	for {
		line, ok := read()
		if !ok {
			return
		}
		cmd := strings.ToUpper(line)
		switch {
		case strings.HasPrefix(cmd, "EHLO"), strings.HasPrefix(cmd, "HELO"):
			ext := []string{"fake.test", "8BITMIME"}
			if s.advertiseSTARTTLS && !isTLS {
				ext = append(ext, "STARTTLS")
			}
			mechs := s.authMechs
			if isTLS {
				mechs = s.authMechsTLS
			}
			if mechs != "" {
				ext = append(ext, "AUTH "+mechs)
			}
			for i, e := range ext {
				sep := "-"
				if i == len(ext)-1 {
					sep = " "
				}
				write("250" + sep + e)
			}
		case cmd == "STARTTLS":
			switch s.startTLS {
			case startTLSReject:
				write("454 TLS not available")
			case startTLSNoUpgrade:
				write("220 go ahead")
				// Stay in plain text, as a proxy that swallowed the upgrade.
			default:
				write("220 go ahead")
				tc := tls.Server(conn, s.tlsConfig)
				if err := tc.Handshake(); err != nil {
					return
				}
				conn = tc
				r = bufio.NewReader(conn)
				isTLS = true
			}
		case strings.HasPrefix(cmd, "AUTH"):
			if !s.serveAuth(cmd, write, read) {
				return
			}
		case strings.HasPrefix(cmd, "MAIL FROM"), strings.HasPrefix(cmd, "RCPT TO"),
			cmd == "RSET", cmd == "NOOP":
			write("250 ok")
		case cmd == "DATA":
			write("354 send it")
			var b strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				b.WriteString(l)
			}
			s.mu.Lock()
			s.messages = append(s.messages, b.String())
			s.msgTLS = append(s.msgTLS, isTLS)
			s.mu.Unlock()
			write("250 queued")
		case cmd == "QUIT":
			write("221 bye")
			return
		default:
			write("500 what")
		}
	}
}

// serveAuth runs an AUTH exchange, accepting any credentials. It returns false
// when the connection ended.
func (s *fakeSMTP) serveAuth(cmd string, write func(string), read func() (string, bool)) bool {
	b64 := func(v string) string { return base64.StdEncoding.EncodeToString([]byte(v)) }
	var challenges []string
	switch {
	case strings.HasPrefix(cmd, "AUTH PLAIN"):
	case strings.HasPrefix(cmd, "AUTH LOGIN"):
		challenges = []string{b64("Username:"), b64("Password:")}
	case strings.HasPrefix(cmd, "AUTH CRAM-MD5"):
		challenges = []string{b64("<1234.5678@fake.test>")}
	default:
		write("504 unsupported")
		return true
	}
	for _, c := range challenges {
		write("334 " + c)
		if _, ok := read(); !ok {
			return false
		}
	}
	write("235 ok")
	return true
}

// snapshot waits for connections to finish and returns what was received.
func (s *fakeSMTP) snapshot() (plain, secure, messages []string) {
	s.ln.Close()
	s.wg.Wait()
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.plain, s.secure, s.messages
}

// assertNothingSensitiveInPlain fails if the client sent credentials, envelope
// commands or message data on the unencrypted part of the connection.
func assertNothingSensitiveInPlain(t *testing.T, plain []string) {
	t.Helper()
	b64Pass := base64.StdEncoding.EncodeToString([]byte(testPass))
	b64Plain := base64.StdEncoding.EncodeToString([]byte("\x00" + testUser + "\x00" + testPass))
	for _, line := range plain {
		up := strings.ToUpper(line)
		assert.False(t, strings.HasPrefix(up, "AUTH"), "AUTH sent before TLS: %q", line)
		assert.False(t, strings.HasPrefix(up, "MAIL FROM"), "MAIL FROM sent before TLS: %q", line)
		assert.False(t, strings.HasPrefix(up, "RCPT TO"), "RCPT TO sent before TLS: %q", line)
		assert.False(t, strings.HasPrefix(up, "DATA"), "DATA sent before TLS: %q", line)
		assert.NotContains(t, line, testPass)
		assert.NotContains(t, line, b64Pass)
		assert.NotContains(t, line, b64Plain)
		assert.NotContains(t, line, "recipient@example.com")
	}
}

func testMessage() *Message {
	return &Message{
		To:      []string{"recipient@example.com"},
		Subject: "Test subject",
		Text:    "Secret body",
	}
}

func hasPrefixLine(lines []string, prefix string) bool {
	for _, l := range lines {
		if strings.HasPrefix(strings.ToUpper(l), prefix) {
			return true
		}
	}
	return false
}

func TestSMTP_RequireTLS_RefusesWhenTLSUnavailable(t *testing.T) {
	ca := newTestCA(t)
	otherCA := newTestCA(t)

	oldTLS := &tls.Config{
		Certificates: []tls.Certificate{ca.localhostCert(t)},
		MinVersion:   tls.VersionTLS10,
		MaxVersion:   tls.VersionTLS11,
	}

	tests := []struct {
		name   string
		server *fakeSMTP
		opts   []EmailOption
	}{
		{
			name: "server does not offer STARTTLS",
			server: &fakeSMTP{
				authMechs: "PLAIN LOGIN CRAM-MD5",
			},
		},
		{
			name: "STARTTLS stripped by an on-path attacker that offers only challenge-response auth",
			server: &fakeSMTP{
				authMechs: "CRAM-MD5",
			},
		},
		{
			name: "STARTTLS offered then rejected",
			server: &fakeSMTP{
				advertiseSTARTTLS: true,
				startTLS:          startTLSReject,
				authMechs:         "PLAIN LOGIN CRAM-MD5",
			},
		},
		{
			name: "STARTTLS accepted but connection is not upgraded",
			server: &fakeSMTP{
				advertiseSTARTTLS: true,
				startTLS:          startTLSNoUpgrade,
				authMechs:         "PLAIN LOGIN CRAM-MD5",
			},
		},
		{
			name: "certificate from an untrusted CA",
			server: &fakeSMTP{
				advertiseSTARTTLS: true,
				tlsConfig:         &tls.Config{Certificates: []tls.Certificate{otherCA.localhostCert(t)}, MinVersion: tls.VersionTLS12},
				authMechs:         "PLAIN LOGIN",
				authMechsTLS:      "PLAIN LOGIN",
			},
		},
		{
			name: "certificate for a different host",
			server: &fakeSMTP{
				advertiseSTARTTLS: true,
				tlsConfig: &tls.Config{
					Certificates: []tls.Certificate{ca.serverCert(t, []net.IP{net.ParseIP("10.1.2.3")}, []string{"mail.example.com"})},
					MinVersion:   tls.VersionTLS12,
				},
				authMechs:    "PLAIN LOGIN",
				authMechsTLS: "PLAIN LOGIN",
			},
		},
		{
			name: "server only supports TLS 1.1",
			server: &fakeSMTP{
				advertiseSTARTTLS: true,
				tlsConfig:         oldTLS,
				authMechs:         "PLAIN LOGIN",
				authMechsTLS:      "PLAIN LOGIN",
			},
		},
		{
			name: "implicit TLS against a plain text server",
			server: &fakeSMTP{
				authMechs: "PLAIN LOGIN CRAM-MD5",
			},
			opts: []EmailOption{WithTLSMode(TLSModeImplicit)},
		},
		{
			name: "implicit TLS with an untrusted certificate",
			server: &fakeSMTP{
				implicitTLS:  true,
				tlsConfig:    &tls.Config{Certificates: []tls.Certificate{otherCA.localhostCert(t)}, MinVersion: tls.VersionTLS12},
				authMechsTLS: "PLAIN LOGIN",
			},
			opts: []EmailOption{WithTLSMode(TLSModeImplicit)},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.server.t = t
			host, port := tt.server.start()
			opts := append([]EmailOption{
				WithFrom("sender@example.com"),
				WithSMTP(host, port, testUser, testPass),
				WithRequireTLS(true),
				WithTLSMode(TLSModeAuto),
				WithRootCAs(ca.pool),
			}, tt.opts...)
			p := Plugin(opts...)
			require.NoError(t, p.Init(t.Context(), &prefab.Registry{}))

			err := p.Send(logging.EnsureLogger(t.Context()), testMessage())
			require.Error(t, err)

			plain, secure, messages := tt.server.snapshot()
			assertNothingSensitiveInPlain(t, plain)
			assert.Empty(t, messages, "no message may be delivered")
			assert.False(t, hasPrefixLine(secure, "AUTH"), "no credentials may be sent to an unverified server")
			assert.False(t, hasPrefixLine(secure, "MAIL FROM"))
		})
	}
}

func TestSMTP_RequireTLS_STARTTLS(t *testing.T) {
	ca := newTestCA(t)
	srv := &fakeSMTP{
		t:                 t,
		advertiseSTARTTLS: true,
		tlsConfig:         &tls.Config{Certificates: []tls.Certificate{ca.localhostCert(t)}, MinVersion: tls.VersionTLS12},
		// A hostile pre-TLS capability list must not lure the client into
		// authenticating early.
		authMechs:    "PLAIN LOGIN CRAM-MD5",
		authMechsTLS: "PLAIN LOGIN",
	}
	host, port := srv.start()

	p := Plugin(
		WithFrom("Sender <sender@example.com>"),
		WithSMTP(host, port, testUser, testPass),
		WithRequireTLS(true),
		WithTLSMode(TLSModeAuto),
		WithRootCAs(ca.pool),
	)
	require.NoError(t, p.Init(t.Context(), &prefab.Registry{}))
	require.NoError(t, p.Send(logging.EnsureLogger(t.Context()), &Message{
		To:      []string{"recipient@example.com"},
		Cc:      []string{"Carbon Copy <cc@example.com>"},
		Bcc:     []string{"hidden@example.com"},
		ReplyTo: "reply@example.com",
		Subject: "Test subject",
		Text:    "plain body",
		HTML:    "<p>html body</p>",
		Headers: map[string]string{"List-Unsubscribe": "<mailto:unsub@example.com>"},
		Attachments: []Attachment{
			{Filename: "report.txt", ContentType: "text/plain", Data: []byte("attached")},
		},
	}))

	plain, secure, messages := srv.snapshot()
	assertNothingSensitiveInPlain(t, plain)
	assert.True(t, hasPrefixLine(plain, "STARTTLS"))
	assert.True(t, hasPrefixLine(secure, "AUTH PLAIN"), "authenticates after TLS: %v", secure)
	assert.True(t, hasPrefixLine(secure, "MAIL FROM:<SENDER@EXAMPLE.COM>"))
	for _, rcpt := range []string{"RECIPIENT@EXAMPLE.COM", "CC@EXAMPLE.COM", "HIDDEN@EXAMPLE.COM"} {
		assert.True(t, hasPrefixLine(secure, "RCPT TO:<"+rcpt+">"), rcpt)
	}

	require.Len(t, messages, 1)
	assert.Equal(t, []bool{true}, srv.msgTLS)
	msg := messages[0]
	assert.Contains(t, msg, "From: \"Sender\" <sender@example.com>\r\n")
	assert.Contains(t, msg, "To: <recipient@example.com>\r\n")
	assert.Contains(t, msg, "Cc: \"Carbon Copy\" <cc@example.com>\r\n")
	assert.Contains(t, msg, "Reply-To: <reply@example.com>\r\n")
	assert.Contains(t, msg, "Subject: Test subject\r\n")
	assert.Contains(t, msg, "List-Unsubscribe: <mailto:unsub@example.com>\r\n")
	assert.Contains(t, msg, "multipart/alternative")
	assert.Contains(t, msg, "plain body")
	assert.Contains(t, msg, "<p>html body</p>")
	assert.Contains(t, msg, `filename="report.txt"`)
	assert.NotContains(t, msg, "hidden@example.com", "Bcc must not appear in headers")
	assert.NotContains(t, strings.ToLower(msg), "user-agent")
	assert.NotContains(t, strings.ToLower(msg), "x-mailer")
}

func TestSMTP_RequireTLS_ImplicitTLS(t *testing.T) {
	ca := newTestCA(t)
	srv := &fakeSMTP{
		t:            t,
		implicitTLS:  true,
		tlsConfig:    &tls.Config{Certificates: []tls.Certificate{ca.localhostCert(t)}, MinVersion: tls.VersionTLS12},
		authMechsTLS: "LOGIN",
	}
	host, port := srv.start()

	p := Plugin(
		WithFrom("sender@example.com"),
		WithSMTP(host, port, testUser, testPass),
		WithRequireTLS(true),
		WithTLSMode(TLSModeImplicit),
		WithRootCAs(ca.pool),
	)
	require.NoError(t, p.Init(t.Context(), &prefab.Registry{}))
	require.NoError(t, p.Send(logging.EnsureLogger(t.Context()), testMessage()))

	plain, secure, messages := srv.snapshot()
	assert.Empty(t, plain, "nothing is sent outside TLS")
	assert.True(t, hasPrefixLine(secure, "AUTH LOGIN"))
	require.Len(t, messages, 1)
	assert.Contains(t, messages[0], "Secret body")
}

// A STARTTLS-mode client pointed at an implicit TLS port must fail rather than
// fall back.
func TestSMTP_RequireTLS_STARTTLSAgainstImplicitTLSServer(t *testing.T) {
	ca := newTestCA(t)
	srv := &fakeSMTP{
		t:           t,
		implicitTLS: true,
		tlsConfig:   &tls.Config{Certificates: []tls.Certificate{ca.localhostCert(t)}, MinVersion: tls.VersionTLS12},
		// Both sides wait for the other to speak first; give up quickly.
		timeout: 300 * time.Millisecond,
	}
	host, port := srv.start()
	p := Plugin(
		WithFrom("sender@example.com"),
		WithSMTP(host, port, testUser, testPass),
		WithRequireTLS(true),
		WithTLSMode(TLSModeSTARTTLS),
		WithRootCAs(ca.pool),
	)
	require.Error(t, p.Send(logging.EnsureLogger(t.Context()), testMessage()))
	_, secure, messages := srv.snapshot()
	assert.Empty(t, secure)
	assert.Empty(t, messages)
}

func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	orig := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(orig) })
	return &buf
}

func TestSMTP_RequireTLSFalse_PlainTextDevServer(t *testing.T) {
	srv := &fakeSMTP{t: t} // No TLS, no AUTH: MailHog defaults.
	host, port := srv.start()

	buf := captureLog(t)
	p := Plugin(
		WithFrom("sender@example.com"),
		WithSMTP(host, port, "", ""),
		WithRequireTLS(false),
		WithTLSMode(TLSModeAuto),
	)
	require.NoError(t, p.Init(t.Context(), &prefab.Registry{}))
	assert.Contains(t, buf.String(), "email.smtp.requireTLS is false")

	require.NoError(t, p.Send(logging.EnsureLogger(t.Context()), testMessage()))

	plain, _, messages := srv.snapshot()
	require.Len(t, messages, 1)
	assert.Contains(t, messages[0], "Secret body")
	assert.False(t, hasPrefixLine(plain, "AUTH"))
}

func TestSMTP_RequireTLSTrue_DoesNotLogInsecureWarning(t *testing.T) {
	buf := captureLog(t)
	p := Plugin(
		WithFrom("sender@example.com"),
		WithSMTP("smtp.example.com", 587, testUser, testPass),
		WithRequireTLS(true),
		WithTLSMode(TLSModeAuto),
	)
	require.NoError(t, p.Init(t.Context(), &prefab.Registry{}))
	assert.NotContains(t, buf.String(), "requireTLS")
}

// Even with requireTLS off, the password is never sent in the clear: PLAIN and
// LOGIN are not used on an unencrypted connection.
func TestSMTP_RequireTLSFalse_NeverSendsPasswordInClear(t *testing.T) {
	t.Run("only PLAIN and LOGIN offered", func(t *testing.T) {
		srv := &fakeSMTP{t: t, authMechs: "PLAIN LOGIN"}
		host, port := srv.start()
		p := Plugin(
			WithFrom("sender@example.com"),
			WithSMTP(host, port, testUser, testPass),
			WithRequireTLS(false),
			WithTLSMode(TLSModeAuto),
		)
		err := p.Send(logging.EnsureLogger(t.Context()), testMessage())
		require.Error(t, err)
		assert.Contains(t, err.Error(), "email.smtp.username")

		plain, _, messages := srv.snapshot()
		assert.Empty(t, messages)
		assert.False(t, hasPrefixLine(plain, "AUTH"))
	})

	t.Run("challenge-response offered", func(t *testing.T) {
		srv := &fakeSMTP{t: t, authMechs: "PLAIN LOGIN CRAM-MD5"}
		host, port := srv.start()
		p := Plugin(
			WithFrom("sender@example.com"),
			WithSMTP(host, port, testUser, testPass),
			WithRequireTLS(false),
			WithTLSMode(TLSModeAuto),
		)
		require.NoError(t, p.Send(logging.EnsureLogger(t.Context()), testMessage()))

		plain, _, messages := srv.snapshot()
		require.Len(t, messages, 1)
		assert.True(t, hasPrefixLine(plain, "AUTH CRAM-MD5"))
		b64Pass := base64.StdEncoding.EncodeToString([]byte(testPass))
		for _, line := range plain {
			assert.NotContains(t, line, testPass)
			assert.NotContains(t, line, b64Pass)
			if decoded, err := base64.StdEncoding.DecodeString(line); err == nil {
				assert.NotContains(t, string(decoded), testPass)
			}
		}
	})

	t.Run("STARTTLS offered with an invalid certificate is not ignored", func(t *testing.T) {
		otherCA := newTestCA(t)
		srv := &fakeSMTP{
			t:                 t,
			advertiseSTARTTLS: true,
			tlsConfig:         &tls.Config{Certificates: []tls.Certificate{otherCA.localhostCert(t)}, MinVersion: tls.VersionTLS12},
		}
		host, port := srv.start()
		p := Plugin(
			WithFrom("sender@example.com"),
			WithSMTP(host, port, "", ""),
			WithRequireTLS(false),
			WithTLSMode(TLSModeAuto),
		)
		require.Error(t, p.Send(logging.EnsureLogger(t.Context()), testMessage()))
		_, _, messages := srv.snapshot()
		assert.Empty(t, messages)
	})
}

// Values that may come from users must not be able to add headers, recipients
// or SMTP commands.
func TestSMTP_HeaderInjection(t *testing.T) {
	ca := newTestCA(t)
	newServer := func(t *testing.T) (*fakeSMTP, *EmailPlugin) {
		srv := &fakeSMTP{
			t:                 t,
			advertiseSTARTTLS: true,
			tlsConfig:         &tls.Config{Certificates: []tls.Certificate{ca.localhostCert(t)}, MinVersion: tls.VersionTLS12},
			authMechsTLS:      "PLAIN",
		}
		host, port := srv.start()
		return srv, Plugin(
			WithFrom("sender@example.com"),
			WithSMTP(host, port, testUser, testPass),
			WithRequireTLS(true),
			WithTLSMode(TLSModeAuto),
			WithRootCAs(ca.pool),
		)
	}

	rejected := []struct {
		name string
		msg  *Message
	}{
		{"CRLF in recipient", &Message{To: []string{"victim@example.com\r\nBcc: attacker@evil.test"}, Subject: "s", Text: "b"}},
		{"LF in recipient", &Message{To: []string{"victim@example.com\nBcc: attacker@evil.test"}, Subject: "s", Text: "b"}},
		{"folded recipient", &Message{To: []string{"victim@example.com\r\n <attacker@evil.test>"}, Subject: "s", Text: "b"}},
		{"CRLF in display name", &Message{To: []string{"\"x\r\nBcc: attacker@evil.test\" <victim@example.com>"}, Subject: "s", Text: "b"}},
		{"recipient list in one entry", &Message{To: []string{"victim@example.com, attacker@evil.test"}, Subject: "s", Text: "b"}},
		{"SMTP command in recipient", &Message{To: []string{"victim@example.com>\r\nRCPT TO:<attacker@evil.test"}, Subject: "s", Text: "b"}},
		{"CRLF in subject", &Message{To: []string{"victim@example.com"}, Subject: "hi\r\nBcc: attacker@evil.test", Text: "b"}},
		{"LF in subject", &Message{To: []string{"victim@example.com"}, Subject: "hi\nBcc: attacker@evil.test", Text: "b"}},
		{"CR in subject", &Message{To: []string{"victim@example.com"}, Subject: "hi\rBcc: attacker@evil.test", Text: "b"}},
		{"NUL in subject", &Message{To: []string{"victim@example.com"}, Subject: "hi\x00", Text: "b"}},
		{"CRLF in from", &Message{From: "a@example.com\r\nBcc: attacker@evil.test", To: []string{"victim@example.com"}, Subject: "s", Text: "b"}},
		{"CRLF in reply-to", &Message{ReplyTo: "a@example.com\r\nBcc: attacker@evil.test", To: []string{"victim@example.com"}, Subject: "s", Text: "b"}},
		{"CRLF in cc", &Message{Cc: []string{"a@example.com\r\nBcc: attacker@evil.test"}, To: []string{"victim@example.com"}, Subject: "s", Text: "b"}},
		{"CRLF in bcc", &Message{Bcc: []string{"a@example.com\r\nX: y"}, To: []string{"victim@example.com"}, Subject: "s", Text: "b"}},
		{"CRLF in header value", &Message{To: []string{"victim@example.com"}, Subject: "s", Text: "b", Headers: map[string]string{"X-Tag": "a\r\nBcc: attacker@evil.test"}}},
		{"CRLF in header name", &Message{To: []string{"victim@example.com"}, Subject: "s", Text: "b", Headers: map[string]string{"X-Tag\r\nBcc": "attacker@evil.test"}}},
		{"colon in header name", &Message{To: []string{"victim@example.com"}, Subject: "s", Text: "b", Headers: map[string]string{"Bcc: attacker@evil.test\r\nX": "y"}}},
		{"managed header", &Message{To: []string{"victim@example.com"}, Subject: "s", Text: "b", Headers: map[string]string{"bCC": "attacker@evil.test"}}},
		{"CRLF in attachment name", &Message{To: []string{"victim@example.com"}, Subject: "s", Text: "b", Attachments: []Attachment{{Filename: "a.txt\r\nBcc: attacker@evil.test"}}}},
		{"CRLF in attachment type", &Message{To: []string{"victim@example.com"}, Subject: "s", Text: "b", Attachments: []Attachment{{Filename: "a.txt", ContentType: "text/plain\r\nBcc: attacker@evil.test"}}}},
		{"parameters in attachment type", &Message{To: []string{"victim@example.com"}, Subject: "s", Text: "b", Attachments: []Attachment{{Filename: "a.txt", ContentType: "text/plain; name=x"}}}},
	}
	for _, tt := range rejected {
		t.Run("rejects "+tt.name, func(t *testing.T) {
			srv, p := newServer(t)
			err := p.Send(logging.EnsureLogger(t.Context()), tt.msg)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "email:")

			plain, secure, messages := srv.snapshot()
			assert.Empty(t, plain, "no connection should be made for an invalid message")
			assert.Empty(t, secure)
			assert.Empty(t, messages)
		})
	}

	t.Run("header-like text in legitimate values stays inside its field", func(t *testing.T) {
		srv, p := newServer(t)
		require.NoError(t, p.Send(logging.EnsureLogger(t.Context()), &Message{
			To:      []string{`"Bcc: attacker@evil.test" <victim@example.com>`, `"Zoë, the great" <zoe@example.com>`},
			Subject: "Bcc: attacker@evil.test — ünïcode",
			Text:    "line one\r\n.\r\nMAIL FROM:<attacker@evil.test>\r\nBcc: attacker@evil.test\r\n",
		}))

		_, secure, messages := srv.snapshot()
		require.Len(t, messages, 1)

		var rcpts []string
		for _, l := range secure {
			if strings.HasPrefix(strings.ToUpper(l), "RCPT TO") {
				rcpts = append(rcpts, l)
			}
		}
		assert.Equal(t, []string{"RCPT TO:<victim@example.com>", "RCPT TO:<zoe@example.com>"}, rcpts)
		assert.Equal(t, 1, countPrefix(secure, "MAIL FROM"), "body must not be read as SMTP commands: %v", secure)

		// Split headers from the body and check that no Bcc header exists.
		head, _, ok := strings.Cut(messages[0], "\r\n\r\n")
		require.True(t, ok)
		for _, line := range strings.Split(head, "\r\n") {
			assert.False(t, strings.HasPrefix(strings.ToLower(line), "bcc:"), "unexpected header %q", line)
		}
		assert.Contains(t, head, `To: "Bcc: attacker@evil.test" <victim@example.com>`)
	})
}

func countPrefix(lines []string, prefix string) int {
	n := 0
	for _, l := range lines {
		if strings.HasPrefix(strings.ToUpper(l), prefix) {
			n++
		}
	}
	return n
}
