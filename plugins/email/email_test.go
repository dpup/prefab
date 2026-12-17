package email

import (
	"context"
	"testing"

	"github.com/dpup/prefab"
	"github.com/dpup/prefab/errors"
	"github.com/dpup/prefab/internal/config"
	"github.com/dpup/prefab/logging"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

// mockSender implements the Sender interface for testing.
type mockSender struct {
	called      bool
	err         error
	lastMessage *Message
	callCount   int
}

func (m *mockSender) Send(_ context.Context, msg *Message) error {
	m.called = true
	m.callCount++
	m.lastMessage = msg
	return m.err
}

func TestPlugin(t *testing.T) {
	tests := []struct {
		name string
		opts []EmailOption
	}{
		{
			name: "default configuration loads from config",
			opts: nil,
		},
		{
			name: "with SMTP override",
			opts: []EmailOption{
				WithSMTP("smtp.example.com", 587, "user", "pass"),
			},
		},
		{
			name: "with From override",
			opts: []EmailOption{
				WithFrom("custom@example.com"),
			},
		},
		{
			name: "with custom sender",
			opts: []EmailOption{
				WithSender(&mockSender{}),
			},
		},
		{
			name: "with all options",
			opts: []EmailOption{
				WithSMTP("smtp.example.com", 587, "user", "pass"),
				WithFrom("custom@example.com"),
				WithSender(&mockSender{}),
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := Plugin(tt.opts...)
			assert.NotNil(t, p)
			assert.Equal(t, PluginName, p.Name())
		})
	}
}

func TestEmailPlugin_Name(t *testing.T) {
	p := Plugin()
	assert.Equal(t, PluginName, p.Name())
}

func TestEmailPlugin_Init(t *testing.T) {
	ctx := t.Context()
	registry := &prefab.Registry{}

	tests := []struct {
		name          string
		setupPlugin   func() *EmailPlugin
		expectedError string
	}{
		{
			name: "missing from address",
			setupPlugin: func() *EmailPlugin {
				return Plugin(
					WithFrom(""),
					WithSMTP("smtp.example.com", 587, "user", "pass"),
				)
			},
			expectedError: "email: config missing from adddress",
		},
		{
			name: "missing smtp host",
			setupPlugin: func() *EmailPlugin {
				return Plugin(
					WithFrom("test@example.com"),
					WithSMTP("", 587, "user", "pass"),
				)
			},
			expectedError: "email: config missing smtp host",
		},
		{
			name: "missing smtp port",
			setupPlugin: func() *EmailPlugin {
				return Plugin(
					WithFrom("test@example.com"),
					WithSMTP("smtp.example.com", 0, "user", "pass"),
				)
			},
			expectedError: "email: config missing smtp port",
		},
		{
			name: "missing smtp username",
			setupPlugin: func() *EmailPlugin {
				return Plugin(
					WithFrom("test@example.com"),
					WithSMTP("smtp.example.com", 587, "", "pass"),
				)
			},
			expectedError: "set both email.smtp.username and email.smtp.password, or neither",
		},
		{
			name: "missing smtp password",
			setupPlugin: func() *EmailPlugin {
				return Plugin(
					WithFrom("test@example.com"),
					WithSMTP("smtp.example.com", 587, "user", ""),
				)
			},
			expectedError: "set both email.smtp.username and email.smtp.password, or neither",
		},
		{
			name: "successful initialization",
			setupPlugin: func() *EmailPlugin {
				return Plugin(
					WithFrom("test@example.com"),
					WithSMTP("smtp.example.com", 587, "user", "pass"),
				)
			},
			expectedError: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := tt.setupPlugin()
			err := p.Init(ctx, registry)

			if tt.expectedError != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.expectedError)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestWithSMTP(t *testing.T) {
	host := "smtp.example.com"
	port := 587
	username := "testuser"
	password := "testpass"

	p := Plugin(WithSMTP(host, port, username, password))

	assert.Equal(t, host, p.smtpHost)
	assert.Equal(t, port, p.smtpPort)
	assert.Equal(t, username, p.smtpUsername)
	assert.Equal(t, password, p.smtpPassword)
}

func TestWithFrom(t *testing.T) {
	from := "custom@example.com"
	p := Plugin(WithFrom(from))
	assert.Equal(t, from, p.from)
}

func TestWithSender(t *testing.T) {
	mockSender := &mockSender{}
	p := Plugin(WithSender(mockSender))
	assert.Equal(t, mockSender, p.sender)
}

func TestEmailPlugin_Send(t *testing.T) {
	ctx := logging.EnsureLogger(t.Context())
	newPlugin := func(s *mockSender) *EmailPlugin {
		return Plugin(
			WithFrom("default@example.com"),
			WithSMTP("smtp.example.com", 587, "user", "pass"),
			WithSender(s),
		)
	}
	newMessage := func() *Message {
		return &Message{
			To:      []string{"recipient@example.com"},
			Subject: "Test Subject",
			Text:    "Test body",
		}
	}

	t.Run("successful send with custom sender", func(t *testing.T) {
		s := &mockSender{}
		require.NoError(t, newPlugin(s).Send(ctx, newMessage()))
		assert.True(t, s.called)
		assert.Equal(t, 1, s.callCount)
		assert.NotNil(t, s.lastMessage)
	})

	t.Run("sets default from address when not provided", func(t *testing.T) {
		s := &mockSender{}
		msg := newMessage()
		require.NoError(t, newPlugin(s).Send(ctx, msg))
		assert.Equal(t, "default@example.com", s.lastMessage.From)
		assert.Empty(t, msg.From, "the caller's message is not modified")
	})

	t.Run("preserves custom from address when provided", func(t *testing.T) {
		s := &mockSender{}
		msg := newMessage()
		msg.From = "custom@example.com"
		require.NoError(t, newPlugin(s).Send(ctx, msg))
		assert.Equal(t, "custom@example.com", s.lastMessage.From)
	})

	t.Run("handles sender error", func(t *testing.T) {
		s := &mockSender{err: assert.AnError}
		require.Error(t, newPlugin(s).Send(ctx, newMessage()))
		assert.True(t, s.called)
	})

	t.Run("invalid messages never reach the sender", func(t *testing.T) {
		invalid := map[string]*Message{
			"nil":              nil,
			"no recipients":    {Subject: "s", Text: "b"},
			"no body":          {To: []string{"a@example.com"}, Subject: "s"},
			"bad address":      {To: []string{"not an address"}, Subject: "s", Text: "b"},
			"injected subject": {To: []string{"a@example.com"}, Subject: "s\r\nBcc: x@example.com", Text: "b"},
		}
		for name, msg := range invalid {
			t.Run(name, func(t *testing.T) {
				s := &mockSender{}
				err := newPlugin(s).Send(ctx, msg)
				require.Error(t, err)
				assert.Equal(t, codes.InvalidArgument, errors.Code(err))
				assert.False(t, s.called)
			})
		}
	})
}

func TestEmailPlugin_Send_WithDefaultSender(t *testing.T) {
	// With no custom sender the plugin sends over SMTP. Nothing listens on
	// the port, so the send fails without panicking.
	ctx := logging.EnsureLogger(t.Context())

	p := Plugin(
		WithFrom("test@example.com"),
		WithSMTP("127.0.0.1", 1, "user", "pass"),
		WithRequireTLS(true),
		WithTLSMode(TLSModeAuto),
	)
	assert.Nil(t, p.sender, "sender should be nil before Send")

	err := p.Send(ctx, &Message{To: []string{"recipient@example.com"}, Subject: "Test", Text: "Body"})
	assert.Error(t, err, "should error when nothing is listening")
}

func TestSenderInterface(t *testing.T) {
	var _ Sender = (*mockSender)(nil)
	var _ Sender = (*smtpSender)(nil)
}

func TestTLSModeSelection(t *testing.T) {
	tests := []struct {
		mode     TLSMode
		port     int
		implicit bool
		wantErr  bool
	}{
		{mode: "", port: 465, implicit: true},
		{mode: "", port: 587, implicit: false},
		{mode: "", port: 25, implicit: false},
		{mode: TLSModeAuto, port: 465, implicit: true},
		{mode: TLSModeAuto, port: 2525, implicit: false},
		{mode: TLSModeSTARTTLS, port: 465, implicit: false},
		{mode: TLSModeImplicit, port: 2465, implicit: true},
		{mode: "none", port: 587, wantErr: true},
		{mode: "ssl", port: 587, wantErr: true},
	}
	for _, tt := range tests {
		p := Plugin(
			WithFrom("test@example.com"),
			WithSMTP("smtp.example.com", tt.port, "user", "pass"),
			WithRequireTLS(true),
			WithTLSMode(tt.mode),
		)
		implicit, err := p.implicitTLS()
		initErr := p.Init(t.Context(), &prefab.Registry{})
		if tt.wantErr {
			require.Error(t, err)
			require.Error(t, initErr, "an unknown mode fails at startup")
			assert.Contains(t, initErr.Error(), "email.smtp.tlsMode")
			continue
		}
		require.NoError(t, err)
		require.NoError(t, initErr)
		assert.Equal(t, tt.implicit, implicit, "mode=%q port=%d", tt.mode, tt.port)
	}
}

// setConfig sets a key on the global config for the duration of a test.
func setConfig(t *testing.T, key string, value any) {
	t.Helper()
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

func TestRequireTLSConfig(t *testing.T) {
	base := []EmailOption{
		WithFrom("test@example.com"),
		WithSMTP("smtp.example.com", 587, "user", "pass"),
	}

	t.Run("defaults to true when unset", func(t *testing.T) {
		assert.True(t, Plugin(base...).requireTLS)
	})

	for _, v := range []any{false, "false", "0", " False "} {
		t.Run("explicit false", func(t *testing.T) {
			setConfig(t, "email.smtp.requireTLS", v)
			p := Plugin(base...)
			require.NoError(t, p.configError())
			assert.False(t, p.requireTLS)
		})
	}

	for _, v := range []any{true, "true", "1"} {
		t.Run("explicit true", func(t *testing.T) {
			setConfig(t, "email.smtp.requireTLS", v)
			p := Plugin(base...)
			require.NoError(t, p.configError())
			assert.True(t, p.requireTLS)
		})
	}

	// koanf reads an unparsable bool as false. That must not disable TLS.
	for _, v := range []any{"nope", "", "flase", 0, []string{"false"}} {
		t.Run("unparsable value fails closed", func(t *testing.T) {
			setConfig(t, "email.smtp.requireTLS", v)
			p := Plugin(base...)
			assert.True(t, p.requireTLS)
			err := p.Init(t.Context(), &prefab.Registry{})
			require.Error(t, err)
			assert.Contains(t, err.Error(), "email.smtp.requireTLS")

			err = p.Send(logging.EnsureLogger(t.Context()), &Message{To: []string{"a@example.com"}, Text: "b"})
			require.Error(t, err)
			assert.Contains(t, err.Error(), "email.smtp.requireTLS")
		})
	}

	t.Run("environment spelling", func(t *testing.T) {
		assert.Equal(t, requireTLSEnvKey, config.TransformEnv("PF__EMAIL__SMTP__REQUIRE_TLS"))
		assert.Equal(t, "email.smtp.tlsMode", config.TransformEnv("PF__EMAIL__SMTP__TLS_MODE"))
		setConfig(t, requireTLSEnvKey, "false")
		assert.False(t, Plugin(base...).requireTLS)
	})

	t.Run("both spellings that agree", func(t *testing.T) {
		setConfig(t, requireTLSKey, false)
		setConfig(t, requireTLSEnvKey, "false")
		p := Plugin(base...)
		require.NoError(t, p.configError())
		assert.False(t, p.requireTLS)

		setConfig(t, requireTLSKey, "true")
		setConfig(t, requireTLSEnvKey, true)
		p = Plugin(base...)
		require.NoError(t, p.configError())
		assert.True(t, p.requireTLS)
	})

	// Neither spelling silently wins: before, the alias did, so a file that
	// said true was overridden by a stray requireTls: false.
	for _, tc := range []struct{ file, env any }{{false, "true"}, {true, "false"}} {
		t.Run("both spellings that disagree fail closed", func(t *testing.T) {
			setConfig(t, requireTLSKey, tc.file)
			setConfig(t, requireTLSEnvKey, tc.env)
			p := Plugin(base...)
			assert.True(t, p.requireTLS)
			err := p.Init(t.Context(), &prefab.Registry{})
			require.Error(t, err)
			assert.Contains(t, err.Error(), requireTLSKey)
			assert.Contains(t, err.Error(), requireTLSEnvKey)
			assert.Contains(t, err.Error(), "PF__EMAIL__SMTP__REQUIRE_TLS")

			err = p.Send(logging.EnsureLogger(t.Context()), &Message{To: []string{"a@example.com"}, Text: "b"})
			require.Error(t, err)
			assert.Contains(t, err.Error(), requireTLSEnvKey)
		})
	}

	t.Run("unparsable environment value fails closed", func(t *testing.T) {
		setConfig(t, requireTLSKey, false)
		setConfig(t, requireTLSEnvKey, "maybe")
		p := Plugin(base...)
		assert.True(t, p.requireTLS)
		require.Error(t, p.Init(t.Context(), &prefab.Registry{}))
	})

	t.Run("tlsMode is read from config", func(t *testing.T) {
		setConfig(t, "email.smtp.tlsMode", " Implicit ")
		p := Plugin(base...)
		assert.Equal(t, TLSModeImplicit, p.tlsMode)
	})
}

// Credentials are optional as a pair whether or not TLS is required, so that
// a TLS relay that authorizes by network address can be used.
func TestInit_CredentialsOptionalAsAPair(t *testing.T) {
	ctx := t.Context()
	reg := &prefab.Registry{}
	plugin := func(require bool, user, pass string) *EmailPlugin {
		return Plugin(
			WithFrom("test@example.com"),
			WithSMTP("smtp-relay.example.com", 587, user, pass),
			WithRequireTLS(require),
			WithTLSMode(TLSModeAuto),
		)
	}
	for _, requireTLS := range []bool{true, false} {
		require.NoError(t, plugin(requireTLS, "", "").Init(ctx, reg))
		require.NoError(t, plugin(requireTLS, "u", "p").Init(ctx, reg))
		for _, p := range []*EmailPlugin{plugin(requireTLS, "u", ""), plugin(requireTLS, "", "p")} {
			err := p.Init(ctx, reg)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "email.smtp.username")
			// Send enforces the same rule without Init.
			err = p.Send(logging.EnsureLogger(ctx), &Message{To: []string{"a@example.com"}, Text: "b"})
			require.Error(t, err)
			assert.Contains(t, err.Error(), "email.smtp.username")
		}
	}
}

func TestInit_RejectsInvalidFromAddress(t *testing.T) {
	for _, from := range []string{"not-an-address", "a@example.com\r\nBcc: x@example.com", "a@example.com, b@example.com"} {
		p := Plugin(WithFrom(from), WithSMTP("smtp.example.com", 587, "user", "pass"), WithRequireTLS(true), WithTLSMode(TLSModeAuto))
		err := p.Init(t.Context(), &prefab.Registry{})
		require.Error(t, err, from)
		assert.Contains(t, err.Error(), "email.from")
	}
}

func TestParseAddress(t *testing.T) {
	addr, name, err := ParseAddress("Jane Doe <jane@example.com>")
	require.NoError(t, err)
	assert.Equal(t, "jane@example.com", addr)
	assert.Equal(t, "Jane Doe", name)

	addr, name, err = ParseAddress("jane@example.com")
	require.NoError(t, err)
	assert.Equal(t, "jane@example.com", addr)
	assert.Empty(t, name)

	for _, bad := range []string{
		"", "jane", "jane@", "a@example.com, b@example.com", "a@example.com\nb@example.com",
		"a@example.com\r\n <b@example.com>", "a@example.com\x00",
		"a@example.com\u2028", "a@example.com\u0085",
	} {
		_, _, err := ParseAddress(bad)
		require.Error(t, err, "%q", bad)
		assert.Equal(t, codes.InvalidArgument, errors.Code(err))
	}
}
