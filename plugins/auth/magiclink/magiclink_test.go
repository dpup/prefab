package magiclink

import (
	"bytes"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dpup/prefab"
	"github.com/dpup/prefab/internal/keyring"
	"github.com/dpup/prefab/internal/logtest"
	"github.com/dpup/prefab/logging"
	"github.com/dpup/prefab/plugins/auth"
	"github.com/dpup/prefab/plugins/email"
	"github.com/dpup/prefab/plugins/templates"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestPlugin(t *testing.T) {
	signingKey := []byte("test-signing-key")
	expiration := 15 * time.Minute

	tests := []struct {
		name string
		opts []MagicLinkOption
	}{
		{
			name: "default configuration loads from config",
			opts: nil,
		},
		{
			name: "with signing key override",
			opts: []MagicLinkOption{
				WithSigningKey(signingKey),
			},
		},
		{
			name: "with expiration override",
			opts: []MagicLinkOption{
				WithExpiration(expiration),
			},
		},
		{
			name: "with all options",
			opts: []MagicLinkOption{
				WithSigningKey(signingKey),
				WithExpiration(expiration),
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

func TestMagicLinkPlugin_Name(t *testing.T) {
	p := Plugin()
	assert.Equal(t, PluginName, p.Name())
}

func TestMagicLinkPlugin_Deps(t *testing.T) {
	p := Plugin()
	deps := p.Deps()
	assert.Len(t, deps, 3)
	assert.Contains(t, deps, auth.PluginName)
	assert.Contains(t, deps, email.PluginName)
	assert.Contains(t, deps, templates.PluginName)
}

func TestMagicLinkPlugin_Init(t *testing.T) {
	ctx := t.Context()

	tests := []struct {
		name          string
		setupPlugin   func() *MagicLinkPlugin
		expectedError string
	}{
		{
			name: "blank signing key",
			setupPlugin: func() *MagicLinkPlugin {
				return Plugin(WithSigningKey(nil), WithExpiration(15*time.Minute))
			},
			expectedError: "the magic-link signing key is blank",
		},
		{
			name: "missing expiration",
			setupPlugin: func() *MagicLinkPlugin {
				return Plugin(WithSigningKey(testStrongKey), WithExpiration(0))
			},
			expectedError: "magiclink: config missing token expiration",
		},
		{
			name: "successful initialization",
			setupPlugin: func() *MagicLinkPlugin {
				return Plugin(
					WithSigningKey(testStrongKey),
					WithExpiration(15*time.Minute),
				)
			},
			expectedError: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			authPlugin := auth.Plugin()
			emailPlugin := email.Plugin()
			templatePlugin := templates.Plugin()

			registry := &prefab.Registry{}
			registry.Register(authPlugin)
			registry.Register(emailPlugin)
			registry.Register(templatePlugin)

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

func TestMagicLinkPlugin_handleLogin(t *testing.T) {
	ctx := t.Context()
	signingKey := []byte("test-signing-key")

	tests := []struct {
		name          string
		req           *auth.LoginRequest
		expectedError bool
		expectedCode  codes.Code
		validateResp  func(*testing.T, *auth.LoginResponse)
	}{
		{
			name: "wrong provider",
			req: &auth.LoginRequest{
				Provider: "wrong-provider",
			},
			expectedError: true,
			expectedCode:  codes.InvalidArgument,
		},
		{
			name: "missing credentials",
			req: &auth.LoginRequest{
				Provider: ProviderName,
				Creds:    map[string]string{},
			},
			expectedError: true,
			expectedCode:  codes.InvalidArgument,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := withOptionKeys(Plugin(
				WithSigningKey(signingKey),
				WithExpiration(15*time.Minute),
			))

			resp, err := p.handleLogin(ctx, tt.req)

			if tt.expectedError {
				require.Error(t, err)
				if tt.expectedCode != 0 {
					st, ok := status.FromError(err)
					require.True(t, ok, "error should be a gRPC status error")
					assert.Equal(t, tt.expectedCode, st.Code())
				}
			} else {
				require.NoError(t, err)
				require.NotNil(t, resp)
				if tt.validateResp != nil {
					tt.validateResp(t, resp)
				}
			}
		})
	}
}

// Note: handleEmail requires email and templates plugins which are hard to mock
// without changing production code. For now, we test generateToken and parseToken
// instead, which cover the core token logic.

func TestMagicLinkPlugin_generateToken(t *testing.T) {
	signingKey := []byte("test-signing-key")
	expiration := 15 * time.Minute

	p := withOptionKeys(Plugin(
		WithSigningKey(signingKey),
		WithExpiration(expiration),
	))

	email := "test@example.com"
	tokenString, err := p.generateToken(email)
	require.NoError(t, err)
	assert.NotEmpty(t, tokenString)

	// Parse and validate the token
	token, err := jwt.ParseWithClaims(
		tokenString,
		&Claims{},
		func(token *jwt.Token) (interface{}, error) {
			return signingKey, nil
		},
	)
	require.NoError(t, err)
	assert.True(t, token.Valid)

	claims, ok := token.Claims.(*Claims)
	require.True(t, ok)
	assert.Equal(t, email, claims.Email)
	assert.Equal(t, jwtIssuer, claims.Issuer)
	assert.Contains(t, claims.Audience, jwtAudience)
	assert.NotEmpty(t, claims.ID)
}

func TestMagicLinkPlugin_parseToken(t *testing.T) {
	signingKey := []byte("test-signing-key")
	expiration := 15 * time.Minute

	p := withOptionKeys(Plugin(
		WithSigningKey(signingKey),
		WithExpiration(expiration),
	))

	tests := []struct {
		name          string
		setupToken    func() string
		expectedError bool
		validateID    func(*testing.T, auth.Identity)
	}{
		{
			name: "valid token",
			setupToken: func() string {
				token, _ := p.generateToken("test@example.com")
				return token
			},
			expectedError: false,
			validateID: func(t *testing.T, id auth.Identity) {
				assert.Equal(t, "test@example.com", id.Email)
				assert.Equal(t, "test@example.com", id.Subject)
				assert.Equal(t, ProviderName, id.Provider)
				assert.True(t, id.EmailVerified)
				assert.NotEmpty(t, id.SessionID)
			},
		},
		{
			name: "expired token",
			setupToken: func() string {
				claims := &Claims{
					RegisteredClaims: jwt.RegisteredClaims{
						Issuer:    jwtIssuer,
						Audience:  jwt.ClaimStrings{jwtAudience},
						ExpiresAt: jwt.NewNumericDate(time.Now().Add(-1 * time.Hour)),
						IssuedAt:  jwt.NewNumericDate(time.Now().Add(-2 * time.Hour)),
					},
					Email: "expired@example.com",
				}
				token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
				tokenString, _ := token.SignedString(signingKey)
				return tokenString
			},
			expectedError: true,
		},
		{
			name: "wrong signing key",
			setupToken: func() string {
				wrongKey := []byte("wrong-key")
				claims := &Claims{
					RegisteredClaims: jwt.RegisteredClaims{
						Issuer:    jwtIssuer,
						Audience:  jwt.ClaimStrings{jwtAudience},
						ExpiresAt: jwt.NewNumericDate(time.Now().Add(1 * time.Hour)),
						IssuedAt:  jwt.NewNumericDate(time.Now()),
					},
					Email: "test@example.com",
				}
				token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
				tokenString, _ := token.SignedString(wrongKey)
				return tokenString
			},
			expectedError: true,
		},
		{
			name: "invalid token format",
			setupToken: func() string {
				return "not-a-valid-jwt"
			},
			expectedError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tokenString := tt.setupToken()
			identity, err := p.parseToken(tokenString)

			if tt.expectedError {
				require.Error(t, err)
				st, ok := status.FromError(err)
				require.True(t, ok, "error should be a gRPC status error")
				assert.Equal(t, codes.InvalidArgument, st.Code())
			} else {
				require.NoError(t, err)
				if tt.validateID != nil {
					tt.validateID(t, identity)
				}
			}
		})
	}
}

func TestClaims(t *testing.T) {
	claims := &Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        "test-id",
			Issuer:    jwtIssuer,
			Audience:  jwt.ClaimStrings{jwtAudience},
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(1 * time.Hour)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
		},
		Email:       "test@example.com",
		IssueToken:  true,
		RedirectUri: "/dashboard",
	}

	assert.Equal(t, "test@example.com", claims.Email)
	assert.True(t, claims.IssueToken)
	assert.Equal(t, "/dashboard", claims.RedirectUri)
}

func TestWithSigningKey(t *testing.T) {
	signingKey := []byte("custom-signing-key")
	p := Plugin(WithSigningKey(signingKey))
	assert.Equal(t, signingKey, signingKeyOf(p))
}

func TestWithExpiration(t *testing.T) {
	expiration := 30 * time.Minute
	p := Plugin(WithExpiration(expiration))
	assert.Equal(t, expiration, p.tokenExpiration)
}

func TestHandleToken_TokenValidation(t *testing.T) {
	ctx := auth.WithBlockist(auth.WithSigningKeyForTest(t.Context()), auth.NewMemoryBlocklist())
	signingKey := []byte("test-signing-key")

	p := withOptionKeys(Plugin(
		WithSigningKey(signingKey),
		WithExpiration(15*time.Minute),
	))

	// Generate a valid token
	validToken, err := p.generateToken("test@example.com")
	require.NoError(t, err)

	tests := []struct {
		name          string
		token         string
		issueToken    bool
		redirectUri   string
		expectedError bool
		validateResp  func(*testing.T, *auth.LoginResponse)
	}{
		{
			name:          "valid token with issue",
			token:         validToken,
			issueToken:    true,
			redirectUri:   "",
			expectedError: false,
			validateResp: func(t *testing.T, resp *auth.LoginResponse) {
				assert.True(t, resp.Issued)
				assert.NotEmpty(t, resp.Token)
			},
		},
		{
			name:          "invalid token",
			token:         "invalid-token",
			issueToken:    true,
			redirectUri:   "",
			expectedError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp, err := p.handleToken(ctx, tt.token, tt.issueToken, tt.redirectUri)

			if tt.expectedError {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
				if tt.validateResp != nil {
					tt.validateResp(t, resp)
				}
			}
		})
	}
}

func TestMagicLinkURL(t *testing.T) {
	const address = "https://api.example.com"

	tests := []struct {
		name        string
		redirectUri string
		expected    string
	}{
		{
			name:        "empty redirect uses the confirmation page",
			redirectUri: "",
			expected:    "https://api.example.com/api/auth/magiclink/confirm?token=ABC123",
		},
		{
			name:        "local path is made absolute",
			redirectUri: "/dashboard",
			expected:    "https://api.example.com/dashboard?token=ABC123",
		},
		{
			name:        "existing query is preserved",
			redirectUri: "/dashboard?foo=bar",
			expected:    "https://api.example.com/dashboard?foo=bar&token=ABC123",
		},
		{
			name:        "token goes in the query, not the fragment",
			redirectUri: "/dashboard#section",
			expected:    "https://api.example.com/dashboard?token=ABC123#section",
		},
		{
			name:        "question mark inside a fragment is not a query",
			redirectUri: "/app#/route?x=1",
			expected:    "https://api.example.com/app?token=ABC123#/route?x=1",
		},
		{
			name:        "absolute target keeps its origin",
			redirectUri: "https://app.example.com/welcome?x=1",
			expected:    "https://app.example.com/welcome?token=ABC123&x=1",
		},
		{
			name:        "a token parameter supplied by the client is replaced",
			redirectUri: "/dashboard?token=attacker",
			expected:    "https://api.example.com/dashboard?token=ABC123",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := magicLinkURL(address, tt.redirectUri, "ABC123")
			require.NoError(t, err)
			assert.Equal(t, tt.expected, got)
		})
	}
}

func TestMagicLinkPlugin_parseToken_pinsHS256(t *testing.T) {
	signingKey := []byte("0123456789abcdef0123456789abcdef")
	p := withOptionKeys(Plugin(WithSigningKey(signingKey), WithExpiration(15*time.Minute)))

	original, err := p.generateToken("test@example.com")
	require.NoError(t, err)

	resign := func(method jwt.SigningMethod, key any) string {
		claims := &Claims{}
		_, _, err := jwt.NewParser().ParseUnverified(original, claims)
		require.NoError(t, err)
		return signLink(t, method, key, claims)
	}

	// Control: identical claims re-signed with HS256 are accepted.
	_, err = p.parseToken(resign(jwt.SigningMethodHS256, signingKey))
	require.NoError(t, err)

	tests := []struct {
		name   string
		method jwt.SigningMethod
		key    any
	}{
		{"HS384 with the correct key", jwt.SigningMethodHS384, signingKey},
		{"HS512 with the correct key", jwt.SigningMethodHS512, signingKey},
		{"none", jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := p.parseToken(resign(tt.method, tt.key))
			require.Error(t, err)
			require.ErrorIs(t, err, jwt.ErrTokenSignatureInvalid)
		})
	}
}

func TestMagicLinkPlugin_parseToken_requiresExpiration(t *testing.T) {
	signingKey := []byte("0123456789abcdef0123456789abcdef")
	p := withOptionKeys(Plugin(WithSigningKey(signingKey), WithExpiration(15*time.Minute)))

	original, err := p.generateToken("test@example.com")
	require.NoError(t, err)

	claims := &Claims{}
	_, _, err = jwt.NewParser().ParseUnverified(original, claims)
	require.NoError(t, err)

	// Control: the claims re-signed unchanged are accepted.
	same := signLink(t, jwt.SigningMethodHS256, signingKey, claims)
	_, err = p.parseToken(same)
	require.NoError(t, err)

	claims.ExpiresAt = nil
	noExp := signLink(t, jwt.SigningMethodHS256, signingKey, claims)

	_, err = p.parseToken(noExp)
	require.Error(t, err)
	require.ErrorIs(t, err, jwt.ErrTokenRequiredClaimMissing)
}

// signLink signs claims as a magic-link token (typ "magiclink+jwt").
func signLink(t *testing.T, method jwt.SigningMethod, key any, claims jwt.Claims) string {
	t.Helper()
	token := jwt.NewWithClaims(method, claims)
	token.Header["typ"] = jwtType
	out, err := token.SignedString(key)
	require.NoError(t, err)
	return out
}

// testStrongKey is a key that passes prefab.ValidateSigningKey.
var testStrongKey = []byte("9d4e1f7a3c8b2e6f5a0d9c4b7e1f3a8c2d6b5e0f9a4c7d1e")

// setConfigForTest sets (or, with a nil value, removes) a key in the global
// config and restores the previous state when the test ends.
func setConfigForTest(t *testing.T, key string, value any) {
	t.Helper()
	existed, orig := prefab.Config.Exists(key), prefab.Config.Get(key)
	t.Cleanup(func() {
		if existed {
			require.NoError(t, prefab.Config.Set(key, orig))
		} else {
			prefab.Config.Delete(key)
		}
	})
	if value == nil {
		prefab.Config.Delete(key)
		return
	}
	require.NoError(t, prefab.Config.Set(key, value))
}

// bareConfig removes the magic-link signing key and any ephemeral opt-in from
// the global config, so a test sees a bare process whatever ran before it.
func bareConfig(t *testing.T) {
	t.Helper()
	setConfigForTest(t, "auth.magiclink.signingKey", nil)
	setConfigForTest(t, "server.ephemeralSigningKeys", false)
}

func depsRegistry() *prefab.Registry {
	registry := &prefab.Registry{}
	registry.Register(auth.Plugin())
	registry.Register(email.Plugin())
	registry.Register(templates.Plugin())
	return registry
}

func captureLog(t *testing.T, fn func()) string {
	t.Helper()
	var buf bytes.Buffer
	orig := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(orig)
	fn()
	return buf.String()
}

func TestMagicLinkPlugin_Init_requiresSigningKey(t *testing.T) {
	bareConfig(t)

	p := Plugin(WithExpiration(15 * time.Minute))
	err := p.Init(t.Context(), depsRegistry())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "the magic-link signing key is not set")
	assert.Contains(t, err.Error(), "auth.magiclink.signingKey")
	assert.Contains(t, err.Error(), "PF__AUTH__MAGICLINK__SIGNING_KEY")
	assert.Contains(t, err.Error(), "magiclink.WithSigningKey")
	assert.Contains(t, err.Error(), "openssl rand -hex 32")
	assert.Contains(t, err.Error(), "prefab.WithEphemeralSigningKeys()")
}

func TestMagicLinkPlugin_Init_rejectsWeakSigningKey(t *testing.T) {
	weak := map[string]string{
		"empty":       "",
		"blank":       "  ",
		"short":       "helloworld",
		"31 bytes":    string(testStrongKey[:31]),
		"placeholder": "dev-only-magiclink-key-replace-with-32-random-bytes",
		"well-known":  strings.Repeat("changeme", 4),
		"filler":      strings.Repeat("k", prefab.MinSigningKeyBytes),
	}
	for _, ephemeral := range []bool{false, true} {
		for name, key := range weak {
			t.Run(name, func(t *testing.T) {
				bareConfig(t)
				ctx := t.Context()
				if ephemeral {
					ctx = prefab.ContextWithEphemeralSigningKeys(ctx)
				}

				p := Plugin(WithSigningKey([]byte(key)), WithExpiration(15*time.Minute))
				err := p.Init(ctx, depsRegistry())
				require.Error(t, err)
				assert.Contains(t, err.Error(), "the magic-link signing key")
				if len(key) > 4 && strings.TrimSpace(key) != "" {
					assert.NotContains(t, err.Error(), key)
				}

				// From config, where an empty value means "set but empty".
				setConfigForTest(t, "auth.magiclink.signingKey", key)
				p = Plugin(WithExpiration(15 * time.Minute))
				require.Error(t, p.Init(ctx, depsRegistry()))
			})
		}
	}
}

func TestMagicLinkPlugin_Init_signingKeySources(t *testing.T) {
	bareConfig(t)

	t.Run("option", func(t *testing.T) {
		p := Plugin(WithSigningKey(testStrongKey), WithExpiration(15*time.Minute))
		out := captureLog(t, func() { require.NoError(t, p.Init(t.Context(), depsRegistry())) })
		assert.Equal(t, testStrongKey, signingKeyOf(p))
		assert.NotContains(t, out, "randomly generated")
	})

	t.Run("config", func(t *testing.T) {
		setConfigForTest(t, "auth.magiclink.signingKey", string(testStrongKey))
		p := Plugin(WithExpiration(15 * time.Minute))
		require.NoError(t, p.Init(t.Context(), depsRegistry()))
		assert.Equal(t, testStrongKey, signingKeyOf(p))
	})

	t.Run("ephemeral", func(t *testing.T) {
		ctx := prefab.ContextWithEphemeralSigningKeys(t.Context())
		a := Plugin(WithExpiration(15 * time.Minute))
		b := Plugin(WithExpiration(15 * time.Minute))
		rec := logtest.New()
		require.NoError(t, a.Init(logging.With(ctx, rec.Logger()), depsRegistry()))
		require.NoError(t, b.Init(ctx, depsRegistry()))
		warnings := rec.Level("warn")
		require.Len(t, warnings, 1, "one warning per key, through the structured logger: %s", rec.String())
		assert.Contains(t, warnings[0], "randomly generated magic-link signing key")
		assert.Contains(t, warnings[0], "will not survive a restart")
		assert.Contains(t, warnings[0], "configKey=auth.magiclink.signingKey")
		assert.Len(t, signingKeyOf(a), prefab.MinSigningKeyBytes)
		assert.NotEqual(t, signingKeyOf(a), signingKeyOf(b))

		// A link from one instance is not accepted by another.
		token, err := a.generateToken("user@example.com")
		require.NoError(t, err)
		_, err = a.parseToken(token)
		require.NoError(t, err)
		_, err = b.parseToken(token)
		require.Error(t, err)
	})

	t.Run("ephemeral does not replace a configured key", func(t *testing.T) {
		ctx := prefab.ContextWithEphemeralSigningKeys(t.Context())
		p := Plugin(WithSigningKey(testStrongKey), WithExpiration(15*time.Minute))
		require.NoError(t, p.Init(ctx, depsRegistry()))
		assert.Equal(t, testStrongKey, signingKeyOf(p))
	})
}

// The signing key and the ephemeral opt-in are both read when the plugin is
// initialized, so a key in configuration that is loaded after Plugin() is
// used, and is not passed over in favour of a random one.
func TestMagicLinkPlugin_Init_configLoadedAfterPlugin(t *testing.T) {
	initLate := func(t *testing.T, yaml string, opts ...MagicLinkOption) (*MagicLinkPlugin, *logtest.Recorder, error) {
		t.Helper()
		bareConfig(t) // Also restores both keys when the test ends.
		p := Plugin(append([]MagicLinkOption{WithExpiration(15 * time.Minute)}, opts...)...)
		path := filepath.Join(t.TempDir(), "late.yaml")
		require.NoError(t, os.WriteFile(path, []byte(yaml), 0o600))
		prefab.LoadConfigFile(path)
		rec := logtest.New()
		err := p.Init(logging.With(t.Context(), rec.Logger()), depsRegistry())
		return p, rec, err
	}
	lateKey := "0a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f6071"

	t.Run("key and opt-in in a late file: the key is used", func(t *testing.T) {
		p, rec, err := initLate(t, "auth:\n  magiclink:\n    signingKey: "+lateKey+"\nserver:\n  ephemeralSigningKeys: true\n")
		require.NoError(t, err)
		assert.Equal(t, []byte(lateKey), signingKeyOf(p))
		assert.NotContains(t, rec.String(), "randomly generated")
	})

	t.Run("weak key in a late file is refused, opt-in or not", func(t *testing.T) {
		for _, key := range []string{`""`, "helloworld", "dev-only-magiclink-key-replace-with-32-random-bytes"} {
			_, _, err := initLate(t, "auth:\n  magiclink:\n    signingKey: "+key+"\nserver:\n  ephemeralSigningKeys: true\n")
			require.Error(t, err, key)
			assert.Contains(t, err.Error(), "the magic-link signing key", key)
		}
	})

	t.Run("the option still wins over a late file", func(t *testing.T) {
		p, _, err := initLate(t, "auth:\n  magiclink:\n    signingKey: "+lateKey+"\n", WithSigningKey(testStrongKey))
		require.NoError(t, err)
		assert.Equal(t, testStrongKey, signingKeyOf(p))

		_, _, err = initLate(t, "auth:\n  magiclink:\n    signingKey: "+lateKey+"\n", WithSigningKey(nil))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "is blank")
	})
}

// The ephemeral opt-in is refused when the server is not addressed on loopback.
func TestMagicLinkPlugin_Init_ephemeralRefusedOffLoopback(t *testing.T) {
	bareConfig(t)
	setConfigForTest(t, "address", "https://app.example.com")

	p := Plugin(WithExpiration(15 * time.Minute))
	err := p.Init(prefab.ContextWithEphemeralSigningKeys(t.Context()), depsRegistry())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not a loopback address")
	assert.Contains(t, err.Error(), "auth.magiclink.signingKey")
	assert.Empty(t, signingKeyOf(p))
}

// signingKeyOf returns the key p signs links with: the first key of the
// ring that Init built, or before Init the first key passed as an option.
func signingKeyOf(p *MagicLinkPlugin) []byte {
	if p.ring != nil {
		return p.ring.SigningKey()
	}
	if len(p.signingKeys) > 0 {
		return p.signingKeys[0]
	}
	return nil
}

// withOptionKeys makes a plugin that has not been through Init sign and
// verify with the keys passed as options, for tests that call the token
// functions directly. Init replaces the ring with the validated keys.
func withOptionKeys(p *MagicLinkPlugin) *MagicLinkPlugin {
	if ring, err := keyring.New(p.signingKeys...); err == nil {
		p.ring = ring
	}
	return p
}
