package auth

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dpup/prefab"
	"github.com/dpup/prefab/internal/logtest"
	"github.com/dpup/prefab/logging"
	"github.com/dpup/prefab/serverutil"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testStrongKey is a key that passes prefab.ValidateSigningKey.
const testStrongKey = "f3b1c9a47e2d4f60851a9c3e7b2d6f04c8e1a5937d2b4f6e"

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

// bareConfig removes the signing key from the global config and turns off the
// ephemeral opt-in that TestMain sets for the package.
func bareConfig(t *testing.T) {
	t.Helper()
	setConfigForTest(t, "auth.signingKey", nil)
	setConfigForTest(t, "server.ephemeralSigningKeys", false)
}

func initCtx(t *testing.T) context.Context {
	t.Helper()
	return logging.With(t.Context(), logging.NewDevLogger())
}

// requestCtx is what a handler sees: the plugin's request config applied on
// top of the server address.
func requestCtx(t *testing.T, p *AuthPlugin) context.Context {
	t.Helper()
	ctx := serverutil.WithAddress(initCtx(t), "http://localhost:8000")
	ctx = p.injectSigningKey(ctx)
	ctx = p.injectBlocklist(ctx)
	return WithIdentityExtractors(ctx, identityFromAuthHeader, identityFromCookie)
}

var someIdentity = Identity{Subject: "1", Provider: "test", SessionID: "s1", AuthTime: time.Now()}

func TestAuthPluginInit_requiresSigningKey(t *testing.T) {
	bareConfig(t)

	p := Plugin(WithExpiration(time.Hour))
	err := p.Init(initCtx(t), &prefab.Registry{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "the identity token signing key is not set")
	assert.Contains(t, err.Error(), "auth.signingKey")
	assert.Contains(t, err.Error(), "PF__AUTH__SIGNING_KEY")
	assert.Contains(t, err.Error(), "auth.WithSigningKey")
	assert.Contains(t, err.Error(), "openssl rand -hex 32")
	assert.Contains(t, err.Error(), "prefab.WithEphemeralSigningKeys()")

	// A failed Init leaves the plugin without a key: nothing can be signed or
	// verified, with any key.
	ctx := requestCtx(t, p)
	_, err = IdentityToken(ctx, someIdentity)
	require.ErrorIs(t, err, ErrNoSigningKey)
}

func TestAuthPluginInit_rejectsWeakSigningKey(t *testing.T) {
	weak := map[string]string{
		"empty":       "",
		"blank":       " \t",
		"short":       "helloworld",
		"31 bytes":    testStrongKey[:31],
		"placeholder": "dev-only-auth-key-replace-with-32-random-bytes",
		"well-known":  strings.Repeat("secret", 8),
		"filler":      strings.Repeat("k", 32),
	}
	for _, ephemeral := range []bool{false, true} {
		for name, key := range weak {
			t.Run(name, func(t *testing.T) {
				bareConfig(t)
				ctx := initCtx(t)
				if ephemeral {
					ctx = prefab.ContextWithEphemeralSigningKeys(ctx)
				}

				// From the option.
				p := Plugin(WithSigningKey(key), WithExpiration(time.Hour))
				err := p.Init(ctx, &prefab.Registry{})
				require.Error(t, err)
				assert.Contains(t, err.Error(), "the identity token signing key")
				assert.Contains(t, err.Error(), "auth.signingKey")
				if len(key) > 4 && strings.TrimSpace(key) != "" {
					assert.NotContains(t, err.Error(), key)
				}
				_, err = IdentityToken(requestCtx(t, p), someIdentity)
				require.ErrorIs(t, err, ErrNoSigningKey)

				// From config, where an empty value means "set but empty".
				setConfigForTest(t, "auth.signingKey", key)
				p = Plugin(WithExpiration(time.Hour))
				require.Error(t, p.Init(ctx, &prefab.Registry{}))

				// A weak option overrides a good configured key and fails; it is
				// not ignored in favor of the configured one.
				setConfigForTest(t, "auth.signingKey", testStrongKey)
				p = Plugin(WithSigningKey(key), WithExpiration(time.Hour))
				require.Error(t, p.Init(ctx, &prefab.Registry{}))
			})
		}
	}
}

func TestAuthPluginInit_acceptsStrongSigningKey(t *testing.T) {
	bareConfig(t)

	t.Run("option", func(t *testing.T) {
		p := Plugin(WithSigningKey(testStrongKey), WithExpiration(time.Hour))
		out := captureLog(t, func() { require.NoError(t, p.Init(initCtx(t), &prefab.Registry{})) })
		assert.NotContains(t, out, "randomly generated")

		key, err := SigningKeyFromContext(requestCtx(t, p))
		require.NoError(t, err)
		assert.Equal(t, []byte(testStrongKey), key)
	})

	t.Run("config", func(t *testing.T) {
		setConfigForTest(t, "auth.signingKey", testStrongKey)
		p := Plugin(WithExpiration(time.Hour))
		require.NoError(t, p.Init(initCtx(t), &prefab.Registry{}))

		key, err := SigningKeyFromContext(requestCtx(t, p))
		require.NoError(t, err)
		assert.Equal(t, []byte(testStrongKey), key)
	})

	// With ephemeral keys enabled a configured key is still the one used.
	t.Run("ephemeral does not replace a configured key", func(t *testing.T) {
		p := Plugin(WithSigningKey(testStrongKey), WithExpiration(time.Hour))
		ctx := prefab.ContextWithEphemeralSigningKeys(initCtx(t))
		require.NoError(t, p.Init(ctx, &prefab.Registry{}))
		key, err := SigningKeyFromContext(requestCtx(t, p))
		require.NoError(t, err)
		assert.Equal(t, []byte(testStrongKey), key)
	})
}

func TestAuthPluginInit_ephemeralSigningKey(t *testing.T) {
	bareConfig(t)

	newPlugin := func(ctx context.Context) *AuthPlugin {
		p := Plugin(WithExpiration(time.Hour))
		rec := logtest.New()
		require.NoError(t, p.Init(logging.With(ctx, rec.Logger()), &prefab.Registry{}))
		var found []string
		for _, w := range rec.Level("warn") {
			if strings.Contains(w, "randomly generated") {
				found = append(found, w)
			}
		}
		require.Len(t, found, 1, "one warning per key, through the structured logger: %s", rec.String())
		assert.Contains(t, found[0], "randomly generated identity token signing key")
		assert.Contains(t, found[0], "will not survive a restart")
		assert.Contains(t, found[0], "configKey=auth.signingKey")
		return p
	}

	a := newPlugin(prefab.ContextWithEphemeralSigningKeys(initCtx(t)))
	b := newPlugin(prefab.ContextWithEphemeralSigningKeys(initCtx(t)))

	keyA, err := SigningKeyFromContext(requestCtx(t, a))
	require.NoError(t, err)
	keyB, err := SigningKeyFromContext(requestCtx(t, b))
	require.NoError(t, err)
	assert.Len(t, keyA, prefab.MinSigningKeyBytes)
	assert.NotEqual(t, keyA, keyB, "ephemeral keys are per plugin instance, never shared or fixed")

	// Tokens from one instance do not verify on another.
	token, err := IdentityToken(requestCtx(t, a), someIdentity)
	require.NoError(t, err)
	_, err = ParseIdentityToken(requestCtx(t, a), token)
	require.NoError(t, err)
	_, err = ParseIdentityToken(requestCtx(t, b), token)
	require.Error(t, err)

	// The config key is the same switch.
	setConfigForTest(t, "server.ephemeralSigningKeys", true)
	newPlugin(initCtx(t))
}

// An application may construct the plugin first and load its configuration
// afterwards. The signing key and the ephemeral opt-in are both read when the
// plugin is initialized, so a real key in a file loaded late is used; it is
// not passed over in favour of a random one because the opt-in arrived with it.
func TestAuthPluginInit_configLoadedAfterPlugin(t *testing.T) {
	writeConfig := func(t *testing.T, yaml string) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "late.yaml")
		require.NoError(t, os.WriteFile(path, []byte(yaml), 0o600))
		return path
	}
	initLate := func(t *testing.T, yaml string, opts ...AuthOption) (*AuthPlugin, *logtest.Recorder, error) {
		t.Helper()
		bareConfig(t) // Also restores both keys when the test ends.
		p := Plugin(append([]AuthOption{WithExpiration(time.Hour)}, opts...)...)
		prefab.LoadConfigFile(writeConfig(t, yaml))
		rec := logtest.New()
		err := p.Init(logging.With(t.Context(), rec.Logger()), &prefab.Registry{})
		return p, rec, err
	}

	t.Run("key and opt-in in a late file: the key is used", func(t *testing.T) {
		p, rec, err := initLate(t, "auth:\n  signingKey: "+testStrongKey+"\nserver:\n  ephemeralSigningKeys: true\n")
		require.NoError(t, err)
		key, err := SigningKeyFromContext(requestCtx(t, p))
		require.NoError(t, err)
		assert.Equal(t, []byte(testStrongKey), key)
		assert.NotContains(t, rec.String(), "randomly generated")
	})

	t.Run("key in a late file, no opt-in", func(t *testing.T) {
		p, _, err := initLate(t, "auth:\n  signingKey: "+testStrongKey+"\n")
		require.NoError(t, err)
		key, err := SigningKeyFromContext(requestCtx(t, p))
		require.NoError(t, err)
		assert.Equal(t, []byte(testStrongKey), key)
	})

	t.Run("weak key in a late file is refused, opt-in or not", func(t *testing.T) {
		for _, key := range []string{`""`, "helloworld", "dev-only-auth-key-replace-with-32-random-bytes"} {
			_, _, err := initLate(t, "auth:\n  signingKey: "+key+"\nserver:\n  ephemeralSigningKeys: true\n")
			require.Error(t, err, key)
			assert.Contains(t, err.Error(), "the identity token signing key", key)
		}
	})

	t.Run("the option still wins over a late file", func(t *testing.T) {
		other := "0a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f6071"
		p, _, err := initLate(t, "auth:\n  signingKey: "+other+"\n", WithSigningKey(testStrongKey))
		require.NoError(t, err)
		key, err := SigningKeyFromContext(requestCtx(t, p))
		require.NoError(t, err)
		assert.Equal(t, []byte(testStrongKey), key)

		// Including a blank option: it is an error, not a fall-through to config.
		_, _, err = initLate(t, "auth:\n  signingKey: "+other+"\n", WithSigningKey(""))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "is blank")
	})

	t.Run("only the opt-in in a late file: a random key, with a warning", func(t *testing.T) {
		p, rec, err := initLate(t, "server:\n  ephemeralSigningKeys: true\n")
		require.NoError(t, err)
		key, err := SigningKeyFromContext(requestCtx(t, p))
		require.NoError(t, err)
		assert.Len(t, key, prefab.MinSigningKeyBytes)
		assert.Contains(t, rec.String(), "randomly generated identity token signing key")
	})
}

// The ephemeral opt-in is refused when the server is not addressed on
// loopback, so the plugin does not initialize on a random key in a deployment.
func TestAuthPluginInit_ephemeralRefusedOffLoopback(t *testing.T) {
	bareConfig(t)
	setConfigForTest(t, "address", "https://app.example.com")

	p := Plugin(WithExpiration(time.Hour))
	err := p.Init(prefab.ContextWithEphemeralSigningKeys(initCtx(t)), &prefab.Registry{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not a loopback address")
	assert.Contains(t, err.Error(), "auth.signingKey")
	assert.Contains(t, err.Error(), "PF__AUTH__SIGNING_KEY")
	_, err = SigningKeyFromContext(requestCtx(t, p))
	require.ErrorIs(t, err, ErrNoSigningKey)

	// With a key the address does not matter.
	p = Plugin(WithExpiration(time.Hour), WithSigningKey(testStrongKey))
	require.NoError(t, p.Init(initCtx(t), &prefab.Registry{}))
}

// Before Init has resolved a key, or on a context that did not come from the
// server, nothing is signed and nothing verifies. In particular a token signed
// with an empty key, or with the fallback keys of earlier versions, is not
// accepted.
func TestIdentityToken_noSigningKeyIsAnError(t *testing.T) {
	bareConfig(t)
	uninitialized := Plugin(WithSigningKey(testStrongKey), WithExpiration(time.Hour))

	sign := func(key []byte) string {
		now := time.Now()
		claims := &Claims{
			RegisteredClaims: jwt.RegisteredClaims{
				ID:        "forged",
				Subject:   "admin",
				Audience:  jwt.ClaimStrings{"http://localhost:8000"},
				Issuer:    "http://localhost:8000",
				IssuedAt:  jwt.NewNumericDate(now),
				ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
			},
			Provider: "test",
			AuthTime: jwt.NewNumericDate(now),
		}
		s, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(key)
		require.NoError(t, err)
		return s
	}

	contexts := map[string]context.Context{
		"plugin not initialized": requestCtx(t, uninitialized),
		"bare context":           serverutil.WithAddress(t.Context(), "http://localhost:8000"),
		"empty key in context":   injectSigningKey([]byte{})(serverutil.WithAddress(t.Context(), "http://localhost:8000")),
	}
	forgeries := map[string]string{
		"empty key":             sign([]byte{}),
		"v0.4 hardcoded key":    sign([]byte("In a world of prefab dreams, authenticity gleams.")),
		"old sample config key": sign([]byte("helloworld")),
	}
	for ctxName, ctx := range contexts {
		_, err := IdentityToken(ctx, someIdentity)
		require.ErrorIs(t, err, ErrNoSigningKey, ctxName)

		for name, token := range forgeries {
			_, err := ParseIdentityToken(ctx, token)
			require.ErrorIs(t, err, ErrNoSigningKey, ctxName+"/"+name)
		}
	}

	// And with a real key those forgeries are just bad signatures.
	require.NoError(t, uninitialized.Init(initCtx(t), &prefab.Registry{}))
	for name, token := range forgeries {
		_, err := ParseIdentityToken(requestCtx(t, uninitialized), token)
		require.Error(t, err, name)
	}
}

// The ForTest helpers are the only place a key is supplied implicitly, and it
// is a random per-process key.
func TestForTestHelpers_signingKey(t *testing.T) {
	ctx := WithIdentityExtractorsForTest(t.Context())
	key, err := SigningKeyFromContext(ctx)
	require.NoError(t, err)
	assert.Len(t, key, prefab.MinSigningKeyBytes)
	require.NoError(t, prefab.ValidateSigningKey(signingKeySpec, key))

	// An existing key is kept.
	ctx = WithIdentityExtractorsForTest(injectSigningKey([]byte(testStrongKey))(t.Context()))
	key, err = SigningKeyFromContext(ctx)
	require.NoError(t, err)
	assert.Equal(t, []byte(testStrongKey), key)

	// WithIdentityForTest round-trips without a server.
	ctx = WithIdentityForTest(t.Context(), someIdentity)
	got, err := IdentityFromContext(ctx)
	require.NoError(t, err)
	assert.Equal(t, someIdentity.Subject, got.Subject)
}

// The server does not start when the auth plugin has no usable key.
func TestServerStart_failsWithoutSigningKey(t *testing.T) {
	bareConfig(t)

	s := prefab.New(prefab.WithPlugin(Plugin(WithExpiration(time.Hour))))
	err := s.Start()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "auth.signingKey")

	s = prefab.New(prefab.WithPlugin(Plugin(WithExpiration(time.Hour), WithSigningKey("helloworld"))))
	err = s.Start()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "is 10 bytes")
}
