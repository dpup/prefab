package auth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"strings"
	"testing"
	"time"

	"github.com/dpup/prefab"
	"github.com/dpup/prefab/errors"
	"github.com/dpup/prefab/internal/keyring"
	"github.com/dpup/prefab/serverutil"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// initPlugin initializes a plugin with a strong key and returns it.
func initPlugin(t *testing.T, opts ...AuthOption) *AuthPlugin {
	t.Helper()
	p := Plugin(append([]AuthOption{WithSigningKey(testStrongKey)}, opts...)...)
	require.NoError(t, p.Init(initCtx(t), &prefab.Registry{}))
	return p
}

// pluginCtx is the context a handler sees for a server at the given address.
func pluginCtx(t *testing.T, p *AuthPlugin, address string) context.Context {
	t.Helper()
	ctx := serverutil.WithAddress(initCtx(t), address)
	ctx = p.injectSigningKey(ctx)
	ctx = p.injectExpiration(ctx)
	ctx = p.injectAudience(ctx)
	ctx = p.injectBlocklist(ctx)
	return WithIdentityExtractors(ctx, identityFromAuthHeader, identityFromCookie)
}

func unverifiedClaims(t *testing.T, token string) *Claims {
	t.Helper()
	claims := &Claims{}
	_, _, err := jwt.NewParser().ParseUnverified(token, claims)
	require.NoError(t, err)
	return claims
}

// auth.Plugin() is called before prefab.New has copied registered defaults
// into the config, so with no config file or environment variable there is no
// auth.expiration at that point. It must not panic, and the default applies.
func TestPlugin_noExpirationConfigured(t *testing.T) {
	setConfigForTest(t, "auth.expiration", nil)

	var p *AuthPlugin
	require.NotPanics(t, func() { p = Plugin(WithSigningKey(testStrongKey)) })
	require.NoError(t, p.Init(initCtx(t), &prefab.Registry{}))
	assert.Equal(t, 24*time.Hour, p.jwtExpiration)
	assert.Equal(t, 24*time.Hour, expirationFromContext(pluginCtx(t, p, "http://localhost:8000")))

	// The token really is issued with that lifetime.
	token, err := IdentityToken(pluginCtx(t, p, "http://localhost:8000"), someIdentity)
	require.NoError(t, err)
	claims := unverifiedClaims(t, token)
	assert.InDelta(t, 24*time.Hour, claims.ExpiresAt.Sub(claims.IssuedAt.Time), float64(time.Second))
}

// A value that only appears in the config after Plugin() has run (as the
// registered default does, when prefab.New loads it) is still honored.
func TestPlugin_expirationConfiguredAfterConstruction(t *testing.T) {
	setConfigForTest(t, "auth.expiration", nil)
	p := Plugin(WithSigningKey(testStrongKey))

	setConfigForTest(t, "auth.expiration", "36h")
	require.NoError(t, p.Init(initCtx(t), &prefab.Registry{}))
	assert.Equal(t, 36*time.Hour, p.jwtExpiration)
}

func TestPlugin_expirationOptionOverridesConfig(t *testing.T) {
	setConfigForTest(t, "auth.expiration", "36h")
	p := initPlugin(t, WithExpiration(2*time.Hour))
	assert.Equal(t, 2*time.Hour, p.jwtExpiration)

	// Even a config value that would be rejected is irrelevant once overridden.
	setConfigForTest(t, "auth.expiration", "0")
	p = initPlugin(t, WithExpiration(2*time.Hour))
	assert.Equal(t, 2*time.Hour, p.jwtExpiration)
}

func TestPlugin_invalidExpirationIsAStartupError(t *testing.T) {
	// A bare number is nanoseconds: "3600" was meant as an hour and is 3.6µs.
	for _, v := range []any{"0", "0s", 0, "-1h", "not-a-duration", "", "3600", 3600, "86400", "999ms", "1"} {
		setConfigForTest(t, "auth.expiration", v)
		var p *AuthPlugin
		require.NotPanics(t, func() { p = Plugin(WithSigningKey(testStrongKey)) }, "%v", v)
		err := p.Init(initCtx(t), &prefab.Registry{})
		require.Error(t, err, "%v", v)
		assert.Contains(t, err.Error(), "auth.expiration", "%v", v)
		assert.Contains(t, err.Error(), "PF__AUTH__EXPIRATION", "%v", v)
		assert.Contains(t, err.Error(), "at least one second", "%v", v)
		assert.Contains(t, err.Error(), "use a unit, e.g. 1h", "%v", v)
	}

	setConfigForTest(t, "auth.expiration", "24h")
	for _, d := range []time.Duration{0, -time.Second, -24 * time.Hour, 3600, 86400, time.Second - 1} {
		p := Plugin(WithSigningKey(testStrongKey), WithExpiration(d))
		err := p.Init(initCtx(t), &prefab.Registry{})
		require.Error(t, err, "%v", d)
		assert.Contains(t, err.Error(), "auth.WithExpiration", "%v", d)
		assert.Contains(t, err.Error(), "at least one second", "%v", d)
		assert.Contains(t, err.Error(), "use a unit", "%v", d)
	}

	// One second is the shortest lifetime accepted, from either source.
	p := initPlugin(t, WithExpiration(time.Second))
	assert.Equal(t, time.Second, p.jwtExpiration)
	setConfigForTest(t, "auth.expiration", "1s")
	p = initPlugin(t)
	assert.Equal(t, time.Second, p.jwtExpiration)

	// The whole server refuses to start, not only Init called directly.
	setConfigForTest(t, "auth.expiration", "24h")
	s := prefab.New(prefab.WithPlugin(Plugin(WithSigningKey(testStrongKey), WithExpiration(3600))))
	err := s.Start()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "use a unit")
}

func TestIdentityToken_issuerAndAudienceDefaultToAddress(t *testing.T) {
	setConfigForTest(t, "auth.audience", nil)
	p := initPlugin(t)
	ctx := pluginCtx(t, p, "https://api.example.com")

	token, err := IdentityToken(ctx, someIdentity)
	require.NoError(t, err)
	claims := unverifiedClaims(t, token)
	assert.Equal(t, "https://api.example.com", claims.Issuer)
	assert.Equal(t, jwt.ClaimStrings{"https://api.example.com"}, claims.Audience)

	_, err = ParseIdentityToken(ctx, token)
	require.NoError(t, err)
}

func TestIdentityToken_configuredAudience(t *testing.T) {
	t.Run("option", func(t *testing.T) {
		setConfigForTest(t, "auth.audience", nil)
		p := initPlugin(t, WithAudience("billing"))
		ctx := pluginCtx(t, p, "https://api.example.com")

		token, err := IdentityToken(ctx, someIdentity)
		require.NoError(t, err)
		claims := unverifiedClaims(t, token)
		assert.Equal(t, "https://api.example.com", claims.Issuer, "the issuer is still the server")
		assert.Equal(t, jwt.ClaimStrings{"billing"}, claims.Audience)

		_, err = ParseIdentityToken(ctx, token)
		require.NoError(t, err)
	})

	t.Run("config key", func(t *testing.T) {
		setConfigForTest(t, "auth.audience", "reports")
		p := initPlugin(t)
		token, err := IdentityToken(pluginCtx(t, p, "https://api.example.com"), someIdentity)
		require.NoError(t, err)
		assert.Equal(t, jwt.ClaimStrings{"reports"}, unverifiedClaims(t, token).Audience)
	})

	t.Run("option overrides config", func(t *testing.T) {
		setConfigForTest(t, "auth.audience", "reports")
		p := initPlugin(t, WithAudience("billing"))
		assert.Equal(t, "billing", audienceFromContext(pluginCtx(t, p, "https://api.example.com")))
	})

	// Like the signing key, the audience is read when the plugin is
	// initialized, so configuration loaded after Plugin() counts.
	t.Run("config set after construction", func(t *testing.T) {
		setConfigForTest(t, "auth.audience", nil)
		p := Plugin(WithSigningKey(testStrongKey))
		setConfigForTest(t, "auth.audience", "late")
		require.NoError(t, p.Init(initCtx(t), &prefab.Registry{}))
		assert.Equal(t, "late", audienceFromContext(pluginCtx(t, p, "https://api.example.com")))
	})
}

// An audience that is set but blank is a startup error, as it is for keys:
// it usually means a value failed to render, and falling back to the server
// address would silently widen which tokens the service accepts.
func TestPlugin_blankAudienceIsAStartupError(t *testing.T) {
	for _, blank := range []string{"", " ", "\t\n"} {
		setConfigForTest(t, "auth.audience", blank)
		p := Plugin(WithSigningKey(testStrongKey))
		err := p.Init(initCtx(t), &prefab.Registry{})
		require.Error(t, err, "config %q", blank)
		assert.Contains(t, err.Error(), "auth.audience is set but blank")
		assert.Contains(t, err.Error(), "PF__AUTH__AUDIENCE")

		// A blank option is an error too, and is not rescued by a good config value.
		setConfigForTest(t, "auth.audience", "reports")
		p = Plugin(WithSigningKey(testStrongKey), WithAudience(blank))
		err = p.Init(initCtx(t), &prefab.Registry{})
		require.Error(t, err, "option %q", blank)
		assert.Contains(t, err.Error(), "auth.WithAudience is set but blank")

		// A blank config value is irrelevant when the option supplies one.
		setConfigForTest(t, "auth.audience", blank)
		p = initPlugin(t, WithAudience("billing"))
		assert.Equal(t, "billing", audienceFromContext(pluginCtx(t, p, "https://api.example.com")))
	}

	// Unset is not blank: the default applies.
	setConfigForTest(t, "auth.audience", nil)
	p := initPlugin(t)
	assert.Equal(t, "https://api.example.com", audienceFromContext(pluginCtx(t, p, "https://api.example.com")))

	// And the server as a whole refuses to start.
	setConfigForTest(t, "auth.audience", "")
	err := prefab.New(prefab.WithPlugin(Plugin(WithSigningKey(testStrongKey)))).Start()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "auth.audience is set but blank")
}

// Two services that share a signing key (and here even an address) do not
// accept each other's tokens once they have different audiences.
func TestParseIdentityToken_rejectsOtherAudience(t *testing.T) {
	setConfigForTest(t, "auth.audience", nil)
	const address = "https://api.example.com"
	billing := pluginCtx(t, initPlugin(t, WithAudience("billing")), address)
	reports := pluginCtx(t, initPlugin(t, WithAudience("reports")), address)
	plain := pluginCtx(t, initPlugin(t), address)

	contexts := map[string]context.Context{"billing": billing, "reports": reports, "default": plain}
	for from, minter := range contexts {
		token, err := IdentityToken(minter, someIdentity)
		require.NoError(t, err)
		for to, verifier := range contexts {
			_, err := ParseIdentityToken(verifier, token)
			if from == to {
				require.NoError(t, err, "%s -> %s", from, to)
			} else {
				require.Error(t, err, "%s -> %s", from, to)
				require.ErrorIs(t, err, jwt.ErrTokenInvalidAudience, "%s -> %s", from, to)
			}
		}
	}

	// A token listing several audiences is accepted where one of them is
	// expected, and nowhere else.
	token, err := IdentityToken(billing, someIdentity)
	require.NoError(t, err)
	multi := mutateToken(t, token, testStrongKey, func(c *Claims) { c.Audience = jwt.ClaimStrings{"other", "billing"} })
	_, err = ParseIdentityToken(billing, multi)
	require.NoError(t, err)
	_, err = ParseIdentityToken(reports, multi)
	require.Error(t, err)

	// No audience at all.
	none := mutateToken(t, token, testStrongKey, func(c *Claims) { c.Audience = nil })
	for name, ctx := range contexts {
		_, err = ParseIdentityToken(ctx, none)
		require.Error(t, err, name)
	}
}

func TestParseIdentityToken_rejectsOtherIssuer(t *testing.T) {
	setConfigForTest(t, "auth.audience", nil)
	// Same key and same configured audience, different address.
	a := pluginCtx(t, initPlugin(t, WithAudience("shared")), "https://a.example.com")
	b := pluginCtx(t, initPlugin(t, WithAudience("shared")), "https://b.example.com")

	token, err := IdentityToken(a, someIdentity)
	require.NoError(t, err)
	_, err = ParseIdentityToken(a, token)
	require.NoError(t, err)
	_, err = ParseIdentityToken(b, token)
	require.Error(t, err)
	require.ErrorIs(t, err, jwt.ErrTokenInvalidIssuer)

	// Near misses are not accepted either.
	for name, iss := range map[string]string{
		"no issuer":      "",
		"trailing slash": "https://a.example.com/",
		"prefix":         "https://a.example.com.evil.test",
		"case":           "https://A.example.com",
		"http":           "http://a.example.com",
	} {
		forged := mutateToken(t, token, testStrongKey, func(c *Claims) { c.Issuer = iss })
		_, err = ParseIdentityToken(a, forged)
		require.Error(t, err, name)
	}
}

// The JWT library does not check the issuer at all when the expected issuer is
// empty. Should a request context ever carry an empty address, tokens minted
// by, or for, someone else must still not be accepted.
func TestParseIdentityToken_emptyAddressStillChecksIssuerAndAudience(t *testing.T) {
	setConfigForTest(t, "auth.audience", nil)
	p := initPlugin(t, WithAudience("svc"))
	empty := pluginCtx(t, p, "")
	other := pluginCtx(t, p, "https://other.example.com")

	own, err := IdentityToken(empty, someIdentity)
	require.NoError(t, err)
	_, err = ParseIdentityToken(empty, own)
	require.NoError(t, err)

	// Same key, same audience, another issuer.
	foreign, err := IdentityToken(other, someIdentity)
	require.NoError(t, err)
	_, err = ParseIdentityToken(empty, foreign)
	require.ErrorIs(t, err, ErrInvalidToken)

	noAudience := mutateToken(t, own, testStrongKey, func(c *Claims) { c.Audience = nil })
	_, err = ParseIdentityToken(empty, noAudience)
	require.Error(t, err)

	// With no configured audience either, nothing verifies: the expected
	// audience is empty and an empty audience is never a match.
	bare := pluginCtx(t, initPlugin(t), "")
	token, err := IdentityToken(bare, someIdentity)
	require.NoError(t, err)
	_, err = ParseIdentityToken(bare, token)
	require.Error(t, err)
}

// On a context with no address and no configured audience the expected
// audience is empty. A token for some other audience must still be refused.
// (The installed version of the JWT library refuses it itself; the library
// does skip the issuer check for an empty expected issuer, and
// validateRegisteredClaims repeats both comparisons so that neither depends on
// that. TestValidateRegisteredClaims covers the repeat directly.)
func TestParseIdentityToken_audienceIsCheckedWhenExpectedAudienceIsEmpty(t *testing.T) {
	setConfigForTest(t, "auth.audience", nil)
	bare := pluginCtx(t, initPlugin(t), "")
	require.Empty(t, audienceFromContext(bare))
	valid, err := IdentityToken(pluginCtx(t, initPlugin(t), "http://localhost:8000"), someIdentity)
	require.NoError(t, err)

	for name, aud := range map[string]jwt.ClaimStrings{
		"another service":  {"https://other.example.com"},
		"several services": {"a", "b"},
		"none":             nil,
		"empty list":       {},
	} {
		// The issuer matches the (empty) expected issuer, so only the audience
		// stands between this token and acceptance.
		token := mutateToken(t, valid, testStrongKey, func(c *Claims) { c.Issuer, c.Audience = "", aud })
		_, err := ParseIdentityToken(bare, token)
		require.Error(t, err, name)
		assert.Equal(t, codes.Unauthenticated, status.Code(err), name)
	}
}

// validateRegisteredClaims is the last line for the registered claims: each of
// its checks must hold on its own, whatever the JWT library did before it.
func TestValidateRegisteredClaims(t *testing.T) {
	good := func() *Claims {
		return &Claims{RegisteredClaims: jwt.RegisteredClaims{
			Issuer: "https://api.example.com", Audience: jwt.ClaimStrings{"billing"}, Subject: "user-1", ID: "session-1",
		}}
	}
	require.NoError(t, validateRegisteredClaims(good(), "https://api.example.com", "billing"))

	multi := good()
	multi.Audience = jwt.ClaimStrings{"reports", "billing"}
	require.NoError(t, validateRegisteredClaims(multi, "https://api.example.com", "billing"), "one of several audiences")

	for name, tt := range map[string]struct {
		mutate           func(*Claims)
		issuer, audience string
		want             string
	}{
		"other audience":            {func(c *Claims) { c.Audience = jwt.ClaimStrings{"reports"} }, "https://api.example.com", "billing", "wrong audience"},
		"no audience":               {func(c *Claims) { c.Audience = nil }, "https://api.example.com", "billing", "wrong audience"},
		"audience differs by case":  {func(c *Claims) { c.Audience = jwt.ClaimStrings{"Billing"} }, "https://api.example.com", "billing", "wrong audience"},
		"audience has a suffix":     {func(c *Claims) { c.Audience = jwt.ClaimStrings{"billing/"} }, "https://api.example.com", "billing", "wrong audience"},
		"expected audience empty":   {func(*Claims) {}, "https://api.example.com", "", "wrong audience"},
		"no audience, none wanted":  {func(c *Claims) { c.Audience = nil }, "https://api.example.com", "", "wrong audience"},
		"other issuer":              {func(c *Claims) { c.Issuer = "https://evil.example.com" }, "https://api.example.com", "billing", "wrong issuer"},
		"issuer with trailing /":    {func(c *Claims) { c.Issuer = "https://api.example.com/" }, "https://api.example.com", "billing", "wrong issuer"},
		"expected issuer empty":     {func(*Claims) {}, "", "billing", "wrong issuer"},
		"no issuer":                 {func(c *Claims) { c.Issuer = "" }, "https://api.example.com", "billing", "wrong issuer"},
		"no subject":                {func(c *Claims) { c.Subject = "" }, "https://api.example.com", "billing", "missing sub"},
		"blank subject":             {func(c *Claims) { c.Subject = " \t\n" }, "https://api.example.com", "billing", "missing sub"},
		"no id":                     {func(c *Claims) { c.ID = "" }, "https://api.example.com", "billing", "missing jti"},
		"blank id":                  {func(c *Claims) { c.ID = "  " }, "https://api.example.com", "billing", "missing jti"},
		"id in magiclink namespace": {func(c *Claims) { c.ID = "magiclink:session-1" }, "https://api.example.com", "billing", "reserved jti"},
	} {
		claims := good()
		tt.mutate(claims)
		err := validateRegisteredClaims(claims, tt.issuer, tt.audience)
		require.ErrorIs(t, err, ErrInvalidToken, name)
		assert.Contains(t, err.Error(), tt.want, name)
		assert.Equal(t, codes.Unauthenticated, status.Code(err), name)
	}
}

// A blocklist that cannot answer must not be read as "not revoked".
type failingBlocklist struct{ err error }

func (b failingBlocklist) IsBlocked(context.Context, string) (bool, error) { return false, b.err }
func (b failingBlocklist) Block(context.Context, string, time.Time) (bool, error) {
	return false, b.err
}

func TestParseIdentityToken_failsClosedWhenBlocklistErrors(t *testing.T) {
	p := initPlugin(t)
	ctx := pluginCtx(t, p, "http://localhost:8000")
	token, err := IdentityToken(ctx, someIdentity)
	require.NoError(t, err)
	_, err = ParseIdentityToken(ctx, token)
	require.NoError(t, err, "control")

	boom := errors.NewC("blocklist store is down", codes.Unavailable)
	failing := WithBlockist(ctx, failingBlocklist{err: boom})

	id, err := ParseIdentityToken(failing, token)
	require.ErrorIs(t, err, boom)
	assert.Equal(t, Identity{}, id, "no identity when revocation cannot be checked")

	// And through the extractors a request goes through: the request is not
	// authenticated, by header or by cookie.
	for name, rctx := range map[string]context.Context{
		"header": metadataCtx(failing, "authorization", "Bearer "+token),
		"cookie": metadataCtx(failing, "grpcgateway-cookie", IdentityTokenCookieName+"="+token),
	} {
		id, err := IdentityFromContext(rctx)
		require.ErrorIs(t, err, boom, name)
		assert.Equal(t, Identity{}, id, name)
	}
}

// Every reason an identity token is refused is Unauthenticated (HTTP 401), so
// a client handles them all the same way: sign in again.
func TestParseIdentityToken_rejectionsAreUnauthenticated(t *testing.T) {
	setConfigForTest(t, "auth.audience", nil)
	p := initPlugin(t)
	ctx := pluginCtx(t, p, "http://localhost:8000")
	valid, err := IdentityToken(ctx, someIdentity)
	require.NoError(t, err)

	assert.Equal(t, codes.Unauthenticated, status.Code(ErrInvalidToken))

	cases := map[string]string{
		"missing sub":       mutateToken(t, valid, testStrongKey, func(c *Claims) { c.Subject = "" }),
		"blank sub":         mutateToken(t, valid, testStrongKey, func(c *Claims) { c.Subject = "   " }),
		"missing jti":       mutateToken(t, valid, testStrongKey, func(c *Claims) { c.ID = "" }),
		"blank jti":         mutateToken(t, valid, testStrongKey, func(c *Claims) { c.ID = " \t" }),
		"reserved jti":      mutateToken(t, valid, testStrongKey, func(c *Claims) { c.ID = "magiclink:abc" }),
		"wrong audience":    mutateToken(t, valid, testStrongKey, func(c *Claims) { c.Audience = jwt.ClaimStrings{"other"} }),
		"no audience":       mutateToken(t, valid, testStrongKey, func(c *Claims) { c.Audience = nil }),
		"wrong issuer":      mutateToken(t, valid, testStrongKey, func(c *Claims) { c.Issuer = "https://other.example.com" }),
		"no issuer":         mutateToken(t, valid, testStrongKey, func(c *Claims) { c.Issuer = "" }),
		"missing provider":  mutateToken(t, valid, testStrongKey, func(c *Claims) { c.Provider = "" }),
		"missing auth_time": mutateToken(t, valid, testStrongKey, func(c *Claims) { c.AuthTime = nil }),
		"missing exp":       mutateToken(t, valid, testStrongKey, func(c *Claims) { c.ExpiresAt = nil }),
		"expired":           mutateToken(t, valid, testStrongKey, func(c *Claims) { c.ExpiresAt = jwt.NewNumericDate(time.Now().Add(-time.Hour)) }),
		"wrong key":         mutateToken(t, valid, "7a1c3e5f9b2d4068a1c3e5f7092b4d6f8a0c2e4f6b8d0a1c", func(*Claims) {}),
		"garbage":           "not.a.token",
	}
	for name, token := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := ParseIdentityToken(ctx, token)
			require.Error(t, err)
			assert.Equal(t, codes.Unauthenticated, status.Code(err), err.Error())
			assert.Equal(t, 401, errors.HTTPStatusCode(err))

			_, err = IdentityFromContext(metadataCtx(ctx, "authorization", "Bearer "+token))
			require.Error(t, err)
			assert.Equal(t, codes.Unauthenticated, status.Code(err), err.Error())
		})
	}
}

// An empty server address would make every token unverifiable, so it is a
// startup error rather than a runtime surprise.
func TestAuthPluginInit_rejectsEmptyAddress(t *testing.T) {
	for _, address := range []string{"", "  "} {
		setConfigForTest(t, "address", address)
		p := Plugin(WithSigningKey(testStrongKey), WithExpiration(time.Hour))
		err := p.Init(initCtx(t), &prefab.Registry{})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "`address`")
	}

	setConfigForTest(t, "address", nil)
	p := Plugin(WithSigningKey(testStrongKey), WithExpiration(time.Hour))
	require.NoError(t, p.Init(initCtx(t), &prefab.Registry{}), "an unset address uses the default")
}

func TestParseIdentityToken_requiresSubAndJTI(t *testing.T) {
	p := initPlugin(t)
	ctx := pluginCtx(t, p, "http://localhost:8000")
	original, err := IdentityToken(ctx, someIdentity)
	require.NoError(t, err)

	_, err = ParseIdentityToken(ctx, mutateToken(t, original, testStrongKey, func(*Claims) {}))
	require.NoError(t, err, "control: an unmodified re-signed token is accepted")

	for name, fn := range map[string]func(*Claims){
		"missing sub":         func(c *Claims) { c.Subject = "" },
		"missing jti":         func(c *Claims) { c.ID = "" },
		"whitespace sub":      func(c *Claims) { c.Subject = "   " },
		"whitespace jti":      func(c *Claims) { c.ID = " " },
		"tab and newline jti": func(c *Claims) { c.ID = "\t\n" },
		// Token IDs are blocklist keys. The magiclink plugin records redeemed
		// links under "magiclink:", and an identity token must not be able to
		// sit in that namespace.
		"magiclink namespace jti":  func(c *Claims) { c.ID = "magiclink:5f0c1d6e-0000-4000-8000-000000000000" },
		"bare magiclink prefix":    func(c *Claims) { c.ID = "magiclink:" },
		"delegated, reserved jti":  func(c *Claims) { c.ID = "magiclink:x"; delegate(c) },
		"delegated, whitespace id": func(c *Claims) { c.ID = "  "; delegate(c) },
		"missing sub and jti":      func(c *Claims) { c.Subject, c.ID = "", "" },
		"delegated, no jti":        func(c *Claims) { c.ID = ""; delegate(c) },
		"delegated, no sub":        func(c *Claims) { c.Subject = ""; delegate(c) },
	} {
		t.Run(name, func(t *testing.T) {
			token := mutateToken(t, original, testStrongKey, fn)
			_, err := ParseIdentityToken(ctx, token)
			require.ErrorIs(t, err, ErrInvalidToken)

			// The same through the extractors a request goes through.
			withCookie := metadataCtx(ctx, "grpcgateway-cookie", IdentityTokenCookieName+"="+token)
			_, err = IdentityFromContext(withCookie)
			require.ErrorIs(t, err, ErrInvalidToken)
			withHeader := metadataCtx(ctx, "authorization", "Bearer "+token)
			_, err = IdentityFromContext(withHeader)
			require.ErrorIs(t, err, ErrInvalidToken)
		})
	}
}

func delegate(c *Claims) {
	c.DelegatorSub = "admin"
	c.DelegatorProvider = "test"
	c.DelegatorSessionID = "admin-session"
	c.DelegationReason = "support"
	c.DelegatedAt = time.Now().Unix()
}

func TestIdentityToken_alwaysMintsSubAndJTI(t *testing.T) {
	ctx := pluginCtx(t, initPlugin(t), "http://localhost:8000")

	t.Run("no subject is an error", func(t *testing.T) {
		_, err := IdentityToken(ctx, Identity{Provider: "test", SessionID: "s", AuthTime: time.Now()})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "no subject")
	})

	t.Run("session id is kept", func(t *testing.T) {
		token, err := IdentityToken(ctx, Identity{Provider: "test", Subject: "1", SessionID: "my-session", AuthTime: time.Now()})
		require.NoError(t, err)
		assert.Equal(t, "my-session", unverifiedClaims(t, token).ID)
	})

	t.Run("missing session id is generated", func(t *testing.T) {
		id := Identity{Provider: "test", Subject: "1", AuthTime: time.Now()}
		a, err := IdentityToken(ctx, id)
		require.NoError(t, err)
		b, err := IdentityToken(ctx, id)
		require.NoError(t, err)

		jtiA, jtiB := unverifiedClaims(t, a).ID, unverifiedClaims(t, b).ID
		assert.NotEmpty(t, jtiA)
		assert.NotEqual(t, jtiA, jtiB, "each token gets its own id")

		parsed, err := ParseIdentityToken(ctx, a)
		require.NoError(t, err)
		assert.Equal(t, jtiA, parsed.SessionID)
	})

	t.Run("blank subject is an error", func(t *testing.T) {
		_, err := IdentityToken(ctx, Identity{Provider: "test", Subject: "  ", SessionID: "s", AuthTime: time.Now()})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "no subject")
	})

	t.Run("blank session id is replaced", func(t *testing.T) {
		token, err := IdentityToken(ctx, Identity{Provider: "test", Subject: "1", SessionID: " \t", AuthTime: time.Now()})
		require.NoError(t, err)
		assert.NotEmpty(t, strings.TrimSpace(unverifiedClaims(t, token).ID))
		_, err = ParseIdentityToken(ctx, token)
		require.NoError(t, err)
	})

	t.Run("reserved session id is an error", func(t *testing.T) {
		_, err := IdentityToken(ctx, Identity{Provider: "test", Subject: "1", SessionID: "magiclink:abc", AuthTime: time.Now()})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "reserved")
	})
}

// Delegated tokens, the one kind the auth plugin mints itself, carry both.
func TestAssumeIdentity_tokenHasSubAndJTI(t *testing.T) {
	svc := &impl{
		delegationEnabled: true,
		requireReason:     true,
		adminChecker:      func(context.Context, Identity) (bool, error) { return true, nil },
	}
	ctx := pluginCtx(t, initPlugin(t), "http://localhost:8000")
	ctx = WithIdentityForTest(ctx, Identity{Provider: "test", Subject: "admin", SessionID: "admin-session", AuthTime: time.Now()})

	resp, err := svc.AssumeIdentity(ctx, &AssumeIdentityRequest{Provider: "test", Subject: "user-7", Reason: "support"})
	require.NoError(t, err)
	claims := unverifiedClaims(t, resp.Token)
	assert.Equal(t, "user-7", claims.Subject)
	assert.NotEmpty(t, claims.ID)
	assert.NotEqual(t, "admin-session", claims.ID)

	_, err = ParseIdentityToken(ctx, resp.Token)
	require.NoError(t, err)
}

// WithIdentityForTest hands back the identity it was given, including
// identities a token could not carry. A complete identity travels in a token,
// like a real session.
func TestWithIdentityForTest_identityIsReturnedAsGiven(t *testing.T) {
	authTime := time.Now().Truncate(time.Second)
	for name, id := range map[string]Identity{
		"complete":      {Provider: "test", Subject: "1", SessionID: "s", Email: "a@example.com", AuthTime: authTime},
		"no session id": {Provider: "test", Subject: "1", AuthTime: authTime},
		"no subject":    {Provider: "test", Email: "a@example.com", SessionID: "s", AuthTime: authTime},
	} {
		ctx := WithIdentityForTest(t.Context(), id)
		got, err := IdentityFromContext(ctx)
		require.NoError(t, err, name)
		assert.True(t, got.AuthTime.Equal(id.AuthTime), name)
		got.AuthTime = id.AuthTime
		assert.Equal(t, id, got, name)

		// Only the complete identity is a first-party session: it is the one
		// that arrives in an identity token.
		firstParty, err := firstPartyIdentity(ctx)
		if name == "complete" {
			require.NoError(t, err, name)
			assert.True(t, sameSession(firstParty, got), name)
		} else {
			require.ErrorIs(t, err, ErrNotFound, name)
		}
	}

	_, err := IdentityFromContext(WithIdentityForTest(t.Context(), Identity{}))
	require.ErrorIs(t, err, ErrNotFound)
}

// metadataCtx returns ctx with a single incoming metadata pair.
func metadataCtx(ctx context.Context, key, value string) context.Context {
	return metadata.NewIncomingContext(ctx, metadata.Pairs(key, value))
}

// A token that declares a type other than "JWT", as magic-link tokens do, is
// not an identity token, even when it is signed with the identity key and has
// every claim an identity token needs.
func TestParseIdentityToken_rejectsOtherTokenTypes(t *testing.T) {
	p := initPlugin(t)
	ctx := pluginCtx(t, p, "http://localhost:8000")
	original, err := IdentityToken(ctx, someIdentity)
	require.NoError(t, err)
	claims := unverifiedClaims(t, original)

	sign := func(typ any) string {
		token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
		if typ == nil {
			delete(token.Header, "typ")
		} else {
			token.Header["typ"] = typ
		}
		out, err := token.SignedString([]byte(testStrongKey))
		require.NoError(t, err)
		return out
	}

	// Control: the same claims typed as an identity token, or untyped, pass.
	_, err = ParseIdentityToken(ctx, sign("JWT"))
	require.NoError(t, err)
	_, err = ParseIdentityToken(ctx, sign(nil))
	require.NoError(t, err)

	for _, typ := range []any{"magiclink+jwt", "MAGICLINK+JWT", "at+jwt", "", 7} {
		_, err = ParseIdentityToken(ctx, sign(typ))
		require.ErrorIs(t, err, ErrInvalidToken, "typ %v", typ)
	}
}

func TestAuthPlugin_UsesSigningKey(t *testing.T) {
	p := Plugin(WithSigningKey(testStrongKey), WithExpiration(time.Hour))
	assert.False(t, p.UsesSigningKey([]byte(testStrongKey)), "nothing is in use before Init")

	require.NoError(t, p.Init(initCtx(t), &prefab.Registry{}))
	assert.True(t, p.UsesSigningKey([]byte(testStrongKey)))
	assert.False(t, p.UsesSigningKey([]byte(testStrongKey+"x")))
	assert.False(t, p.UsesSigningKey(nil))
}

// Keys that HMAC-SHA256 treats as one key are one key: a shorter key is
// zero-padded to the block size and a longer one is replaced by its digest,
// so these pairs sign identically and must not be accepted as "different".
func TestAuthPlugin_UsesSigningKey_hmacEquivalentKeys(t *testing.T) {
	mac := func(key []byte) []byte {
		m := hmac.New(sha256.New, key)
		m.Write([]byte("message"))
		return m.Sum(nil)
	}
	long := []byte(strings.Repeat(testStrongKey, 3)) // longer than the 64 byte block
	digest := sha256.Sum256(long)
	block := make([]byte, sha256.BlockSize)
	copy(block, testStrongKey)

	tests := []struct {
		name       string
		authKey    []byte
		other      []byte
		equivalent bool
	}{
		{"identical", []byte(testStrongKey), []byte(testStrongKey), true},
		{"trailing NUL", []byte(testStrongKey), append([]byte(testStrongKey), 0), true},
		{"several trailing NULs", []byte(testStrongKey), append([]byte(testStrongKey), 0, 0, 0), true},
		{"padded to the block size", []byte(testStrongKey), block, true},
		{"auth key has the trailing NUL", append([]byte(testStrongKey), 0), []byte(testStrongKey), true},
		{"long key and its digest", long, digest[:], true},
		{"digest and its long key", digest[:], long, true},
		{"long key and its digest with a trailing NUL", long, append(digest[:], 0), true},
		{"leading NUL", []byte(testStrongKey), append([]byte{0}, testStrongKey...), false},
		{"one more non-zero byte", []byte(testStrongKey), append([]byte(testStrongKey), 'x'), false},
		{"prefix", []byte(testStrongKey), []byte(testStrongKey)[:len(testStrongKey)-1], false},
		{"long key and its own prefix", long, long[:sha256.BlockSize], false},
		{"empty", []byte(testStrongKey), nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ring, err := keyring.New(tt.authKey)
			require.NoError(t, err)
			p := &AuthPlugin{resolvedSigningKeys: ring}
			assert.Equal(t, tt.equivalent, p.UsesSigningKey(tt.other))
			if len(tt.other) > 0 {
				// The claim itself: equivalent means the signatures are the same.
				assert.Equal(t, tt.equivalent, hmac.Equal(mac(tt.authKey), mac(tt.other)))
			}
		})
	}
}
