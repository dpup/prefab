package auth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/dpup/prefab"
	"github.com/dpup/prefab/internal/logtest"
	"github.com/dpup/prefab/logging"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// gullibleSigner is the worst TokenSigner an application could supply: it
// "signs" with a constant and verifies nothing, returning whatever claims the
// presented token carries. What prefab still refuses with it in place is what
// no implementation can switch off.
type gullibleSigner struct {
	typ any // header typ; "JWT" when nil

	verifyErr    error
	verifyClaims func(*Claims) *Claims
	signOutput   *string

	signed, verified int
}

func (s *gullibleSigner) SignToken(_ context.Context, claims *Claims) (string, error) {
	s.signed++
	if s.signOutput != nil {
		return *s.signOutput, nil
	}
	typ := s.typ
	if typ == nil {
		typ = "JWT"
	}
	return unsignedToken(map[string]any{"alg": "X-GULLIBLE", "typ": typ}, claims), nil
}

func (s *gullibleSigner) VerifyToken(_ context.Context, token string) (*Claims, error) {
	s.verified++
	if s.verifyErr != nil {
		return nil, s.verifyErr
	}
	claims := &Claims{}
	parts := strings.Split(token, ".")
	if len(parts) >= 2 {
		if raw, err := base64.RawURLEncoding.DecodeString(parts[1]); err == nil {
			_ = json.Unmarshal(raw, claims)
		}
	}
	if s.verifyClaims != nil {
		return s.verifyClaims(claims), nil
	}
	return claims, nil
}

func unsignedToken(header map[string]any, claims *Claims) string {
	h, _ := json.Marshal(header)
	c, _ := json.Marshal(claims)
	return base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(c) + ".c2ln"
}

// payloadClaims decodes the claims of a compact token without looking at its
// header or signature.
func payloadClaims(t *testing.T, token string) *Claims {
	t.Helper()
	parts := strings.Split(token, ".")
	require.Len(t, parts, 3)
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	claims := &Claims{}
	require.NoError(t, json.Unmarshal(raw, claims))
	return claims
}

func initWithSigner(t *testing.T, signer TokenSigner, opts ...AuthOption) *AuthPlugin {
	t.Helper()
	p := Plugin(append([]AuthOption{WithTokenSigner(signer), WithExpiration(time.Hour)}, opts...)...)
	require.NoError(t, p.Init(initCtx(t), &prefab.Registry{}))
	return p
}

func TestWithTokenSigner_roundTrip(t *testing.T) {
	noKeyConfig(t) // no HS256 key anywhere, and no ephemeral opt-in
	signer := &gullibleSigner{}
	p := initWithSigner(t, signer)
	ctx := pluginCtx(t, p, testAddress)

	token := mustToken(t, ctx, "s1")
	assert.Equal(t, "X-GULLIBLE", tokenHeaderForTest(t, token)["alg"], "the custom signer signed")

	id, err := ParseIdentityToken(ctx, token)
	require.NoError(t, err)
	assert.Equal(t, "1", id.Subject)
	assert.Equal(t, "s1", id.SessionID)
	assert.Equal(t, 1, signer.signed)
	assert.Equal(t, 1, signer.verified)

	id, err = IdentityFromContext(metadataCtx(ctx, "authorization", "Bearer "+token))
	require.NoError(t, err)
	assert.Equal(t, "s1", id.SessionID)

	// There is no HS256 key to hand out or to collide with.
	_, err = SigningKeyFromContext(ctx)
	require.ErrorIs(t, err, ErrNoSigningKey)
	assert.False(t, p.UsesSigningKey([]byte(newTestKey(t))))

	assert.Nil(t, p.resolvedSigningKeys)
}

// Everything prefab checks after the signature is checked with a custom
// signer too, even one that verifies nothing.
func TestWithTokenSigner_cannotSkipClaimChecks(t *testing.T) {
	noKeyConfig(t)
	signer := &gullibleSigner{}
	p := initWithSigner(t, signer, WithAudience("https://api.example.com"))
	ctx := pluginCtx(t, p, testAddress)
	base := payloadClaims(t, mustToken(t, ctx, "base"))

	present := func(header map[string]any, fn func(*Claims)) error {
		c := *base
		c.ID = "jti-" + newTestKey(t)[:8]
		fn(&c)
		_, err := ParseIdentityToken(ctx, unsignedToken(header, &c))
		return err
	}
	jwtHeader := map[string]any{"alg": "X-GULLIBLE", "typ": "JWT"}

	require.NoError(t, present(jwtHeader, func(*Claims) {}), "control")
	require.NoError(t, present(map[string]any{"alg": "X-GULLIBLE"}, func(*Claims) {}), "control: untyped")

	t.Run("expiry", func(t *testing.T) {
		err := present(jwtHeader, func(c *Claims) { c.ExpiresAt = jwt.NewNumericDate(time.Now().Add(-time.Minute)) })
		require.ErrorIs(t, err, ErrExpired)
		err = present(jwtHeader, func(c *Claims) { c.ExpiresAt = nil })
		require.Error(t, err)
		assert.Equal(t, codes.Unauthenticated, status.Code(err))
	})

	t.Run("issued in the future", func(t *testing.T) {
		err := present(jwtHeader, func(c *Claims) { c.IssuedAt = jwt.NewNumericDate(time.Now().Add(time.Hour)) })
		require.Error(t, err)
		assert.Equal(t, codes.Unauthenticated, status.Code(err))
	})

	t.Run("not yet valid", func(t *testing.T) {
		err := present(jwtHeader, func(c *Claims) { c.NotBefore = jwt.NewNumericDate(time.Now().Add(time.Hour)) })
		require.Error(t, err)
	})

	t.Run("audience", func(t *testing.T) {
		for _, aud := range []jwt.ClaimStrings{nil, {}, {""}, {testAddress}, {"https://other.example.com"}} {
			err := present(jwtHeader, func(c *Claims) { c.Audience = aud })
			require.Error(t, err, "%v", aud)
			assert.Equal(t, codes.Unauthenticated, status.Code(err))
		}
	})

	t.Run("issuer", func(t *testing.T) {
		for _, iss := range []string{"", "https://other.example.com", testAddress + "/"} {
			err := present(jwtHeader, func(c *Claims) { c.Issuer = iss })
			require.Error(t, err, iss)
		}
	})

	t.Run("token type", func(t *testing.T) {
		for _, typ := range []any{"magiclink+jwt", "at+jwt", "", "jwt", 7, nil, []string{"JWT"}} {
			err := present(map[string]any{"alg": "X-GULLIBLE", "typ": typ}, func(*Claims) {})
			require.ErrorIs(t, err, ErrInvalidToken, "typ %v", typ)
		}
	})

	t.Run("sub, jti, provider, auth_time, delegation", func(t *testing.T) {
		for name, fn := range map[string]func(*Claims){
			"no sub":             func(c *Claims) { c.Subject = "" },
			"blank sub":          func(c *Claims) { c.Subject = " " },
			"no jti":             func(c *Claims) { c.ID = "" },
			"reserved jti":       func(c *Claims) { c.ID = "magiclink:x" },
			"no provider":        func(c *Claims) { c.Provider = "" },
			"no auth_time":       func(c *Claims) { c.AuthTime = nil },
			"partial delegation": func(c *Claims) { c.DelegatorSub = "admin" },
		} {
			require.ErrorIs(t, present(jwtHeader, fn), ErrInvalidToken, name)
		}
	})

	t.Run("revocation", func(t *testing.T) {
		c := *base
		c.ID = "revoked-session"
		_, err := Block(ctx, c.ID, time.Now().Add(time.Hour))
		require.NoError(t, err)
		_, err = ParseIdentityToken(ctx, unsignedToken(jwtHeader, &c))
		require.ErrorIs(t, err, ErrRevoked)

		// And a blocklist that cannot answer still fails closed.
		failing := WithBlockist(ctx, failingBlocklist{err: fmt.Errorf("down")})
		_, err = ParseIdentityToken(failing, unsignedToken(jwtHeader, base))
		require.Error(t, err)
	})

	t.Run("not a compact JWT", func(t *testing.T) {
		// The signer returns valid claims for anything, so only prefab's own
		// reading of the header stands between these and a session.
		good := *base
		signer.verifyClaims = func(*Claims) *Claims { c := good; return &c }
		defer func() { signer.verifyClaims = nil }()
		for _, token := range []string{
			"", "opaque-token", "a.b", "a.b.c.d", "!!!.e30.c2ln", "e30", ".e30.c2ln",
			base64.RawURLEncoding.EncodeToString([]byte(`[]`)) + ".e30.c2ln",
			base64.RawURLEncoding.EncodeToString([]byte(`null`)) + ".e30.c2ln",
			base64.RawURLEncoding.EncodeToString([]byte(`"JWT"`)) + ".e30.c2ln",
			base64.StdEncoding.EncodeToString([]byte(`{"typ":"JWT"}`)) + ".e30.c2ln",
		} {
			_, err := ParseIdentityToken(ctx, token)
			require.ErrorIs(t, err, ErrInvalidToken, "%q", token)
		}
		// Control: with a header prefab can read, the same signer is believed.
		_, err := ParseIdentityToken(ctx, base64.RawURLEncoding.EncodeToString([]byte(`{"typ":"JWT"}`))+".e30.c2ln")
		require.NoError(t, err)
	})

	t.Run("nil claims without an error", func(t *testing.T) {
		signer.verifyClaims = func(*Claims) *Claims { return nil }
		defer func() { signer.verifyClaims = nil }()
		_, err := ParseIdentityToken(ctx, unsignedToken(jwtHeader, base))
		require.ErrorIs(t, err, ErrInvalidToken)
	})
}

func TestWithTokenSigner_verifierErrors(t *testing.T) {
	noKeyConfig(t)
	signer := &gullibleSigner{}
	p := initWithSigner(t, signer)
	ctx := pluginCtx(t, p, testAddress)
	token := mustToken(t, ctx, "s1")

	signer.verifyErr = fmt.Errorf("kms: signature mismatch")
	id, err := ParseIdentityToken(ctx, token)
	require.Error(t, err)
	assert.Equal(t, Identity{}, id)
	assert.Equal(t, codes.Unauthenticated, status.Code(err))
	require.ErrorIs(t, err, signer.verifyErr)

	// A signer built on the JWT library may report expiry itself.
	signer.verifyErr = fmt.Errorf("%w: %w", jwt.ErrTokenInvalidClaims, jwt.ErrTokenExpired)
	_, err = ParseIdentityToken(ctx, token)
	require.ErrorIs(t, err, ErrExpired)
}

func TestWithTokenSigner_whatIsIssuedMustBeAnIdentityToken(t *testing.T) {
	noKeyConfig(t)
	for name, output := range map[string]string{
		"opaque":          "not-a-jwt",
		"empty":           "",
		"two segments":    "e30.e30",
		"magic-link type": unsignedToken(map[string]any{"alg": "X", "typ": "magiclink+jwt"}, &Claims{}),
		"access token":    unsignedToken(map[string]any{"alg": "X", "typ": "at+jwt"}, &Claims{}),
	} {
		signer := &gullibleSigner{signOutput: &output}
		p := initWithSigner(t, signer)
		token, err := IdentityToken(pluginCtx(t, p, testAddress), someIdentity)
		require.Error(t, err, name)
		assert.Empty(t, token, name)
		assert.Equal(t, codes.Internal, status.Code(err), name)
	}
}

func TestWithTokenSigner_startup(t *testing.T) {
	key := newTestKey(t)

	// A nil pointer in the interface is not == nil. It used to get through
	// Init and panic on the first request.
	t.Run("nil signer", func(t *testing.T) {
		var typedNil *gullibleSigner
		for name, signer := range map[string]TokenSigner{
			"nil":            nil,
			"nil pointer":    typedNil,
			"nil func type":  signerFunc(nil),
			"nil map type":   signerMap(nil),
			"nil slice type": signerSlice(nil),
		} {
			noKeyConfig(t)
			p := Plugin(WithTokenSigner(signer), WithExpiration(time.Hour))
			err := p.Init(prefab.ContextWithEphemeralSigningKeys(initCtx(t)), &prefab.Registry{})
			require.ErrorContains(t, err, "auth.WithTokenSigner was called with a nil signer", name)
			require.NotPanics(t, func() {
				_, err = IdentityToken(pluginCtx(t, p, testAddress), someIdentity)
			}, name)
			require.ErrorIs(t, err, ErrNoSigningKey, name)
		}
	})

	t.Run("a signer that is a value, not a pointer, is accepted", func(t *testing.T) {
		noKeyConfig(t)
		p := Plugin(WithTokenSigner(valueSigner{}), WithExpiration(time.Hour))
		require.NoError(t, p.Init(initCtx(t), &prefab.Registry{}))
	})

	t.Run("combined with a key option", func(t *testing.T) {
		noKeyConfig(t)
		for _, opt := range []AuthOption{WithSigningKey(key), WithSigningKeys(key, newTestKey(t))} {
			for _, opts := range [][]AuthOption{{opt, WithTokenSigner(&gullibleSigner{})}, {WithTokenSigner(&gullibleSigner{}), opt}} {
				p := Plugin(append(opts, WithExpiration(time.Hour))...)
				err := p.Init(initCtx(t), &prefab.Registry{})
				require.ErrorContains(t, err, "auth.WithTokenSigner cannot be combined with auth.WithSigningKey")
				assert.Equal(t, codes.FailedPrecondition, status.Code(err))
			}
		}
	})

	t.Run("a configured key is not used, and that is logged", func(t *testing.T) {
		for _, configKey := range []string{"auth.signingKey", "auth.signingKeys"} {
			noKeyConfig(t)
			var value any = key
			if configKey == "auth.signingKeys" {
				value = []string{key}
			}
			setConfigForTest(t, configKey, value)
			rec := logtest.New()
			signer := &gullibleSigner{}
			p := Plugin(WithTokenSigner(signer), WithExpiration(time.Hour))
			require.NoError(t, p.Init(logging.With(t.Context(), rec.Logger()), &prefab.Registry{}))

			warnings := strings.Join(rec.Level("warn"), "\n")
			assert.Contains(t, warnings, configKey+" is set but not used")
			assert.NotContains(t, rec.String(), key)
			assert.False(t, p.UsesSigningKey([]byte(key)))

			ctx := pluginCtx(t, p, testAddress)
			token := mustToken(t, ctx, "s1")
			assert.Equal(t, "X-GULLIBLE", tokenHeaderForTest(t, token)["alg"])
			// A token signed with the unused HS256 key goes to the custom
			// signer like any other; the key ring is not consulted.
			_, err := ParseIdentityToken(ctx, mint070(t, key, payloadClaims(t, token)))
			require.NoError(t, err)
			assert.Equal(t, 1, signer.verified)
		}
	})

	t.Run("without the option the default signer is HS256 over the configured keys", func(t *testing.T) {
		noKeyConfig(t)
		p := Plugin(WithSigningKey(key), WithExpiration(time.Hour))
		require.NoError(t, p.Init(initCtx(t), &prefab.Registry{}))
		_, ok := p.resolvedSigner.(*hs256TokenSigner)
		assert.True(t, ok)
	})
}

// The default signer checks the signature only; verifyIdentityToken checks
// the claims. Used directly it must therefore not be mistaken for a full
// validation, and through ParseIdentityToken nothing is lost.
func TestHS256TokenSigner(t *testing.T) {
	a, b := newTestKey(t), newTestKey(t)
	signer, err := newHS256TokenSigner([]byte(a), []byte(b))
	require.NoError(t, err)

	token, err := signer.SignToken(t.Context(), &Claims{RegisteredClaims: jwt.RegisteredClaims{Subject: "u"}})
	require.NoError(t, err)
	header := tokenHeaderForTest(t, token)
	assert.Equal(t, "HS256", header["alg"])
	assert.Equal(t, "JWT", header["typ"])

	claims, err := signer.VerifyToken(t.Context(), token)
	require.NoError(t, err)
	assert.Equal(t, "u", claims.Subject)

	_, err = signer.VerifyToken(t.Context(), token[:len(token)-2]+"AA")
	require.ErrorIs(t, err, jwt.ErrTokenSignatureInvalid)

	_, err = newHS256TokenSigner()
	require.Error(t, err)
	_, err = newHS256TokenSigner([]byte(a), []byte(a))
	require.Error(t, err)
	assert.NotContains(t, err.Error(), a)
}

// Signers of kinds whose zero value is nil, and one whose zero value is not.
type (
	signerFunc  func()
	signerMap   map[string]string
	signerSlice []string
	valueSigner struct{}
)

func (signerFunc) SignToken(context.Context, *Claims) (string, error)    { return "", nil }
func (signerFunc) VerifyToken(context.Context, string) (*Claims, error)  { return nil, errNotASigner }
func (signerMap) SignToken(context.Context, *Claims) (string, error)     { return "", nil }
func (signerMap) VerifyToken(context.Context, string) (*Claims, error)   { return nil, errNotASigner }
func (signerSlice) SignToken(context.Context, *Claims) (string, error)   { return "", nil }
func (signerSlice) VerifyToken(context.Context, string) (*Claims, error) { return nil, errNotASigner }
func (valueSigner) SignToken(context.Context, *Claims) (string, error)   { return "", nil }
func (valueSigner) VerifyToken(context.Context, string) (*Claims, error) { return nil, errNotASigner }

var errNotASigner = fmt.Errorf("not a real signer")
