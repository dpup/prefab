package auth

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/dpup/prefab"
	"github.com/dpup/prefab/internal/keyring"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testAddress = "http://localhost:8000"

// newTestKey returns a fresh random signing key, hex encoded.
func newTestKey(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	_, err := rand.Read(b)
	require.NoError(t, err)
	return hex.EncodeToString(b)
}

// noKeyConfig removes every source of an identity token key from the global
// config, including the ephemeral opt-in that TestMain sets.
func noKeyConfig(t *testing.T) {
	t.Helper()
	bareConfig(t)
	setConfigForTest(t, "auth.signingKeys", nil)
}

// instance is one server instance: an initialized plugin with the given keys.
// Instances share a blocklist, as the instances of one deployment do.
func instance(t *testing.T, bl Blocklist, keys ...string) context.Context {
	t.Helper()
	p := Plugin(WithSigningKeys(keys...), WithExpiration(time.Hour), WithBlocklist(bl))
	require.NoError(t, p.Init(initCtx(t), &prefab.Registry{}))
	return pluginCtx(t, p, testAddress)
}

// mint070 signs claims exactly as v0.7.0 minted identity tokens: HS256, one
// key, no `kid` header.
func mint070(t *testing.T, key string, claims *Claims) string {
	t.Helper()
	token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte(key))
	require.NoError(t, err)
	return token
}

// parse070 verifies a token exactly as v0.7.0's verifyIdentityToken did, up
// to and including the `typ` check: one key, HS256 pinned, the library
// validating the registered claims.
func parse070(key, address, tokenString string) (*Claims, error) {
	token, err := jwt.ParseWithClaims(
		tokenString,
		&Claims{},
		func(*jwt.Token) (interface{}, error) { return []byte(key), nil },
		jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
		jwt.WithIssuer(address),
		jwt.WithAudience(address),
		jwt.WithLeeway(jwtLeeway),
		jwt.WithTimeFunc(timeFunc),
		jwt.WithIssuedAt(),
		jwt.WithExpirationRequired(),
	)
	if err != nil {
		return nil, err
	}
	if typ, present := token.Header["typ"]; present && typ != identityTokenType {
		return nil, ErrInvalidToken
	}
	claims, ok := token.Claims.(*Claims)
	if !ok || !token.Valid {
		return nil, ErrInvalidToken
	}
	return claims, nil
}

func tokenHeaderForTest(t *testing.T, token string) map[string]any {
	t.Helper()
	header, err := tokenHeader(token)
	require.NoError(t, err)
	return header
}

// The documented rotation: add the new key second, move it first, remove the
// old key. A session that began before the rotation works throughout the
// first two steps, on every instance, and ends only when its key is removed.
func TestKeyRotation_endToEnd(t *testing.T) {
	noKeyConfig(t)
	oldKey, newKey := newTestKey(t), newTestKey(t)
	bl := NewMemoryBlocklist()

	before := instance(t, bl, oldKey)        // every instance, before
	step1 := instance(t, bl, oldKey, newKey) // new key added, verifies only
	step2 := instance(t, bl, newKey, oldKey) // new key signs, old still verifies
	step3 := instance(t, bl, newKey)         // old key removed
	stale := instance(t, bl, oldKey)         // an instance not yet redeployed
	legacy := mint070(t, oldKey, unverifiedClaims(t, mustToken(t, before, "legacy")))

	oldToken := mustToken(t, before, "s-old")
	assert.Equal(t, keyring.KeyID([]byte(oldKey)), tokenHeaderForTest(t, oldToken)["kid"])

	// Step 1 is deployed instance by instance: some sign and verify with
	// [old], some with [old, new]. Both still sign with the old key, so every
	// token works everywhere.
	step1Token := mustToken(t, step1, "s-step1")
	assert.Equal(t, keyring.KeyID([]byte(oldKey)), tokenHeaderForTest(t, step1Token)["kid"], "the first key signs")
	for _, token := range []string{oldToken, step1Token, legacy} {
		for _, ctx := range []context.Context{before, step1, stale} {
			_, err := ParseIdentityToken(ctx, token)
			require.NoError(t, err)
		}
	}

	// Step 2, also instance by instance: some are [old, new], some
	// [new, old]. New tokens are signed with the new key and every instance
	// already verifies it, which is why step 1 comes first.
	step2Token := mustToken(t, step2, "s-step2")
	assert.Equal(t, keyring.KeyID([]byte(newKey)), tokenHeaderForTest(t, step2Token)["kid"])
	for _, token := range []string{oldToken, step1Token, step2Token, legacy} {
		for _, ctx := range []context.Context{step1, step2} {
			id, err := ParseIdentityToken(ctx, token)
			require.NoError(t, err)
			assert.Equal(t, "1", id.Subject)
		}
	}
	// Skipping step 1 is what breaks: an instance that has only the old key
	// refuses what a [new, old] instance signs.
	_, err := ParseIdentityToken(stale, step2Token)
	require.ErrorIs(t, err, jwt.ErrTokenSignatureInvalid)

	// Step 3: the old key is gone, and so is everything it signed, with or
	// without a key ID. What the new key signed carries on.
	for _, token := range []string{oldToken, step1Token, legacy} {
		_, err := ParseIdentityToken(step3, token)
		require.Error(t, err)
		require.ErrorIs(t, err, jwt.ErrTokenSignatureInvalid)
		assert.Equal(t, "token signature is invalid: signature is invalid", err.Error())
	}
	_, err = ParseIdentityToken(step3, step2Token)
	require.NoError(t, err)
	_, err = ParseIdentityToken(step2, mustToken(t, step3, "s-step3"))
	require.NoError(t, err)
}

func mustToken(t *testing.T, ctx context.Context, sessionID string) string {
	t.Helper()
	token, err := IdentityToken(ctx, Identity{Subject: "1", Provider: "test", SessionID: sessionID, AuthTime: time.Now()})
	require.NoError(t, err)
	return token
}

// Rolling deploy of the upgrade itself: an instance still running v0.7.0
// accepts what the new code mints with the same single key, and the new code
// accepts what v0.7.0 minted.
func TestIdentityToken_interoperatesWith070(t *testing.T) {
	noKeyConfig(t)
	key := newTestKey(t)

	// Configured the v0.7.0 way: one string.
	p := Plugin(WithSigningKey(key), WithExpiration(time.Hour))
	require.NoError(t, p.Init(initCtx(t), &prefab.Registry{}))
	ctx := pluginCtx(t, p, testAddress)

	token := mustToken(t, ctx, "s1")
	header := tokenHeaderForTest(t, token)
	assert.Equal(t, map[string]any{"alg": "HS256", "typ": "JWT", "kid": keyring.KeyID([]byte(key))}, header)

	claims, err := parse070(key, testAddress, token)
	require.NoError(t, err, "v0.7.0 must accept a token that carries a kid")
	assert.Equal(t, "1", claims.Subject)
	assert.Equal(t, "s1", claims.ID)
	assert.Equal(t, jwt.ClaimStrings{testAddress}, claims.Audience)
	assert.Equal(t, testAddress, claims.Issuer)

	// The claims are what v0.7.0 minted, nothing added or renamed.
	var payload map[string]any
	seg, err := jwt.NewParser().DecodeSegment(strings.Split(token, ".")[1])
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(seg, &payload))
	var payload070 map[string]any
	seg, err = jwt.NewParser().DecodeSegment(strings.Split(mint070(t, key, unverifiedClaims(t, token)), ".")[1])
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(seg, &payload070))
	assert.Equal(t, payload070, payload)

	// And the other direction.
	id, err := ParseIdentityToken(ctx, mint070(t, key, unverifiedClaims(t, token)))
	require.NoError(t, err)
	assert.Equal(t, "s1", id.SessionID)

	// The key plugins can ask for is still the configured one.
	got, err := SigningKeyFromContext(ctx)
	require.NoError(t, err)
	assert.Equal(t, []byte(key), got)
}

// Whichever key verified a token, and whether or not the token named it, the
// claims are checked as they always were.
func TestKeyRotation_claimChecksApplyToEveryKey(t *testing.T) {
	noKeyConfig(t)
	oldKey, newKey := newTestKey(t), newTestKey(t)
	bl := NewMemoryBlocklist()
	ctx := instance(t, bl, newKey, oldKey)
	base := unverifiedClaims(t, mustToken(t, ctx, "base"))

	signers := map[string]func(c *Claims, typ any) string{
		"first key, kid": func(c *Claims, typ any) string { return signWithHeader(t, newKey, c, typ, true) },
		"old key, kid":   func(c *Claims, typ any) string { return signWithHeader(t, oldKey, c, typ, true) },
		"old key, no kid (v0.7.0)": func(c *Claims, typ any) string {
			return signWithHeader(t, oldKey, c, typ, false)
		},
		"first key, no kid": func(c *Claims, typ any) string { return signWithHeader(t, newKey, c, typ, false) },
	}
	for name, sign := range signers {
		t.Run(name, func(t *testing.T) {
			with := func(fn func(*Claims)) *Claims {
				c := *base
				c.ID = "jti-" + newTestKey(t)[:8]
				fn(&c)
				return &c
			}

			_, err := ParseIdentityToken(ctx, sign(with(func(*Claims) {}), "JWT"))
			require.NoError(t, err, "control")

			_, err = ParseIdentityToken(ctx, sign(with(func(c *Claims) {
				c.ExpiresAt = jwt.NewNumericDate(time.Now().Add(-time.Hour))
			}), "JWT"))
			require.ErrorIs(t, err, ErrExpired)

			_, err = ParseIdentityToken(ctx, sign(with(func(c *Claims) { c.ExpiresAt = nil }), "JWT"))
			require.Error(t, err, "exp is required")

			_, err = ParseIdentityToken(ctx, sign(with(func(c *Claims) {
				c.IssuedAt = jwt.NewNumericDate(time.Now().Add(time.Hour))
			}), "JWT"))
			require.Error(t, err, "issued in the future")

			_, err = ParseIdentityToken(ctx, sign(with(func(c *Claims) {
				c.Audience = jwt.ClaimStrings{"https://other.example.com"}
			}), "JWT"))
			require.Error(t, err, "audience")

			_, err = ParseIdentityToken(ctx, sign(with(func(c *Claims) { c.Issuer = "https://other.example.com" }), "JWT"))
			require.Error(t, err, "issuer")

			_, err = ParseIdentityToken(ctx, sign(with(func(c *Claims) { c.Subject = "" }), "JWT"))
			require.ErrorIs(t, err, ErrInvalidToken)

			_, err = ParseIdentityToken(ctx, sign(with(func(c *Claims) { c.ID = "" }), "JWT"))
			require.ErrorIs(t, err, ErrInvalidToken)

			_, err = ParseIdentityToken(ctx, sign(with(func(c *Claims) { c.ID = "magiclink:abc" }), "JWT"))
			require.ErrorIs(t, err, ErrInvalidToken)

			_, err = ParseIdentityToken(ctx, sign(with(func(c *Claims) { c.Provider = "" }), "JWT"))
			require.ErrorIs(t, err, ErrInvalidToken)

			_, err = ParseIdentityToken(ctx, sign(with(func(c *Claims) { c.AuthTime = nil }), "JWT"))
			require.ErrorIs(t, err, ErrInvalidToken)

			_, err = ParseIdentityToken(ctx, sign(with(func(*Claims) {}), "magiclink+jwt"))
			require.ErrorIs(t, err, ErrInvalidToken, "token type")

			revoked := with(func(*Claims) {})
			_, err = Block(ctx, revoked.ID, time.Now().Add(time.Hour))
			require.NoError(t, err)
			_, err = ParseIdentityToken(ctx, sign(revoked, "JWT"))
			require.ErrorIs(t, err, ErrRevoked)
		})
	}
}

// signWithHeader signs claims with HS256 and key, with the given typ and
// with or without the key's ID.
func signWithHeader(t *testing.T, key string, claims *Claims, typ any, withKid bool) string {
	t.Helper()
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	token.Header["typ"] = typ
	if withKid {
		token.Header["kid"] = keyring.KeyID([]byte(key))
	}
	out, err := token.SignedString([]byte(key))
	require.NoError(t, err)
	return out
}

// The header attacks, through the real entry point and with valid claims so
// that only the header or signature can be the reason for a refusal.
func TestParseIdentityToken_keyIDAndAlgorithmAttacks(t *testing.T) {
	noKeyConfig(t)
	keyA, keyB, keyC := newTestKey(t), newTestKey(t), newTestKey(t)
	ctx := instance(t, NewMemoryBlocklist(), keyA, keyB)
	claims := unverifiedClaims(t, mustToken(t, ctx, "s1"))
	kidA, kidB, kidC := keyring.KeyID([]byte(keyA)), keyring.KeyID([]byte(keyB)), keyring.KeyID([]byte(keyC))

	sign := func(method jwt.SigningMethod, key any, header map[string]any) string {
		token := jwt.NewWithClaims(method, claims)
		for k, v := range header {
			token.Header[k] = v
		}
		out, err := token.SignedString(key)
		require.NoError(t, err)
		return out
	}
	hs256 := jwt.SigningMethodHS256

	// Controls.
	for name, token := range map[string]string{
		"A, kid A":  sign(hs256, []byte(keyA), map[string]any{"kid": kidA}),
		"B, kid B":  sign(hs256, []byte(keyB), map[string]any{"kid": kidB}),
		"A, no kid": sign(hs256, []byte(keyA), nil),
		"B, no kid": sign(hs256, []byte(keyB), nil),
	} {
		_, err := ParseIdentityToken(ctx, token)
		require.NoError(t, err, name)
	}

	// A kid is a hint. One that prefab did not derive (an application that
	// signs with auth.SigningKeyFromContext and a library that sets its own
	// kid, as v0.7.0 allowed) does not select a key, and does not get a token
	// refused either: the token is checked against every configured key.
	foreignKids := map[string]any{
		"ID of a key that is not configured": kidC,
		"an application's key name":          "primary-2026",
		"empty":                              "",
		"null":                               nil,
		"number":                             0,
		"list":                               []string{kidA},
		"object":                             map[string]string{"id": kidA},
		"huge":                               strings.Repeat(kidA, 100_000),
		"with a NUL":                         kidA + "\x00",
		"the key itself":                     keyA,
	}
	for name, kid := range foreignKids {
		for signer, key := range map[string]string{"A": keyA, "B": keyB} {
			_, err := ParseIdentityToken(ctx, sign(hs256, []byte(key), map[string]any{"kid": kid}))
			require.NoError(t, err, "foreign kid (%s), signed by configured key %s", name, signer)
		}
		_, err := ParseIdentityToken(ctx, sign(hs256, []byte(keyC), map[string]any{"kid": kid}))
		require.ErrorIs(t, err, jwt.ErrTokenSignatureInvalid, "foreign kid (%s), signed by a key that is not configured", name)
		_, err = ParseIdentityToken(ctx, sign(jwt.SigningMethodHS512, []byte(keyA), map[string]any{"kid": kid}))
		require.Error(t, err, "foreign kid (%s), HS512", name)
		_, err = ParseIdentityToken(ctx, sign(jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType, map[string]any{"kid": kid}))
		require.Error(t, err, "foreign kid (%s), none", name)
	}

	refused := map[string]string{
		"kid A, signed by B":         sign(hs256, []byte(keyB), map[string]any{"kid": kidA}),
		"kid B, signed by A":         sign(hs256, []byte(keyA), map[string]any{"kid": kidB}),
		"unknown kid, unknown key":   sign(hs256, []byte(keyC), map[string]any{"kid": kidC}),
		"no kid, unknown key":        sign(hs256, []byte(keyC), nil),
		"kid A, unknown key":         sign(hs256, []byte(keyC), map[string]any{"kid": kidA}),
		"jwk header with the key":    sign(hs256, []byte(keyC), map[string]any{"jwk": map[string]string{"kty": "oct", "k": keyC}}),
		"jku header":                 sign(hs256, []byte(keyC), map[string]any{"jku": "https://attacker.example/keys", "kid": kidC}),
		"x5u header":                 sign(hs256, []byte(keyC), map[string]any{"x5u": "https://attacker.example/cert"}),
		"HS384, key A, no kid":       sign(jwt.SigningMethodHS384, []byte(keyA), nil),
		"HS384, key A, kid A":        sign(jwt.SigningMethodHS384, []byte(keyA), map[string]any{"kid": kidA}),
		"HS512, key A, no kid":       sign(jwt.SigningMethodHS512, []byte(keyA), nil),
		"HS512, key B, kid B":        sign(jwt.SigningMethodHS512, []byte(keyB), map[string]any{"kid": kidB}),
		"none, no kid":               sign(jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType, nil),
		"none, kid A":                sign(jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType, map[string]any{"kid": kidA}),
		"none, unknown kid":          sign(jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType, map[string]any{"kid": kidC}),
		"signature stripped, kid A":  stripSignature(sign(hs256, []byte(keyA), map[string]any{"kid": kidA})),
		"signature stripped, no kid": stripSignature(sign(hs256, []byte(keyA), nil)),
		"signature of another token": swapSignature(sign(hs256, []byte(keyA), map[string]any{"kid": kidA}), mustToken(t, ctx, "s2")),
		"kid used as the signature":  stripSignature(sign(hs256, []byte(keyA), map[string]any{"kid": kidA})) + kidA,
	}
	for name, token := range refused {
		id, err := ParseIdentityToken(ctx, token)
		require.Error(t, err, name)
		assert.Equal(t, Identity{}, id, name)
		require.ErrorIs(t, err, jwt.ErrTokenSignatureInvalid, name)

		// The same through the request path: nobody is signed in.
		_, err = IdentityFromContext(metadataCtx(ctx, "authorization", "Bearer "+token))
		require.Error(t, err, name)
	}
}

func stripSignature(token string) string {
	return token[:strings.LastIndex(token, ".")+1]
}

func swapSignature(token, other string) string {
	return stripSignature(token) + other[strings.LastIndex(other, ".")+1:]
}

func TestAuthPluginInit_signingKeyLists(t *testing.T) {
	a, b := newTestKey(t), newTestKey(t)
	initWith := func(t *testing.T, opts ...AuthOption) (*AuthPlugin, error) {
		t.Helper()
		p := Plugin(append([]AuthOption{WithExpiration(time.Hour)}, opts...)...)
		return p, p.Init(initCtx(t), &prefab.Registry{})
	}
	signsWith := func(t *testing.T, p *AuthPlugin, key string) {
		t.Helper()
		token := mustToken(t, pluginCtx(t, p, testAddress), "s")
		_, err := parse070(key, testAddress, token)
		require.NoError(t, err, "not signed with the expected key")
	}
	verifies := func(t *testing.T, p *AuthPlugin, key string) error {
		t.Helper()
		ctx := pluginCtx(t, p, testAddress)
		claims := unverifiedClaims(t, mustToken(t, ctx, "s"))
		_, err := ParseIdentityToken(ctx, mint070(t, key, claims))
		return err
	}

	t.Run("config: a single string, as in v0.7.0", func(t *testing.T) {
		noKeyConfig(t)
		setConfigForTest(t, "auth.signingKey", a)
		p, err := initWith(t)
		require.NoError(t, err)
		signsWith(t, p, a)
		require.Error(t, verifies(t, p, b))
	})

	t.Run("config: a single string with a comma is one key", func(t *testing.T) {
		noKeyConfig(t)
		setConfigForTest(t, "auth.signingKey", a+","+b)
		p, err := initWith(t)
		require.NoError(t, err)
		signsWith(t, p, a+","+b)
		require.Error(t, verifies(t, p, a))
		require.Error(t, verifies(t, p, b))
	})

	// v0.7.0 starts with such a value, as the single key "[<a> <b>]". Here
	// it stops the server, with or without ephemeral keys, and the error
	// names the key that does take a list.
	t.Run("config: a list under auth.signingKey is refused", func(t *testing.T) {
		for _, value := range []any{[]any{a, b}, []string{a, b}, []any{a}, []any{}, map[string]any{"current": a}} {
			for _, ephemeral := range []bool{false, true} {
				noKeyConfig(t)
				setConfigForTest(t, "auth.signingKey", value)
				ctx := initCtx(t)
				if ephemeral {
					ctx = prefab.ContextWithEphemeralSigningKeys(ctx)
				}
				p := Plugin(WithExpiration(time.Hour))
				err := p.Init(ctx, &prefab.Registry{})
				require.ErrorContains(t, err, "auth.signingKey must be a single string")
				require.ErrorContains(t, err, "use auth.signingKeys (environment variable PF__AUTH__SIGNING_KEYS)")
				assert.NotContains(t, err.Error(), a)
				_, err = IdentityToken(pluginCtx(t, p, testAddress), someIdentity)
				require.ErrorIs(t, err, ErrNoSigningKey)
			}
		}
	})

	t.Run("config: a list under auth.signingKeys", func(t *testing.T) {
		noKeyConfig(t)
		setConfigForTest(t, "auth.signingKeys", []any{a, b})
		p, err := initWith(t)
		require.NoError(t, err)
		signsWith(t, p, a)
		require.NoError(t, verifies(t, p, b))
		require.Error(t, verifies(t, p, newTestKey(t)))
	})

	t.Run("config: auth.signingKeys", func(t *testing.T) {
		noKeyConfig(t)
		setConfigForTest(t, "auth.signingKeys", []string{b, a})
		p, err := initWith(t)
		require.NoError(t, err)
		signsWith(t, p, b)
		require.NoError(t, verifies(t, p, a))
	})

	t.Run("config: both keys set", func(t *testing.T) {
		noKeyConfig(t)
		setConfigForTest(t, "auth.signingKey", a)
		setConfigForTest(t, "auth.signingKeys", []string{b, a})
		p, err := initWith(t)
		require.ErrorContains(t, err, "both auth.signingKey (PF__AUTH__SIGNING_KEY) and auth.signingKeys (PF__AUTH__SIGNING_KEYS) are set")
		_, err = IdentityToken(pluginCtx(t, p, testAddress), someIdentity)
		require.ErrorIs(t, err, ErrNoSigningKey)
	})

	t.Run("option: overrides the configuration", func(t *testing.T) {
		noKeyConfig(t)
		setConfigForTest(t, "auth.signingKeys", []string{newTestKey(t)})
		p, err := initWith(t, WithSigningKeys(a, b))
		require.NoError(t, err)
		signsWith(t, p, a)
		require.NoError(t, verifies(t, p, b))
		assert.True(t, p.UsesSigningKey([]byte(a)))
		assert.True(t, p.UsesSigningKey([]byte(b)), "a key that only verifies is still an identity token key")
		assert.False(t, p.UsesSigningKey([]byte(newTestKey(t))))

		key, err := SigningKeyFromContext(pluginCtx(t, p, testAddress))
		require.NoError(t, err)
		assert.Equal(t, []byte(a), key, "the key that signs")
	})

	t.Run("option: one key is WithSigningKey", func(t *testing.T) {
		noKeyConfig(t)
		p, err := initWith(t, WithSigningKeys(a))
		require.NoError(t, err)
		signsWith(t, p, a)
	})

	t.Run("bad lists stop the server, with or without ephemeral keys", func(t *testing.T) {
		var tooMany []string
		for range prefab.MaxSigningKeys + 1 {
			tooMany = append(tooMany, newTestKey(t))
		}
		bad := map[string]struct {
			keys []string
			want string
		}{
			"empty list":      {nil, "signing key list is empty"},
			"empty entry":     {[]string{a, ""}, "key 2 of 2 in the identity token signing key list is blank"},
			"blank first":     {[]string{" ", a}, "key 1 of 2 in the identity token signing key list is blank"},
			"short entry":     {[]string{a, "helloworld"}, "key 2 of 2 in the identity token signing key list is 10 bytes"},
			"sample entry":    {[]string{a, "dev-only-auth-key-replace-with-32-random-bytes"}, "key 2 of 2"},
			"filler entry":    {[]string{strings.Repeat("k", 32), a}, "key 1 of 2"},
			"duplicate":       {[]string{a, b, a}, "keys 1 and 3 in the identity token signing key list are the same key"},
			"hmac-equivalent": {[]string{a[:40], a[:40] + "\x00"}, "are the same key"},
			"too many":        {tooMany, "at most 8 are allowed"},
		}
		for name, tt := range bad {
			for _, ephemeral := range []bool{false, true} {
				noKeyConfig(t)
				ctx := initCtx(t)
				if ephemeral {
					ctx = prefab.ContextWithEphemeralSigningKeys(ctx)
				}

				p := Plugin(WithSigningKeys(tt.keys...), WithExpiration(time.Hour))
				err := p.Init(ctx, &prefab.Registry{})
				require.ErrorContains(t, err, tt.want, name)
				assert.NotContains(t, err.Error(), a, name)
				_, err = IdentityToken(pluginCtx(t, p, testAddress), someIdentity)
				require.ErrorIs(t, err, ErrNoSigningKey, name)

				// The same list from the configuration, as a file gives it and as
				// the environment does.
				items := make([]any, len(tt.keys))
				for i, k := range tt.keys {
					items[i] = k
				}
				setConfigForTest(t, "auth.signingKeys", items)
				p = Plugin(WithExpiration(time.Hour))
				require.ErrorContains(t, p.Init(ctx, &prefab.Registry{}), tt.want, name)

				setConfigForTest(t, "auth.signingKeys", append([]string{}, tt.keys...))
				p = Plugin(WithExpiration(time.Hour))
				require.ErrorContains(t, p.Init(ctx, &prefab.Registry{}), tt.want, name)
				_, err = IdentityToken(pluginCtx(t, p, testAddress), someIdentity)
				require.ErrorIs(t, err, ErrNoSigningKey, name)
			}
		}
	})

	t.Run("ephemeral mode generates one key", func(t *testing.T) {
		noKeyConfig(t)
		p := Plugin(WithExpiration(time.Hour))
		require.NoError(t, p.Init(prefab.ContextWithEphemeralSigningKeys(initCtx(t)), &prefab.Registry{}))
		assert.Equal(t, 1, p.resolvedSigningKeys.Len())
		assert.Len(t, p.resolvedSigningKeys.SigningKey(), prefab.MinSigningKeyBytes)
	})
}

const keyListEnvHelperVar = "PREFAB_TEST_KEY_LIST_ENV_HELPER"

// TestSigningKeysFromEnvironmentHelper runs in a child process, see
// TestSigningKeysFromEnvironment.
func TestSigningKeysFromEnvironmentHelper(t *testing.T) {
	if os.Getenv(keyListEnvHelperVar) != "1" {
		t.Skip("helper process for TestSigningKeysFromEnvironment")
	}
	out := map[string]any{}
	p := Plugin(WithExpiration(time.Hour))
	if err := p.Init(initCtx(t), &prefab.Registry{}); err != nil {
		out["error"] = err.Error()
	} else {
		ctx := pluginCtx(t, p, testAddress)
		token := mustToken(t, ctx, "s1")
		out["kid"] = tokenHeaderForTest(t, token)["kid"]
		claims := unverifiedClaims(t, token)
		var accepted []string
		for _, key := range strings.Split(os.Getenv("PREFAB_TEST_CANDIDATE_KEYS"), "|") {
			if _, err := ParseIdentityToken(ctx, mint070(t, key, claims)); err == nil {
				accepted = append(accepted, key)
			}
		}
		out["accepted"] = accepted
	}
	b, err := json.Marshal(out)
	require.NoError(t, err)
	os.Stdout.WriteString("\n<<<" + string(b) + ">>>\n")
}

// The environment, loaded the way a real process loads it: in the core
// package's init(), before the auth plugin has registered its keys.
func TestSigningKeysFromEnvironment(t *testing.T) {
	a, b, c := newTestKey(t), newTestKey(t), newTestKey(t)
	withComma := a[:40] + "," + b[:40]

	run := func(t *testing.T, env ...string) map[string]any {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestSigningKeysFromEnvironmentHelper$", "-test.v")
		cmd.Env = append(os.Environ(), keyListEnvHelperVar+"=1",
			"PREFAB_TEST_CANDIDATE_KEYS="+strings.Join([]string{a, b, c, withComma}, "|"))
		cmd.Env = append(cmd.Env, env...)
		raw, err := cmd.CombinedOutput()
		require.NoError(t, err, string(raw))
		s := string(raw)
		start, end := strings.Index(s, "<<<"), strings.LastIndex(s, ">>>")
		require.True(t, start >= 0 && end > start, "no result in helper output:\n%s", s)
		var got map[string]any
		require.NoError(t, json.Unmarshal([]byte(s[start+3:end]), &got))
		return got
	}
	kid := func(key string) string { return keyring.KeyID([]byte(key)) }

	t.Run("PF__AUTH__SIGNING_KEY is one key", func(t *testing.T) {
		got := run(t, "PF__AUTH__SIGNING_KEY="+a)
		assert.Equal(t, kid(a), got["kid"])
		assert.Equal(t, []any{a}, got["accepted"])
	})

	t.Run("PF__AUTH__SIGNING_KEY with a comma is still one key", func(t *testing.T) {
		got := run(t, "PF__AUTH__SIGNING_KEY="+withComma)
		assert.Equal(t, kid(withComma), got["kid"])
		assert.Equal(t, []any{withComma}, got["accepted"])
	})

	t.Run("PF__AUTH__SIGNING_KEYS is a list", func(t *testing.T) {
		got := run(t, "PF__AUTH__SIGNING_KEYS="+b+","+a)
		assert.Equal(t, kid(b), got["kid"], "the first key signs")
		assert.ElementsMatch(t, []any{a, b}, got["accepted"])

		got = run(t, "PF__AUTH__SIGNING_KEYS= "+a+" , "+b+" ")
		assert.Equal(t, kid(a), got["kid"])
		assert.ElementsMatch(t, []any{a, b}, got["accepted"])

		got = run(t, "PF__AUTH__SIGNING_KEYS="+c)
		assert.Equal(t, kid(c), got["kid"])
		assert.Equal(t, []any{c}, got["accepted"])
	})

	t.Run("an empty item is refused, not skipped", func(t *testing.T) {
		for _, value := range []string{"," + a, a + ",", a + ",," + b, ""} {
			got := run(t, "PF__AUTH__SIGNING_KEYS="+value, "PF__SERVER__EPHEMERAL_SIGNING_KEYS=true")
			require.Contains(t, got, "error", value)
			assert.Contains(t, got["error"], "identity token signing key list", value)
			assert.NotContains(t, got["error"], a, value)
		}
	})

	t.Run("a weak or repeated item is refused", func(t *testing.T) {
		got := run(t, "PF__AUTH__SIGNING_KEYS="+a+",changeme")
		assert.Contains(t, got["error"], "key 2 of 2 in the identity token signing key list is 8 bytes")
		got = run(t, "PF__AUTH__SIGNING_KEYS="+a+","+a)
		assert.Contains(t, got["error"], "are the same key")
	})

	t.Run("both variables set", func(t *testing.T) {
		got := run(t, "PF__AUTH__SIGNING_KEY="+a, "PF__AUTH__SIGNING_KEYS="+b+","+a)
		assert.Contains(t, got["error"], "both auth.signingKey (PF__AUTH__SIGNING_KEY) and auth.signingKeys (PF__AUTH__SIGNING_KEYS) are set")
	})
}
