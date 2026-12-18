package magiclink

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/dpup/prefab"
	"github.com/dpup/prefab/internal/config"
	"github.com/dpup/prefab/internal/keyring"
	"github.com/dpup/prefab/plugins/auth"
	"github.com/dpup/prefab/plugins/email"
	"github.com/dpup/prefab/plugins/templates"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newTestKey(t *testing.T) []byte {
	t.Helper()
	b := make([]byte, 32)
	_, err := rand.Read(b)
	require.NoError(t, err)
	return []byte(hex.EncodeToString(b))
}

// noKeyConfig removes every source of a magic-link or identity token key
// from the global config, and the ephemeral opt-in.
func noKeyConfig(t *testing.T) {
	t.Helper()
	bareConfig(t)
	for _, key := range []string{"auth.magiclink.signingKeys", "auth.signingKey", "auth.signingKeys"} {
		setConfigForTest(t, key, nil)
	}
}

// registryWithAuthKeys returns the plugin's dependencies, with an auth plugin
// that has been initialized with the given identity token keys.
func registryWithAuthKeys(t *testing.T, authKeys ...[]byte) *prefab.Registry {
	t.Helper()
	keys := make([]string, len(authKeys))
	for i, k := range authKeys {
		keys[i] = string(k)
	}
	ap := auth.Plugin(auth.WithSigningKeys(keys...), auth.WithExpiration(time.Hour))
	require.NoError(t, ap.Init(t.Context(), &prefab.Registry{}))
	registry := &prefab.Registry{}
	registry.Register(ap)
	registry.Register(email.Plugin())
	registry.Register(templates.Plugin())
	return registry
}

// linkInstance is one server instance's magic-link plugin, initialized with
// the given keys.
func linkInstance(t *testing.T, keys ...[]byte) *MagicLinkPlugin {
	t.Helper()
	p := Plugin(WithSigningKeys(keys...), WithExpiration(15*time.Minute))
	require.NoError(t, p.Init(t.Context(), registryWithAuthKeys(t, newTestKey(t))))
	return p
}

func linkClaims() *Claims {
	return &Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        uuid.NewString(),
			Audience:  jwt.ClaimStrings{jwtAudience},
			Issuer:    jwtIssuer,
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(15 * time.Minute)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
		},
		Email: "user@example.com",
	}
}

// parse070 verifies a magic-link token exactly as v0.7.0 did, up to and
// including the `typ` check: one key and HS256.
func parse070(key []byte, tokenString string) error {
	token, err := jwt.ParseWithClaims(
		tokenString,
		&Claims{},
		func(*jwt.Token) (interface{}, error) { return key, nil },
		jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
		jwt.WithIssuer(jwtIssuer),
		jwt.WithAudience(jwtAudience),
		jwt.WithLeeway(jwtLeeway),
		jwt.WithIssuedAt(),
		jwt.WithExpirationRequired(),
	)
	if err != nil {
		return err
	}
	if typ, _ := token.Header["typ"].(string); typ != jwtType || !token.Valid {
		return jwt.ErrTokenUnverifiable
	}
	return nil
}

func header(t *testing.T, token string) map[string]any {
	t.Helper()
	parsed, _, err := jwt.NewParser().ParseUnverified(token, &Claims{})
	require.NoError(t, err)
	return parsed.Header
}

func TestKeyRotation_endToEnd(t *testing.T) {
	noKeyConfig(t)
	oldKey, newKey := newTestKey(t), newTestKey(t)

	before := linkInstance(t, oldKey)
	step1 := linkInstance(t, oldKey, newKey)
	step2 := linkInstance(t, newKey, oldKey)
	step3 := linkInstance(t, newKey)

	mint := func(p *MagicLinkPlugin) string {
		token, err := p.generateToken("user@example.com")
		require.NoError(t, err)
		return token
	}
	oldLink := mint(before)
	legacyLink := signLink(t, jwt.SigningMethodHS256, oldKey, linkClaims()) // as v0.7.0 signed it: no kid
	step1Link := mint(step1)
	step2Link := mint(step2)

	assert.Equal(t, keyring.KeyID(oldKey), header(t, oldLink)["kid"])
	assert.Equal(t, jwtType, header(t, oldLink)["typ"])
	assert.NotContains(t, header(t, legacyLink), "kid")
	assert.Equal(t, keyring.KeyID(oldKey), header(t, step1Link)["kid"], "the first key signs")
	assert.Equal(t, keyring.KeyID(newKey), header(t, step2Link)["kid"])

	// Steps 1 and 2: links already in inboxes keep working on every instance.
	for _, p := range []*MagicLinkPlugin{before, step1, step2} {
		for _, link := range []string{oldLink, legacyLink, step1Link} {
			id, err := p.parseToken(link)
			require.NoError(t, err)
			assert.Equal(t, "user@example.com", id.Email)
		}
	}
	// A link signed with the new key is good wherever the new key is listed,
	// which after step 1 is everywhere.
	for _, p := range []*MagicLinkPlugin{step1, step2, step3} {
		_, err := p.parseToken(step2Link)
		require.NoError(t, err)
	}
	_, err := before.parseToken(step2Link)
	require.Error(t, err, "an instance that skipped step 1 cannot verify the new key")

	// Step 3: the old key is removed, and its links stop working.
	for _, link := range []string{oldLink, legacyLink, step1Link} {
		_, err := step3.parseToken(link)
		require.Error(t, err)
		require.ErrorIs(t, err, jwt.ErrTokenSignatureInvalid)
	}
}

// An instance still on v0.7.0 accepts a link minted by the new code with the
// same key, and the new code accepts v0.7.0's links.
func TestMagicLinkToken_interoperatesWith070(t *testing.T) {
	noKeyConfig(t)
	key := newTestKey(t)
	p := Plugin(WithSigningKey(key), WithExpiration(15*time.Minute))
	require.NoError(t, p.Init(t.Context(), registryWithAuthKeys(t, newTestKey(t))))

	link, err := p.generateToken("user@example.com")
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"alg": "HS256", "typ": jwtType, "kid": keyring.KeyID(key)}, header(t, link))
	require.NoError(t, parse070(key, link))

	_, err = p.parseToken(signLink(t, jwt.SigningMethodHS256, key, linkClaims()))
	require.NoError(t, err)
}

func TestParseToken_keyIDAndAlgorithmAttacks(t *testing.T) {
	noKeyConfig(t)
	keyA, keyB, keyC := newTestKey(t), newTestKey(t), newTestKey(t)
	p := linkInstance(t, keyA, keyB)
	kidA, kidB, kidC := keyring.KeyID(keyA), keyring.KeyID(keyB), keyring.KeyID(keyC)

	sign := func(method jwt.SigningMethod, key any, hdr map[string]any) string {
		token := jwt.NewWithClaims(method, linkClaims())
		token.Header["typ"] = jwtType
		for k, v := range hdr {
			token.Header[k] = v
		}
		out, err := token.SignedString(key)
		require.NoError(t, err)
		return out
	}
	hs256 := jwt.SigningMethodHS256

	for name, token := range map[string]string{
		"A, kid A":  sign(hs256, keyA, map[string]any{"kid": kidA}),
		"B, kid B":  sign(hs256, keyB, map[string]any{"kid": kidB}),
		"A, no kid": sign(hs256, keyA, nil),
		"B, no kid": sign(hs256, keyB, nil),
	} {
		_, err := p.parseToken(token)
		require.NoError(t, err, name)
	}

	// A kid that is not the ID of a configured key is a hint that does not
	// help: the token is checked against every key, as a token without a kid
	// is. It verifies only if a configured key signed it.
	for name, kid := range map[string]any{
		"ID of a key that is not configured": kidC,
		"empty":                              "",
		"null":                               nil,
		"number":                             1,
		"list":                               []string{kidA},
		"huge":                               strings.Repeat("k", 1<<20),
	} {
		for _, key := range [][]byte{keyA, keyB} {
			_, err := p.parseToken(sign(hs256, key, map[string]any{"kid": kid}))
			require.NoError(t, err, "foreign kid (%s), signed by a configured key", name)
		}
		_, err := p.parseToken(sign(hs256, keyC, map[string]any{"kid": kid}))
		require.ErrorIs(t, err, jwt.ErrTokenSignatureInvalid, "foreign kid (%s), signed by another key", name)
	}

	for name, token := range map[string]string{
		"kid A, signed by B":  sign(hs256, keyB, map[string]any{"kid": kidA}),
		"kid B, signed by A":  sign(hs256, keyA, map[string]any{"kid": kidB}),
		"unknown kid and key": sign(hs256, keyC, map[string]any{"kid": kidC}),
		"no kid, unknown key": sign(hs256, keyC, nil),
		"foreign kid, HS512":  sign(jwt.SigningMethodHS512, keyA, map[string]any{"kid": "theirs"}),
		"foreign kid, none":   sign(jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType, map[string]any{"kid": "theirs"}),
		"HS384, no kid":       sign(jwt.SigningMethodHS384, keyA, nil),
		"HS384, kid A":        sign(jwt.SigningMethodHS384, keyA, map[string]any{"kid": kidA}),
		"HS512, no kid":       sign(jwt.SigningMethodHS512, keyA, nil),
		"HS512, kid B":        sign(jwt.SigningMethodHS512, keyB, map[string]any{"kid": kidB}),
		"none, no kid":        sign(jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType, nil),
		"none, kid A":         sign(jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType, map[string]any{"kid": kidA}),
	} {
		_, err := p.parseToken(token)
		require.Error(t, err, name)
		require.ErrorIs(t, err, jwt.ErrTokenSignatureInvalid, name)
	}

	// The claim and type checks are the same whichever key verified.
	for _, key := range [][]byte{keyA, keyB} {
		for _, withKid := range []bool{true, false} {
			hdr := map[string]any{}
			if withKid {
				hdr["kid"] = keyring.KeyID(key)
			}
			mutate := func(typ string, fn func(*Claims)) string {
				claims := linkClaims()
				fn(claims)
				token := jwt.NewWithClaims(hs256, claims)
				token.Header["typ"] = typ
				for k, v := range hdr {
					token.Header[k] = v
				}
				out, err := token.SignedString(key)
				require.NoError(t, err)
				return out
			}
			for name, token := range map[string]string{
				"identity token type": mutate("JWT", func(*Claims) {}),
				"expired":             mutate(jwtType, func(c *Claims) { c.ExpiresAt = jwt.NewNumericDate(time.Now().Add(-time.Hour)) }),
				"no expiry":           mutate(jwtType, func(c *Claims) { c.ExpiresAt = nil }),
				"other audience":      mutate(jwtType, func(c *Claims) { c.Audience = jwt.ClaimStrings{"other"} }),
				"other issuer":        mutate(jwtType, func(c *Claims) { c.Issuer = "other" }),
				"no id":               mutate(jwtType, func(c *Claims) { c.ID = "" }),
				"no email":            mutate(jwtType, func(c *Claims) { c.Email = "" }),
			} {
				_, err := p.parseToken(token)
				require.Error(t, err, name)
			}
		}
	}
}

// No magic-link key may be an identity token key, wherever either sits in
// its list.
func TestInit_magicLinkKeysDifferFromEveryAuthKey(t *testing.T) {
	noKeyConfig(t)
	auth1, auth2, link1, link2 := newTestKey(t), newTestKey(t), newTestKey(t), newTestKey(t)
	padded := func(k []byte) []byte { return append(append([]byte{}, k[:40]...), 0) }

	p := Plugin(WithSigningKeys(link1, link2), WithExpiration(15*time.Minute))
	require.NoError(t, p.Init(t.Context(), registryWithAuthKeys(t, auth1, auth2)), "control: four different keys")

	for name, tt := range map[string]struct{ authKeys, linkKeys [][]byte }{
		"single keys, equal (v0.7.0 rule)":       {[][]byte{auth1}, [][]byte{auth1}},
		"link key is the second auth key":        {[][]byte{auth1, auth2}, [][]byte{auth2}},
		"link key is the first of two auth keys": {[][]byte{auth1, auth2}, [][]byte{auth1}},
		"second link key is the auth key":        {[][]byte{auth1}, [][]byte{link1, auth1}},
		"second link key is the second auth key": {[][]byte{auth1, auth2}, [][]byte{link1, auth2}},
		"first link key is the second auth key":  {[][]byte{auth1, auth2}, [][]byte{auth2, link1}},
		"keys swapped between the lists":         {[][]byte{auth1, link1}, [][]byte{link1, auth1}},
		"equivalent to the second auth key":      {[][]byte{auth1, auth2[:40]}, [][]byte{link1, padded(auth2)}},
		"second auth key equivalent to link key": {[][]byte{auth1, padded(link2)}, [][]byte{link1, link2[:40]}},
	} {
		p := Plugin(WithSigningKeys(tt.linkKeys...), WithExpiration(15*time.Minute))
		err := p.Init(t.Context(), registryWithAuthKeys(t, tt.authKeys...))
		require.Error(t, err, name)
		assert.Contains(t, err.Error(), "auth.magiclink.signingKey must be different from auth.signingKey", name)
		for _, k := range [][]byte{auth1, auth2, link1, link2} {
			assert.NotContains(t, err.Error(), string(k), name)
		}
		// Nothing is signed or verified after a failed Init.
		_, err = p.generateToken("user@example.com")
		require.Error(t, err, name)
		_, err = p.parseToken(signLink(t, jwt.SigningMethodHS256, tt.linkKeys[0], linkClaims()))
		require.Error(t, err, name)
	}
}

func TestInit_signingKeyLists(t *testing.T) {
	a, b := newTestKey(t), newTestKey(t)
	initWith := func(t *testing.T, opts ...MagicLinkOption) (*MagicLinkPlugin, error) {
		t.Helper()
		p := Plugin(append([]MagicLinkOption{WithExpiration(15 * time.Minute)}, opts...)...)
		return p, p.Init(t.Context(), registryWithAuthKeys(t, newTestKey(t)))
	}
	accepts := func(p *MagicLinkPlugin, key []byte) bool {
		_, err := p.parseToken(signLink(t, jwt.SigningMethodHS256, key, linkClaims()))
		return err == nil
	}

	t.Run("config: a single string, as in v0.7.0", func(t *testing.T) {
		noKeyConfig(t)
		setConfigForTest(t, "auth.magiclink.signingKey", string(a))
		p, err := initWith(t)
		require.NoError(t, err)
		assert.Equal(t, a, signingKeyOf(p))
		assert.Equal(t, 1, p.ring.Len())
	})

	t.Run("config: a single string with a comma is one key", func(t *testing.T) {
		noKeyConfig(t)
		joined := string(a) + "," + string(b)
		setConfigForTest(t, "auth.magiclink.signingKey", joined)
		p, err := initWith(t)
		require.NoError(t, err)
		assert.Equal(t, []byte(joined), signingKeyOf(p))
		assert.False(t, accepts(p, a))
		assert.False(t, accepts(p, b))
	})

	t.Run("config: a list under the single key is refused", func(t *testing.T) {
		noKeyConfig(t)
		setConfigForTest(t, "auth.magiclink.signingKey", []any{string(a), string(b)})
		_, err := initWith(t)
		require.ErrorContains(t, err, "auth.magiclink.signingKey must be a single string")
		require.ErrorContains(t, err, "use auth.magiclink.signingKeys (environment variable PF__AUTH__MAGICLINK__SIGNING_KEYS)")
		assert.NotContains(t, err.Error(), string(a))
	})

	t.Run("config: a list", func(t *testing.T) {
		noKeyConfig(t)
		setConfigForTest(t, "auth.magiclink.signingKeys", []any{string(a), string(b)})
		p, err := initWith(t)
		require.NoError(t, err)
		assert.Equal(t, a, signingKeyOf(p))
		assert.True(t, accepts(p, b))
		assert.False(t, accepts(p, newTestKey(t)))
	})

	t.Run("config: auth.magiclink.signingKeys", func(t *testing.T) {
		noKeyConfig(t)
		setConfigForTest(t, "auth.magiclink.signingKeys", []string{string(b), string(a)})
		p, err := initWith(t)
		require.NoError(t, err)
		assert.Equal(t, b, signingKeyOf(p))
		assert.True(t, accepts(p, a))
	})

	t.Run("config: both keys set", func(t *testing.T) {
		noKeyConfig(t)
		setConfigForTest(t, "auth.magiclink.signingKey", string(a))
		setConfigForTest(t, "auth.magiclink.signingKeys", []string{string(b)})
		_, err := initWith(t)
		require.ErrorContains(t, err, "both auth.magiclink.signingKey (PF__AUTH__MAGICLINK__SIGNING_KEY) and "+
			"auth.magiclink.signingKeys (PF__AUTH__MAGICLINK__SIGNING_KEYS) are set")
	})

	t.Run("option overrides the configuration", func(t *testing.T) {
		noKeyConfig(t)
		setConfigForTest(t, "auth.magiclink.signingKey", string(newTestKey(t)))
		p, err := initWith(t, WithSigningKeys(a, b))
		require.NoError(t, err)
		assert.Equal(t, a, signingKeyOf(p))
		assert.True(t, accepts(p, b))
	})

	t.Run("bad lists stop the server, with or without ephemeral keys", func(t *testing.T) {
		var tooMany [][]byte
		for range prefab.MaxSigningKeys + 1 {
			tooMany = append(tooMany, newTestKey(t))
		}
		for name, tt := range map[string]struct {
			keys [][]byte
			want string
		}{
			"empty list":  {nil, "the magic-link signing key list is empty"},
			"empty entry": {[][]byte{a, {}}, "key 2 of 2 in the magic-link signing key list is blank"},
			"nil entry":   {[][]byte{nil, a}, "key 1 of 2 in the magic-link signing key list is blank"},
			"short entry": {[][]byte{a, []byte("helloworld")}, "key 2 of 2 in the magic-link signing key list is 10 bytes"},
			"duplicate":   {[][]byte{a, b, a}, "keys 1 and 3 in the magic-link signing key list are the same key"},
			"too many":    {tooMany, "at most 8 are allowed"},
		} {
			for _, ephemeral := range []bool{false, true} {
				noKeyConfig(t)
				ctx := t.Context()
				if ephemeral {
					ctx = prefab.ContextWithEphemeralSigningKeys(ctx)
				}
				p := Plugin(WithSigningKeys(tt.keys...), WithExpiration(15*time.Minute))
				err := p.Init(ctx, registryWithAuthKeys(t, newTestKey(t)))
				require.ErrorContains(t, err, tt.want, name)
				assert.NotContains(t, err.Error(), string(a), name)
				_, err = p.generateToken("user@example.com")
				require.Error(t, err, name)
			}
		}
	})

	t.Run("ephemeral mode generates one key", func(t *testing.T) {
		noKeyConfig(t)
		p := Plugin(WithExpiration(15 * time.Minute))
		require.NoError(t, p.Init(prefab.ContextWithEphemeralSigningKeys(t.Context()), registryWithAuthKeys(t, newTestKey(t))))
		assert.Equal(t, 1, p.ring.Len())
	})
}

const keyListEnvHelperVar = "PREFAB_TEST_MAGICLINK_KEY_LIST_ENV_HELPER"

// TestSigningKeysFromEnvironmentHelper runs in a child process, see
// TestSigningKeysFromEnvironment.
func TestSigningKeysFromEnvironmentHelper(t *testing.T) {
	if os.Getenv(keyListEnvHelperVar) != "1" {
		t.Skip("helper process for TestSigningKeysFromEnvironment")
	}
	out := map[string]any{}
	p := Plugin(WithExpiration(15 * time.Minute))
	if err := p.Init(t.Context(), registryWithAuthKeys(t, newTestKey(t))); err != nil {
		out["error"] = err.Error()
	} else {
		link, err := p.generateToken("user@example.com")
		require.NoError(t, err)
		out["kid"] = header(t, link)["kid"]
		out["keys"] = p.ring.Len()
	}
	b, err := json.Marshal(out)
	require.NoError(t, err)
	os.Stdout.WriteString("\n<<<" + string(b) + ">>>\n")
}

func TestSigningKeysFromEnvironment(t *testing.T) {
	a, b := newTestKey(t), newTestKey(t)
	run := func(t *testing.T, env ...string) map[string]any {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestSigningKeysFromEnvironmentHelper$", "-test.v")
		cmd.Env = append(append(os.Environ(), keyListEnvHelperVar+"=1"), env...)
		raw, err := cmd.CombinedOutput()
		require.NoError(t, err, string(raw))
		s := string(raw)
		start, end := strings.Index(s, "<<<"), strings.LastIndex(s, ">>>")
		require.True(t, start >= 0 && end > start, "no result in helper output:\n%s", s)
		var got map[string]any
		require.NoError(t, json.Unmarshal([]byte(s[start+3:end]), &got))
		return got
	}

	got := run(t, "PF__AUTH__MAGICLINK__SIGNING_KEY="+string(a)+","+string(b))
	assert.Equal(t, keyring.KeyID([]byte(string(a)+","+string(b))), got["kid"], "one key: a comma is part of it")
	assert.InDelta(t, 1, got["keys"], 0)

	got = run(t, "PF__AUTH__MAGICLINK__SIGNING_KEYS="+string(b)+","+string(a))
	assert.Equal(t, keyring.KeyID(b), got["kid"], "the first key signs")
	assert.InDelta(t, 2, got["keys"], 0)

	got = run(t, "PF__AUTH__MAGICLINK__SIGNING_KEYS=,"+string(a))
	assert.Contains(t, got["error"], "key 1 of 2 in the magic-link signing key list is blank")

	got = run(t, "PF__AUTH__MAGICLINK__SIGNING_KEYS="+string(a), "PF__AUTH__MAGICLINK__SIGNING_KEY="+string(b))
	assert.Contains(t, got["error"], "Set only one of them")
}

func TestSigningKeys_areRegisteredSecret(t *testing.T) {
	assert.Contains(t, config.SecretKeys(), "auth.magiclink.signingKey")
	assert.Contains(t, config.SecretKeys(), "auth.magiclink.signingKeys")
	// Registered by the auth plugin, which this package imports.
	assert.Contains(t, config.SecretKeys(), "auth.signingKey")
	assert.Contains(t, config.SecretKeys(), "auth.signingKeys")
}
