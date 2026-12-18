package keyring

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"hash"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func randomKey(t *testing.T) []byte {
	t.Helper()
	key := make([]byte, 32)
	_, err := rand.Read(key)
	require.NoError(t, err)
	return key
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func testClaims() jwt.RegisteredClaims {
	return jwt.RegisteredClaims{
		Subject:   "user",
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
	}
}

// forge builds a compact token with an arbitrary header, signed with newHash
// and key (or not at all when newHash is nil).
func forge(t *testing.T, header map[string]any, newHash func() hash.Hash, key []byte) string {
	t.Helper()
	h, err := json.Marshal(header)
	require.NoError(t, err)
	return forgeRawHeader(t, string(h), newHash, key)
}

func forgeRawHeader(t *testing.T, header string, newHash func() hash.Hash, key []byte) string {
	t.Helper()
	c, err := json.Marshal(testClaims())
	require.NoError(t, err)
	input := b64([]byte(header)) + "." + b64(c)
	if newHash == nil {
		return input + "."
	}
	mac := hmac.New(newHash, key)
	mac.Write([]byte(input))
	return input + "." + b64(mac.Sum(nil))
}

func parse(r *Ring, token string) error {
	_, err := r.Parse(token, &jwt.RegisteredClaims{})
	return err
}

func TestKeyID(t *testing.T) {
	key := randomKey(t)
	id := KeyID(key)
	assert.Len(t, id, 11)
	assert.Equal(t, id, KeyID(append([]byte(nil), key...)), "deterministic")
	assert.NotEqual(t, id, KeyID(randomKey(t)))

	// Not derivable without the key, and not part of the key.
	assert.NotContains(t, b64(key), id)
	sum := sha256.Sum256(key)
	assert.NotEqual(t, b64(sum[:8]), id, "a bare hash of the key would allow offline guessing of weak keys without a token")

	// Keys that sign identically have the same ID.
	assert.Equal(t, id, KeyID(append(append([]byte(nil), key...), 0)))
	long := append(randomKey(t), make([]byte, 80)...)
	long[100] = 1
	digest := sha256.Sum256(long)
	assert.Equal(t, KeyID(long), KeyID(digest[:]))
}

func TestEquivalent(t *testing.T) {
	key := randomKey(t)
	assert.True(t, Equivalent(key, append([]byte(nil), key...)))
	assert.True(t, Equivalent(key, append(append([]byte(nil), key...), 0, 0)))
	assert.False(t, Equivalent(key, randomKey(t)))
	assert.False(t, Equivalent(key, nil))
	assert.False(t, Equivalent(nil, nil))
}

func TestNew(t *testing.T) {
	a, b := randomKey(t), randomKey(t)

	_, err := New()
	require.Error(t, err)
	_, err = New(a, nil)
	require.Error(t, err)
	_, err = New(a, []byte{})
	require.Error(t, err)
	_, err = New(a, b, a)
	require.ErrorContains(t, err, "same key")
	_, err = New(a, append(append([]byte(nil), a...), 0))
	require.ErrorContains(t, err, "same key", "equivalent keys are duplicates")

	// Two different keys with one ID (which random keys do not produce) are
	// reported as a collision, not as a repeated key.
	_, err = newRing(func([]byte) string { return "same-id" }, a, b)
	require.ErrorContains(t, err, "key ID collision")
	require.NotContains(t, err.Error(), "the same key as")
	_, err = newRing(func([]byte) string { return "same-id" }, a, a)
	require.ErrorContains(t, err, "same key as an earlier entry")

	r, err := New(a, b)
	require.NoError(t, err)
	assert.Equal(t, 2, r.Len())
	assert.Equal(t, a, r.SigningKey())
	assert.Equal(t, KeyID(a), r.SigningKeyID())
	assert.True(t, r.Contains(a))
	assert.True(t, r.Contains(b))
	assert.True(t, r.Contains(append(append([]byte(nil), b...), 0)))
	assert.False(t, r.Contains(randomKey(t)))
	assert.False(t, r.Contains(nil))

	// The ring does not alias the caller's slices.
	orig := append([]byte(nil), a...)
	a[0] ^= 0xff
	assert.Equal(t, orig, r.SigningKey())
	r.SigningKey()[0] ^= 0xff
	assert.Equal(t, orig, r.SigningKey())
}

func TestSign_header(t *testing.T) {
	a, b := randomKey(t), randomKey(t)
	r, err := New(a, b)
	require.NoError(t, err)

	token, err := r.Sign(testClaims(), "")
	require.NoError(t, err)
	parsed, _, err := jwt.NewParser().ParseUnverified(token, &jwt.RegisteredClaims{})
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"alg": "HS256", "typ": "JWT", "kid": KeyID(a)}, parsed.Header)

	token, err = r.Sign(testClaims(), "custom+jwt")
	require.NoError(t, err)
	parsed, _, err = jwt.NewParser().ParseUnverified(token, &jwt.RegisteredClaims{})
	require.NoError(t, err)
	assert.Equal(t, "custom+jwt", parsed.Header["typ"])
	assert.Equal(t, KeyID(a), parsed.Header["kid"])

	// Signed with the first key and no other.
	only, err := New(a)
	require.NoError(t, err)
	require.NoError(t, parse(only, token))
	other, err := New(b)
	require.NoError(t, err)
	require.Error(t, parse(other, token))
}

// A token carrying a `kid` still verifies with a plain single-key HS256
// parser, which is what an instance that predates key IDs runs.
func TestSign_verifiesWithoutKeyIDSupport(t *testing.T) {
	a := randomKey(t)
	r, err := New(a)
	require.NoError(t, err)
	token, err := r.Sign(testClaims(), "")
	require.NoError(t, err)

	parsed, err := jwt.ParseWithClaims(token, &jwt.RegisteredClaims{},
		func(*jwt.Token) (any, error) { return a, nil },
		jwt.WithValidMethods([]string{"HS256"}))
	require.NoError(t, err)
	assert.True(t, parsed.Valid)
}

func TestParse_keySelection(t *testing.T) {
	a, b, c := randomKey(t), randomKey(t), randomKey(t)
	ab, err := New(a, b)
	require.NoError(t, err)
	hs256 := sha256.New
	hdr := func(kid any) map[string]any { return map[string]any{"alg": "HS256", "typ": "JWT", "kid": kid} }
	noKid := map[string]any{"alg": "HS256", "typ": "JWT"}

	t.Run("kid names the key that signed", func(t *testing.T) {
		require.NoError(t, parse(ab, forge(t, hdr(KeyID(a)), hs256, a)))
		require.NoError(t, parse(ab, forge(t, hdr(KeyID(b)), hs256, b)), "a key that only verifies")
	})

	t.Run("kid names one key, another configured key signed", func(t *testing.T) {
		err := parse(ab, forge(t, hdr(KeyID(a)), hs256, b))
		require.ErrorIs(t, err, jwt.ErrTokenSignatureInvalid)
		err = parse(ab, forge(t, hdr(KeyID(b)), hs256, a))
		require.ErrorIs(t, err, jwt.ErrTokenSignatureInvalid)
	})

	// A kid that is not the ID of a configured key is a hint that does not
	// help: the token is handled like one without a kid. It verifies if, and
	// only if, a configured key signed it.
	t.Run("a kid the ring did not derive falls back to every key", func(t *testing.T) {
		kids := map[string]any{
			"ID of a key not in the ring":   KeyID(c),
			"empty":                         "",
			"surrounding space":             " " + KeyID(a),
			"another case":                  strings.ToUpper(KeyID(a)) + "x",
			"prefix of a real one":          KeyID(a)[:5],
			"a real one as prefix":          KeyID(a) + "A",
			"with a NUL":                    KeyID(a) + "\x00",
			"looks like a path":             "../../etc/passwd",
			"looks like SQL":                "' OR 1=1 --",
			"direction and BOM characters":  "\u202e\ufeff",
			"one megabyte":                  strings.Repeat("A", 1<<20),
			"the key itself":                b64(a),
			"index of the key":              "0",
			"an application's own key name": "2026-12-primary",
			"null":                          nil,
			"number":                        0,
			"bool":                          true,
			"array":                         []any{KeyID(a)},
			"object":                        map[string]any{"kid": KeyID(a)},
		}
		for name, kid := range kids {
			require.NoError(t, parse(ab, forge(t, hdr(kid), hs256, a)), "%s: signed with the first key", name)
			require.NoError(t, parse(ab, forge(t, hdr(kid), hs256, b)), "%s: signed with the second key", name)

			err := parse(ab, forge(t, hdr(kid), hs256, c))
			require.ErrorIs(t, err, jwt.ErrTokenSignatureInvalid, "%s: signed with a key that is not configured", name)
			assert.Equal(t, "token signature is invalid: signature is invalid", err.Error(), name)
		}
	})

	// The case that matters after a rotation: a token names the key that
	// signed it, and that key has been removed.
	t.Run("kid of a removed key", func(t *testing.T) {
		old, err := New(c, a)
		require.NoError(t, err)
		token, err := old.Sign(testClaims(), "")
		require.NoError(t, err)
		require.NoError(t, parse(old, token))
		err = parse(ab, token)
		require.ErrorIs(t, err, jwt.ErrTokenSignatureInvalid)
		assert.Equal(t, "token signature is invalid: signature is invalid", err.Error())
	})

	t.Run("duplicate kid members: the last one counts, as for the JSON decoder", func(t *testing.T) {
		good, bad := KeyID(a), KeyID(b)
		require.NoError(t, parse(ab, forgeRawHeader(t, `{"alg":"HS256","kid":"`+bad+`","kid":"`+good+`"}`, hs256, a)))
		require.Error(t, parse(ab, forgeRawHeader(t, `{"alg":"HS256","kid":"`+good+`","kid":"`+bad+`"}`, hs256, a)))
		// Header names are case sensitive: "KID" is not "kid", so this token
		// has no key ID and is tried against every key.
		require.NoError(t, parse(ab, forgeRawHeader(t, `{"alg":"HS256","KID":"`+bad+`"}`, hs256, a)))
	})

	t.Run("no kid: every key is tried", func(t *testing.T) {
		require.NoError(t, parse(ab, forge(t, noKid, hs256, a)))
		require.NoError(t, parse(ab, forge(t, noKid, hs256, b)))
		require.ErrorIs(t, parse(ab, forge(t, noKid, hs256, c)), jwt.ErrTokenSignatureInvalid)
	})
}

func TestParse_algorithmConfusion(t *testing.T) {
	a, b := randomKey(t), randomKey(t)
	ab, err := New(a, b)
	require.NoError(t, err)

	type alg struct {
		name    string
		newHash func() hash.Hash
	}
	algs := []alg{
		{"none", nil}, {"None", nil}, {"NONE", nil}, {"nOnE", nil}, {"", nil},
		{"HS384", sha512.New384}, {"HS512", sha512.New},
		{"hs256", sha256.New}, {"HS256 ", sha256.New},
		// Asymmetric names with an HMAC under the "public key" being the secret.
		{"RS256", sha256.New}, {"ES256", sha256.New}, {"PS256", sha256.New}, {"EdDSA", sha512.New},
	}
	for _, alg := range algs {
		for _, withKid := range []bool{false, true} {
			for _, key := range [][]byte{a, b} {
				header := map[string]any{"alg": alg.name, "typ": "JWT"}
				if withKid {
					header["kid"] = KeyID(key)
				}
				token := forge(t, header, alg.newHash, key)
				err := parse(ab, token)
				require.Error(t, err, "alg %q kid %v", alg.name, withKid)
				if alg.name != "hs256" && alg.name != "HS256 " {
					header["kid"] = "not-a-key-id"
					require.Error(t, parse(ab, forge(t, header, alg.newHash, key)), "alg %q, foreign kid", alg.name)
				}
			}
		}
	}

	// No alg at all, and an alg that is not a string.
	for _, header := range []string{`{"typ":"JWT"}`, `{"alg":null}`, `{"alg":["HS256"]}`, `{"alg":256}`, `[]`, `"HS256"`, ``} {
		require.Error(t, parse(ab, forgeRawHeader(t, header, sha256.New, a)), header)
	}

	// The method restriction cannot be widened by the caller's options.
	token := forge(t, map[string]any{"alg": "HS512", "typ": "JWT"}, sha512.New, a)
	_, err = ab.Parse(token, &jwt.RegisteredClaims{}, jwt.WithValidMethods([]string{"HS512", "HS256"}))
	require.Error(t, err)

	// "none" stays refused even with the library's opt-in key in play.
	token = forge(t, map[string]any{"alg": "none", "typ": "JWT"}, nil, nil)
	_, err = ab.Parse(token, &jwt.RegisteredClaims{}, jwt.WithValidMethods([]string{"none", "HS256"}))
	require.Error(t, err)
}

func TestParse_claimsValidationFollowsOptions(t *testing.T) {
	a := randomKey(t)
	r, err := New(a)
	require.NoError(t, err)
	expired, err := r.Sign(jwt.RegisteredClaims{ExpiresAt: jwt.NewNumericDate(time.Now().Add(-time.Hour))}, "")
	require.NoError(t, err)

	_, err = r.Parse(expired, &jwt.RegisteredClaims{})
	require.ErrorIs(t, err, jwt.ErrTokenExpired)
	_, err = r.Parse(expired, &jwt.RegisteredClaims{}, jwt.WithoutClaimsValidation())
	require.NoError(t, err)
}

// What a token can make the ring do is bounded by the number of keys: one
// key for a token that names its key, and each key once for a token that
// does not or that carries a kid the ring does not know.
func TestKeyFunc_costIsBoundedByTheNumberOfKeys(t *testing.T) {
	keys := make([][]byte, 8)
	for i := range keys {
		keys[i] = randomKey(t)
	}
	r, err := New(keys...)
	require.NoError(t, err)

	got, err := r.keyFunc(&jwt.Token{Header: map[string]any{"kid": KeyID(keys[5])}})
	require.NoError(t, err)
	assert.Equal(t, keys[5], got, "one key, not a set")

	got, err = r.keyFunc(&jwt.Token{Header: map[string]any{}})
	require.NoError(t, err)
	set, ok := got.(jwt.VerificationKeySet)
	require.True(t, ok)
	assert.Len(t, set.Keys, len(keys), "each key once")

	for _, kid := range []any{"unknown", nil, 7, strings.Repeat("A", 1<<20)} {
		got, err = r.keyFunc(&jwt.Token{Header: map[string]any{"kid": kid}})
		require.NoError(t, err)
		set, ok = got.(jwt.VerificationKeySet)
		require.True(t, ok)
		assert.Len(t, set.Keys, len(keys), "each key once, never more")
	}

	single, err := New(keys[0])
	require.NoError(t, err)
	got, err = single.keyFunc(&jwt.Token{Header: map[string]any{}})
	require.NoError(t, err)
	assert.Equal(t, keys[0], got)
}
