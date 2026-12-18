// Package keyring implements the HS256 key ring behind prefab's signed JWTs
// (identity tokens and magic-link tokens): a list of HMAC keys of which the
// first signs and every one verifies, with a `kid` header that names the key
// a token was signed with.
package keyring

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/golang-jwt/jwt/v5"
)

const (
	// keyIDLabel is the message whose HMAC under a key is that key's ID. It
	// contains '/' and no '.', so it can never be the signing input of a JWT
	// ("<base64url>.<base64url>"): a key ID is not, and is not a prefix of, the
	// signature of any token.
	keyIDLabel = "prefab/signing-key-id/v1"

	// keyIDBytes is how much of that HMAC is kept. 64 bits are far more than
	// is needed to tell a handful of keys apart, and New refuses a ring in
	// which two keys share an ID.
	keyIDBytes = 8
)

// KeyID returns the `kid` of an HMAC-SHA256 key: the first 8 bytes of
// HMAC-SHA256(key, "prefab/signing-key-id/v1"), base64url encoded (11
// characters).
//
// It is derived from the key so that every instance configured with the same
// key computes the same ID, with nothing extra to configure. It is the
// output of a PRF keyed with the signing key, so it tells someone without the
// key nothing about it that a token's own signature (an HMAC under the same
// key over a message the holder knows) does not: recovering the key from
// either is a key-recovery attack on HMAC-SHA256. Because HMAC is applied to
// the key as given, two keys that sign identically (see Equivalent) have the
// same ID.
//
// The ID is public: it appears in the header of every token. What it does
// reveal is that two tokens were signed with the same key, and so when a
// deployment rotated its key or that two deployments share one.
func KeyID(key []byte) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(keyIDLabel))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil)[:keyIDBytes])
}

// Equivalent reports whether two keys sign identically with HMAC-SHA256.
//
// The comparison is on what HMAC does with a key, not on the bytes: HMAC pads
// a key shorter than its block size with zero bytes and replaces a longer one
// by its hash (RFC 2104), so K and K followed by a NUL byte, or a 100 byte key
// and its SHA-256 digest, produce identical signatures and are equivalent.
// Empty keys are equivalent to nothing.
func Equivalent(a, b []byte) bool {
	if len(a) == 0 || len(b) == 0 {
		return false
	}
	x, y := hmacBlock(a), hmacBlock(b)
	return hmac.Equal(x[:], y[:])
}

// hmacBlock returns the block HMAC-SHA256 derives from a key before mixing in
// the pads: the key itself, or its digest if it is longer than a block,
// padded with zero bytes to the block size.
func hmacBlock(key []byte) [sha256.BlockSize]byte {
	var block [sha256.BlockSize]byte
	if len(key) > sha256.BlockSize {
		sum := sha256.Sum256(key)
		copy(block[:], sum[:])
	} else {
		copy(block[:], key)
	}
	return block
}

// Ring is an ordered list of HS256 keys. The first key signs; every key
// verifies. A Ring is immutable and safe for concurrent use.
type Ring struct {
	keys [][]byte
	ids  []string
	byID map[string][]byte
	// all is every key, in order, for tokens that carry no `kid`.
	all jwt.VerificationKeySet
}

// New returns a ring of the given keys. It fails if there are none, if a key
// is empty, or if two keys are equivalent or (which random keys do not do)
// share a key ID. It does not judge the strength of the keys: callers validate
// them first, see prefab.ResolveSigningKeys.
func New(keys ...[]byte) (*Ring, error) {
	return newRing(KeyID, keys...)
}

// newRing is New with the function that derives a key's ID.
func newRing(keyID func([]byte) string, keys ...[]byte) (*Ring, error) {
	if len(keys) == 0 {
		return nil, errors.New("keyring: no signing keys")
	}
	r := &Ring{byID: make(map[string][]byte, len(keys))}
	for i, key := range keys {
		if len(key) == 0 {
			return nil, fmt.Errorf("keyring: signing key %d is empty", i+1)
		}
		key = append([]byte(nil), key...)
		id := keyID(key)
		if earlier, dup := r.byID[id]; dup {
			if Equivalent(earlier, key) {
				return nil, fmt.Errorf("keyring: signing key %d is the same key as an earlier entry", i+1)
			}
			return nil, fmt.Errorf("keyring: signing key %d has the same key ID as a different, earlier key "+
				"(a key ID collision); generate another key", i+1)
		}
		r.keys = append(r.keys, key)
		r.ids = append(r.ids, id)
		r.byID[id] = key
		r.all.Keys = append(r.all.Keys, key)
	}
	return r, nil
}

// SigningKey returns a copy of the key that signs: the first one.
func (r *Ring) SigningKey() []byte {
	return append([]byte(nil), r.keys[0]...)
}

// SigningKeyID returns the `kid` that signed tokens carry.
func (r *Ring) SigningKeyID() string {
	return r.ids[0]
}

// Len returns the number of keys in the ring.
func (r *Ring) Len() int {
	return len(r.keys)
}

// Contains reports whether key is equivalent to any key in the ring.
func (r *Ring) Contains(key []byte) bool {
	for _, k := range r.keys {
		if Equivalent(k, key) {
			return true
		}
	}
	return false
}

// Sign returns claims as a compact JWT, signed with HS256 and the first key.
// The header carries that key's ID as `kid`, and typ as `typ` unless typ is
// empty, in which case the library's default ("JWT") is kept.
func (r *Ring) Sign(claims jwt.Claims, typ string) (string, error) {
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	if typ != "" {
		token.Header["typ"] = typ
	}
	token.Header["kid"] = r.ids[0]
	return token.SignedString(r.keys[0])
}

// Parse parses tokenString into claims and verifies its signature against the
// ring. HS256 is the only algorithm accepted, whatever opts say.
//
// Which key a token is checked against depends on its `kid` header:
//
//   - A `kid` that is the ID of a key in the ring selects that key, and only
//     that key is tried: a token whose `kid` names one key but that was signed
//     with another is refused, with no fallback to the other keys.
//   - Without a `kid` (tokens issued before key IDs existed), each key is
//     tried in order.
//   - Any other `kid` (one this package did not derive, or a value that is
//     not a JSON string) is a hint that does not help, and the token is
//     handled as if it had none: each key is tried. Tokens signed with a
//     configured key by code that sets its own `kid` were accepted before key
//     IDs existed, and still are. A token that names a key that has been
//     removed from the ring fails because no remaining key verifies it.
//
// The `kid` therefore never widens what verifies: a token is accepted only
// if its HS256 signature verifies under a key in the ring.
//
// So verifying a token costs one parse and at most Len HMAC computations,
// each compared in constant time.
//
// Claims are validated by the JWT library according to opts, as with
// jwt.Parser. Pass jwt.WithoutClaimsValidation to check the signature only.
func (r *Ring) Parse(tokenString string, claims jwt.Claims, opts ...jwt.ParserOption) (*jwt.Token, error) {
	// The method restriction goes last so that no option can widen it.
	all := make([]jwt.ParserOption, 0, len(opts)+1)
	all = append(all, opts...)
	all = append(all, jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}))
	return jwt.NewParser(all...).ParseWithClaims(tokenString, claims, r.keyFunc)
}

// keyFunc selects the key or keys a parsed, not yet verified, token is
// checked against. The parser has already refused any algorithm but HS256.
func (r *Ring) keyFunc(token *jwt.Token) (any, error) {
	// A `kid` is a hint. Only a string that is the ID of a key in the ring
	// narrows the check to that key; anything else (absent, unknown, null, a
	// number, an object) leaves every key to try.
	if kid, ok := token.Header["kid"].(string); ok {
		if key, ok := r.byID[kid]; ok {
			return key, nil
		}
	}
	if len(r.keys) == 1 {
		return r.keys[0], nil
	}
	return r.all, nil
}
