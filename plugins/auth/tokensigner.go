package auth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"reflect"
	"strings"

	"github.com/dpup/prefab/errors"
	"github.com/dpup/prefab/internal/keyring"
	"github.com/golang-jwt/jwt/v5"
	"google.golang.org/grpc/codes"
)

// TokenSigner signs and verifies identity tokens. It is the seam between the
// claims of an identity token, which prefab decides and checks, and the
// cryptography that protects them: which algorithm, which key, and how a key
// is chosen for a token that is presented.
//
// The default implementation signs with HMAC-SHA256 (HS256) and the keys
// configured as `auth.signingKey`; see WithSigningKeys for how several keys
// are used. WithTokenSigner replaces it, for example to keep the key in a KMS
// or HSM, or to sign with an asymmetric algorithm.
//
// An implementation is responsible for exactly this:
//
//   - SignToken returns the claims as a signed JWT in compact serialization
//     (RFC 7519, RFC 7515): three base64url segments separated by dots, the
//     first a JSON header. The header's `typ` must be "JWT" or absent. The
//     claims must be carried as given.
//   - VerifyToken checks that a presented token was signed by a key this
//     signer trusts, with an algorithm it expects, and returns the claims the
//     token carries. It must return an error for anything else: an unknown
//     key, another algorithm (including "none"), a signature that does not
//     verify, a token it cannot parse. It must select the algorithm and key
//     from its own configuration and treat the token's header as a hint at
//     most, never as an instruction.
//
// Everything else stays with prefab and happens after VerifyToken returns,
// whatever the implementation: expiry (`exp` is required), `iat`, issuer,
// audience, the token type, `sub`, `jti`, `auth_time`, the delegation claims
// and the revocation check. An implementation may check claims as well, but
// cannot relax these: it can only add reasons to refuse a token.
//
// Implementations must be safe for concurrent use. The context is the
// request's context, or the context an application passed to IdentityToken or
// ParseIdentityToken.
type TokenSigner interface {
	// SignToken returns claims as a signed compact JWT.
	SignToken(ctx context.Context, claims *Claims) (string, error)

	// VerifyToken verifies the signature of a compact JWT and returns its
	// claims. The claims are validated by the caller.
	VerifyToken(ctx context.Context, token string) (*Claims, error)
}

// WithTokenSigner replaces how identity tokens are signed and verified. See
// TokenSigner for what an implementation must do, and for what prefab keeps
// doing whichever implementation is used.
//
// With this option the HS256 keys are not used: `auth.signingKey` is not
// required and is ignored if set (a warning is logged), and combining the
// option with WithSigningKey or WithSigningKeys is a startup error. Other
// keys are unaffected, including the magic-link key.
//
// Changing the signer invalidates the identity tokens issued by the previous
// one unless the new implementation still verifies them.
func WithTokenSigner(signer TokenSigner) AuthOption {
	return func(p *AuthPlugin) {
		p.tokenSigner = signer
		p.tokenSignerSet = true
	}
}

// isNilTokenSigner reports whether signer is nil, or an interface holding a
// nil pointer (or other nil value). The second is what `var s *MySigner`
// passed to WithTokenSigner is: not equal to nil, and a panic on the first
// request rather than an error at startup.
func isNilTokenSigner(signer TokenSigner) bool {
	if signer == nil {
		return true
	}
	switch v := reflect.ValueOf(signer); v.Kind() {
	case reflect.Pointer, reflect.Map, reflect.Slice, reflect.Func, reflect.Interface, reflect.Chan:
		return v.IsNil()
	default:
		return false
	}
}

// hs256TokenSigner is the default TokenSigner: HS256 with a ring of keys, the
// first of which signs.
type hs256TokenSigner struct {
	ring *keyring.Ring
}

// newHS256TokenSigner returns the default signer for keys that have already
// been validated (prefab.ResolveSigningKeys).
func newHS256TokenSigner(keys ...[]byte) (*hs256TokenSigner, error) {
	ring, err := keyring.New(keys...)
	if err != nil {
		return nil, errors.Wrap(err, 0).WithCode(codes.FailedPrecondition)
	}
	return &hs256TokenSigner{ring: ring}, nil
}

// SignToken signs with the first key and names it in the `kid` header.
func (s *hs256TokenSigner) SignToken(_ context.Context, claims *Claims) (string, error) {
	return s.ring.Sign(claims, "")
}

// VerifyToken accepts HS256 only. A token whose `kid` is the ID of a
// configured key is checked against that key and no other; a token without a
// `kid`, as issued by v0.7.0 and earlier, or with one this signer did not
// derive, against each configured key. See keyring.Ring.Parse.
func (s *hs256TokenSigner) VerifyToken(_ context.Context, token string) (*Claims, error) {
	claims := &Claims{}
	// Claims are validated by verifyIdentityToken, for every implementation.
	if _, err := s.ring.Parse(token, claims, jwt.WithoutClaimsValidation()); err != nil {
		return nil, err
	}
	return claims, nil
}

// tokenHeader decodes the header of a compact JWT, the way the JWT library
// does: the first of exactly three dot-separated segments, unpadded base64url
// of a JSON object.
//
// It is used on tokens whose signature a TokenSigner has already verified, so
// that the checks on the header (`typ`) are made by prefab and do not depend
// on the implementation.
func tokenHeader(token string) (map[string]any, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.Mark(ErrInvalidToken, 0).Append("not a compact JWT")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, errors.Mark(ErrInvalidToken, 0).Append("malformed header")
	}
	var header map[string]any
	if err := json.Unmarshal(raw, &header); err != nil || header == nil {
		return nil, errors.Mark(ErrInvalidToken, 0).Append("malformed header")
	}
	return header, nil
}

// checkTokenType refuses a token that declares itself to be something other
// than an identity token.
//
// Identity tokens are typed "JWT" (or, from other issuers of the same shape,
// untyped). A token that declares itself to be something else, such as a
// magic-link token ("magiclink+jwt"), is not an identity token even if its
// signature, issuer and audience would pass.
func checkTokenType(token string) error {
	header, err := tokenHeader(token)
	if err != nil {
		return err
	}
	if typ, present := header["typ"]; present && typ != identityTokenType {
		return errors.Mark(ErrInvalidToken, 0).Append("not an identity token")
	}
	return nil
}
