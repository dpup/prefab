package auth

import (
	"context"
	"crypto/rand"
	"sync"
	"time"

	"github.com/dpup/prefab"
	"github.com/dpup/prefab/errors"
	"github.com/dpup/prefab/serverutil"
	"google.golang.org/grpc/codes"
)

// ErrNoSigningKey is returned by token operations that run on a context with
// no identity token signing key. There is no fallback key: the context has to
// come from a request handled by a server with the auth plugin initialized, or
// from one of the ForTest helpers.
var ErrNoSigningKey = errors.NewC("auth: no signing key in context: the auth plugin is not registered or "+
	"not initialized, or the context did not pass through the server's request config", codes.Internal)

// testSigningKey is a random per-process key that the ForTest helpers add to
// contexts that have none. It is never used unless a test helper is called.
var testSigningKey = sync.OnceValue(func() []byte {
	key := make([]byte, prefab.MinSigningKeyBytes)
	if _, err := rand.Read(key); err != nil {
		panic("auth: failed to generate test signing key: " + err.Error())
	}
	return key
})

func init() {
	prefab.RegisterConfigKeys(
		prefab.ConfigKeyInfo{
			Key:         "auth.signingKey",
			Description: "JWT signing key for identity tokens (at least 32 random bytes)",
			Type:        "string",
			Secret:      true,
		},
		prefab.ConfigKeyInfo{
			Key:         "auth.expiration",
			Description: "How long identity tokens should be valid for",
			Type:        "duration",
			Default:     defaultTokenExpiration.String(),
		},
		prefab.ConfigKeyInfo{
			Key:         "auth.audience",
			Description: "Audience (aud claim) identity tokens are issued for and must carry; defaults to the server address",
			Type:        "string",
		},
		prefab.ConfigKeyInfo{
			Key:         "auth.redirectAllowlist",
			Description: "Origins (e.g. https://app.example.com) that redirect_uri may point at, in addition to local paths and the server address",
			Type:        "[]string",
		},
		prefab.ConfigKeyInfo{
			Key:         "auth.delegation.enabled",
			Description: "Enable identity delegation (admin assume user)",
			Type:        "bool",
			Default:     "false",
		},
		prefab.ConfigKeyInfo{
			Key:         "auth.delegation.requireReason",
			Description: "Require reason field for identity delegation",
			Type:        "bool",
			Default:     "true",
		},
		prefab.ConfigKeyInfo{
			Key:         "auth.delegation.expiration",
			Description: "Maximum duration for delegated identity tokens (defaults to auth.expiration if not set)",
			Type:        "duration",
			Default:     "",
		},
	)
}

// defaultTokenExpiration is the identity token lifetime when neither
// `auth.expiration` nor WithExpiration sets one. It is also the registered
// default for `auth.expiration`.
const defaultTokenExpiration = 24 * time.Hour

type signingKey struct{}

type tokenExpiration struct{}

type tokenAudience struct{}

func injectAudience(audience string) prefab.ConfigInjector {
	return func(ctx context.Context) context.Context {
		return context.WithValue(ctx, tokenAudience{}, audience)
	}
}

// audienceFromContext returns the audience identity tokens are issued for and
// checked against: the configured one, or the server address.
func audienceFromContext(ctx context.Context) string {
	if v, ok := ctx.Value(tokenAudience{}).(string); ok && v != "" {
		return v
	}
	return serverutil.AddressFromContext(ctx)
}

func injectSigningKey(key []byte) prefab.ConfigInjector {
	return func(ctx context.Context) context.Context {
		return context.WithValue(ctx, signingKey{}, key)
	}
}

func injectExpiration(d time.Duration) prefab.ConfigInjector {
	return func(ctx context.Context) context.Context {
		return context.WithValue(ctx, tokenExpiration{}, d)
	}
}

// signingKeyFromContext returns the key identity tokens are signed with. A
// missing or empty key is an error: HS256 accepts an empty key, and tokens
// signed with one are forgeable.
func signingKeyFromContext(ctx context.Context) ([]byte, error) {
	if v, ok := ctx.Value(signingKey{}).([]byte); ok && len(v) > 0 {
		return v, nil
	}
	return nil, errors.Mark(ErrNoSigningKey, 0)
}

// SigningKeyFromContext returns the identity token signing key from the
// context, for plugins that need to create their own tokens. It returns
// ErrNoSigningKey if the context has no key; there is no fallback.
func SigningKeyFromContext(ctx context.Context) ([]byte, error) {
	return signingKeyFromContext(ctx)
}

// WithSigningKeyForTest returns a context that carries an identity token
// signing key, so that IdentityToken and ParseIdentityToken work in tests that
// call handlers without a running server. If the context has no key, a random
// key that is generated once per process is added; an existing key is kept.
//
// A context without a token blocklist also gets one: a new, empty in-memory
// blocklist (NewMemoryBlocklist), since ParseIdentityToken does not accept a
// token whose revocation it cannot check. An existing blocklist is kept.
//
// Only tests should call this. Everywhere else a context without a signing key
// is an error (ErrNoSigningKey), and one without a blocklist is too
// (ErrNoBlocklist).
func WithSigningKeyForTest(ctx context.Context) context.Context {
	if bl, ok := ctx.Value(blocklistKey{}).(Blocklist); !ok || bl == nil {
		ctx = WithBlockist(ctx, NewMemoryBlocklist())
	}
	if _, err := signingKeyFromContext(ctx); err == nil {
		return ctx
	}
	return injectSigningKey(testSigningKey())(ctx)
}

func expirationFromContext(ctx context.Context) time.Duration {
	if v, ok := ctx.Value(tokenExpiration{}).(time.Duration); ok && v > 0 {
		return v
	}
	return defaultTokenExpiration
}
