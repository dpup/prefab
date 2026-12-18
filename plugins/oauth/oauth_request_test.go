package oauth

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/dpup/prefab/logging"
	"github.com/dpup/prefab/plugins/auth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/metadata"
)

// The tests in this file cover how the request config injector and the
// identity extractor are kept in agreement. The injector checks the request's
// bearer token and attaches its client ID and scopes; a token it did not
// accept does not authenticate that request afterwards. What they defend: on
// a context the injector produced, if auth.IdentityFromContext ever accepts
// the request's access token, IsOAuthRequest is true and the client ID and
// scopes are that token's, before and after. A handler must never hold an
// accepted identity and be told "not an OAuth request".

// errorCapture records Errorw calls.
type errorCapture struct {
	logging.Logger
	mu     sync.Mutex
	errors []string
}

func (l *errorCapture) Errorw(msg string, _ ...interface{}) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.errors = append(l.errors, msg)
}

// probeStore counts access token lookups, fails the first `failures` of them
// (-1: all), and can call back with the context it was given.
type probeStore struct {
	TokenStore
	mu       sync.Mutex
	lookups  int
	failures int
	hook     func(ctx context.Context)
}

func (s *probeStore) GetByAccess(ctx context.Context, access string) (TokenInfo, error) {
	s.mu.Lock()
	s.lookups++
	fail := s.failures != 0
	if s.failures > 0 {
		s.failures--
	}
	hook := s.hook
	s.mu.Unlock()
	if hook != nil {
		hook(ctx)
	}
	if fail {
		return TokenInfo{}, errors.New("database is down")
	}
	return s.TokenStore.GetByAccess(ctx, access)
}

func (s *probeStore) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lookups
}

func (s *probeStore) failNext(n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failures = n
}

// probeBlocklist is the same for the blocklist.
type probeBlocklist struct {
	auth.Blocklist
	mu       sync.Mutex
	lookups  int
	failures int
	hook     func(ctx context.Context)
}

func newProbeBlocklist(failures int) *probeBlocklist {
	return &probeBlocklist{Blocklist: auth.NewMemoryBlocklist(), failures: failures}
}

func (b *probeBlocklist) IsBlocked(ctx context.Context, key string) (bool, error) {
	b.mu.Lock()
	b.lookups++
	fail := b.failures != 0
	if b.failures > 0 {
		b.failures--
	}
	hook := b.hook
	b.mu.Unlock()
	if hook != nil {
		hook(ctx)
	}
	if fail {
		return false, errors.New("blocklist storage is down")
	}
	return b.Blocklist.IsBlocked(ctx, key)
}

func (b *probeBlocklist) count() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.lookups
}

const (
	fallbackToken = "fallback-access-token"
	otherToken    = "other-clients-access-token"
)

// fallbackPlugin returns a plugin whose store holds fallbackToken, issued to
// client "web" for user "user-1" with scope "read write", and otherToken,
// issued to client "other" for user "user-2" with scope "admin".
func fallbackPlugin(t *testing.T, mod ...func(*Builder)) (*OAuthPlugin, *probeStore) {
	t.Helper()
	store := &probeStore{TokenStore: NewMemoryTokenStore()}
	p := hashedTestPlugin(store, func(b *Builder) {
		for _, m := range mod {
			m(b)
		}
	})
	for _, info := range []TokenInfo{
		{ClientID: "web", UserID: "user-1", Scope: "read write", Access: TokenDigest(fallbackToken)},
		{ClientID: "other", UserID: "user-2", Scope: "admin", Access: TokenDigest(otherToken)},
	} {
		info.AccessCreateAt, info.AccessExpiresIn = time.Now(), time.Hour
		require.NoError(t, store.Create(context.Background(), info))
	}
	return p, store
}

// serverCtx is the context a prefab server gives a handler, as far as this
// plugin is concerned: the auth plugin's blocklist and identity extractors
// (with the OAuth extractor after any extra ones), then this plugin's
// injector. The bearer token, if any, is in the metadata before the injector
// runs.
func serverCtx(p *OAuthPlugin, bl auth.Blocklist, bearer string, extra ...auth.IdentityExtractor) context.Context {
	ctx := auth.WithBlockist(testCtx(""), bl)
	ctx = auth.WithIdentityExtractors(ctx, append(extra, p.extractIdentityFromOAuthToken)...)
	if bearer != "" {
		ctx = bearerCtx(ctx, bearer)
	}
	return p.injectOAuthContext(ctx)
}

// modelAGuard is the guard the README gives for endpoints that first-party
// sessions may also use: enforce the scope if, and only if, the request is an
// OAuth request.
func modelAGuard(ctx context.Context, scope string) string {
	if IsOAuthRequest(ctx) {
		if !HasScope(ctx, scope) {
			return "DENIED"
		}
	}
	if _, err := auth.IdentityFromContext(ctx); err != nil {
		return "UNAUTHENTICATED"
	}
	return "ALLOWED"
}

// assertToken asserts that ctx is an OAuth request authenticated by a token
// of the given client and user with exactly the given scopes, according to
// the helpers and the identity alike.
func assertToken(t *testing.T, ctx context.Context, clientID, subject string, scopes ...string) {
	t.Helper()
	assert.True(t, IsOAuthRequest(ctx), "IsOAuthRequest")
	assert.Equal(t, clientID, OAuthClientIDFromContext(ctx))
	assert.Equal(t, scopes, OAuthScopesFromContext(ctx))
	require.NoError(t, RequireOAuth(ctx))
	for _, s := range scopes {
		assert.True(t, HasScope(ctx, s), s)
		require.NoError(t, RequireScope(ctx, s))
	}
	assert.False(t, HasScope(ctx, "no-such-scope"))
	identity, err := auth.IdentityFromContext(ctx)
	require.NoError(t, err)
	assert.Equal(t, "oauth:"+clientID, identity.Provider)
	assert.Equal(t, subject, identity.Subject)
}

// assertNotOAuth asserts that ctx is not an OAuth request and carries
// nothing of one.
func assertNotOAuth(t *testing.T, ctx context.Context) {
	t.Helper()
	assert.False(t, IsOAuthRequest(ctx), "IsOAuthRequest")
	assert.Empty(t, OAuthClientIDFromContext(ctx))
	assert.Nil(t, OAuthScopesFromContext(ctx))
	assert.False(t, HasScope(ctx, "read"))
	assert.False(t, HasAnyScope(ctx, "read", "write", "admin"))
	require.ErrorIs(t, RequireOAuth(ctx), ErrOAuthRequired)
	require.ErrorIs(t, RequireScope(ctx, "read"), ErrOAuthRequired)
}

// assertRefused asserts that the bearer token of ctx was refused by the
// injector: the request is not authenticated and not an OAuth request, and
// stays that way.
func assertRefused(t *testing.T, ctx context.Context, target error) {
	t.Helper()
	for range 3 {
		assertNotOAuth(t, ctx)
		_, err := auth.IdentityFromContext(ctx)
		require.Error(t, err)
		if target != nil {
			require.ErrorIs(t, err, target)
		}
		assert.NotEqual(t, "ALLOWED", modelAGuard(ctx, "read"))
	}
}

// assertAttributes asserts that the helpers report an OAuth request of
// client "web" with exactly the given scopes. It says nothing about whether
// the token is still valid.
func assertAttributes(t *testing.T, ctx context.Context, scopes ...string) {
	t.Helper()
	assert.True(t, IsOAuthRequest(ctx), "IsOAuthRequest")
	assert.Equal(t, "web", OAuthClientIDFromContext(ctx))
	assert.Equal(t, scopes, OAuthScopesFromContext(ctx))
	require.NoError(t, RequireOAuth(ctx))
	for _, s := range scopes {
		assert.True(t, HasScope(ctx, s), s)
		require.NoError(t, RequireScope(ctx, s))
	}
	assert.False(t, HasScope(ctx, "no-such-scope"))
	require.ErrorIs(t, RequireScope(ctx, "no-such-scope"), ErrMissingScope)
}

// heldGuard is what a handler does that took the caller's identity earlier
// in the request (in an interceptor, or when a stream opened) and applies the
// README's guard later.
func heldGuard(ctx context.Context, scope string) string {
	if IsOAuthRequest(ctx) {
		if !HasScope(ctx, scope) {
			return "DENIED"
		}
	}
	return "ALLOWED"
}

func setFailures(bl *probeBlocklist, n int) {
	bl.mu.Lock()
	defer bl.mu.Unlock()
	bl.failures = n
}

// expire replaces the record of an access token with one that has expired.
func expire(t *testing.T, store TokenStore, token string) {
	t.Helper()
	info, err := store.GetByAccess(context.Background(), TokenDigest(token))
	require.NoError(t, err)
	require.NoError(t, store.RemoveByAccess(context.Background(), info.Access))
	info.AccessCreateAt = time.Now().Add(-2 * info.AccessExpiresIn)
	require.NoError(t, store.Create(context.Background(), info))
}

// The injector checks the token once, and every identity call checks it
// again, as on v0.7.0.
func TestOAuthRequest_UsableToken(t *testing.T) {
	p, store := fallbackPlugin(t)
	bl := newProbeBlocklist(0)
	ctx := serverCtx(p, bl, fallbackToken)
	assert.Equal(t, 1, store.count(), "the injector's lookup")
	assert.Equal(t, 1, bl.count())

	assertAttributes(t, ctx, "read", "write")
	assert.True(t, HasAllScopes(ctx, "read", "write"))
	assert.Equal(t, "DENIED", heldGuard(ctx, "admin"))
	assert.Equal(t, 1, store.count(), "the helpers read the context")

	for i := range 3 {
		assertToken(t, ctx, "web", "user-1", "read", "write")
		assert.Equal(t, "DENIED", modelAGuard(ctx, "admin"))
		assert.Equal(t, "ALLOWED", modelAGuard(ctx, "read"))
		assert.Equal(t, 1+2*(i+1), store.count(), "one lookup per identity call")
		assert.Equal(t, 1+2*(i+1), bl.count())
	}
}

// As on v0.7.0: an accepted token with no scopes has an empty scope list,
// and a request that is not an OAuth request has none.
func TestOAuthRequest_ScopelessToken(t *testing.T) {
	p, store := fallbackPlugin(t)
	require.NoError(t, store.Create(context.Background(), TokenInfo{ClientID: "web", UserID: "user-1", Scope: "",
		Access: TokenDigest("no-scope"), AccessCreateAt: time.Now(), AccessExpiresIn: time.Hour}))
	ctx := serverCtx(p, newProbeBlocklist(0), "no-scope")
	scopes := OAuthScopesFromContext(ctx)
	assert.NotNil(t, scopes)
	assert.Empty(t, scopes)
	assert.True(t, IsOAuthRequest(ctx))
	assert.False(t, HasScope(ctx, "read"))
	assert.Equal(t, "DENIED", modelAGuard(ctx, "read"))

	assert.Nil(t, OAuthScopesFromContext(serverCtx(p, newProbeBlocklist(0), "")))
	assert.Nil(t, OAuthScopesFromContext(serverCtx(p, newProbeBlocklist(0), "junk")))
}

// The token store or the blocklist cannot answer when the injector checks
// the token, and recovers during the request. On v0.7.0 the identity
// extractor's own lookup then succeeded, and the handler had the token's
// user with no client ID and no scopes. Now the token is refused for that
// request, with the injector's error and without another lookup, and the
// next request is fine.
func TestOAuthRequest_InjectorFailsThenStoreRecovers(t *testing.T) {
	for _, tt := range []struct {
		name   string
		break_ func(store *probeStore, bl *probeBlocklist)
		want   string
	}{
		{"blocklist error", func(_ *probeStore, bl *probeBlocklist) { setFailures(bl, 1) }, "blocklist storage is down"},
		{"token store error", func(s *probeStore, _ *probeBlocklist) { s.failNext(1) }, ""},
	} {
		for _, legacy := range []bool{false, true} {
			for _, helpersFirst := range []bool{true, false} {
				t.Run(fmt.Sprintf("%s, legacy %v, helpers first %v", tt.name, legacy, helpersFirst), func(t *testing.T) {
					p, store := fallbackPlugin(t, func(b *Builder) { b.WithLegacyRawTokenLookup(legacy) })
					bl := newProbeBlocklist(0)
					tt.break_(store, bl)
					ctx := serverCtx(p, bl, fallbackToken)
					storeLookups, blLookups := store.count(), bl.count()

					if helpersFirst {
						require.False(t, IsOAuthRequest(ctx)) // What the handler is told.
						require.Equal(t, "UNAUTHENTICATED", modelAGuard(ctx, "admin"))
					}
					_, first := auth.IdentityFromContext(ctx)
					require.Error(t, first, "an identity now would be the token's user without the token's scopes")
					if tt.want != "" {
						assert.Contains(t, first.Error(), tt.want, "the error the check returned")
					}
					for range 5 {
						assertRefused(t, ctx, nil)
						_, err := auth.IdentityFromContext(ctx)
						assert.Equal(t, first, err, "the same error every time")
					}
					assert.Equal(t, storeLookups, store.count(), "refused without another lookup")
					assert.Equal(t, blLookups, bl.count())

					// Derived contexts are bound as well.
					child, cancel := context.WithCancel(ctx)
					defer cancel()
					assertRefused(t, child, nil)

					assertToken(t, serverCtx(p, bl, fallbackToken), "web", "user-1", "read", "write")
				})
			}
		}
	}
}

// The error a refused token gets is the one v0.7.0's extractor returned.
func TestOAuthRequest_RefusalErrors(t *testing.T) {
	identityErr := func(ctx context.Context) error {
		_, err := auth.IdentityFromContext(ctx)
		return err
	}
	p, store := fallbackPlugin(t)
	require.ErrorIs(t, identityErr(serverCtx(p, newProbeBlocklist(0), "unknown-token")), auth.ErrInvalidToken)

	// With the raw-value fallback off, a store error is a failed lookup.
	store.failNext(1)
	require.ErrorIs(t, identityErr(serverCtx(p, newProbeBlocklist(0), fallbackToken)), auth.ErrInvalidToken)

	legacy, legacyStore := fallbackPlugin(t, func(b *Builder) { b.WithLegacyRawTokenLookup(true) })
	legacyStore.failNext(1)
	require.ErrorIs(t, identityErr(serverCtx(legacy, newProbeBlocklist(0), fallbackToken)), errTokenStoreUnavailable)

	bl := newProbeBlocklist(0)
	_, err := bl.Block(context.Background(), oauthSessionID(fallbackToken), time.Time{})
	require.NoError(t, err)
	require.ErrorIs(t, identityErr(serverCtx(p, bl, fallbackToken)), auth.ErrRevoked)

	expire(t, store, otherToken)
	require.ErrorIs(t, identityErr(serverCtx(p, newProbeBlocklist(0), otherToken)), auth.ErrInvalidToken)
}

// The injector accepted the token; a later identity call hits a store or
// blocklist error. That call fails, the next one succeeds, and the client ID
// and scopes are there throughout: the failure never looks like a
// first-party request.
func TestOAuthRequest_FlapAfterTheInjector(t *testing.T) {
	for _, what := range []string{"blocklist", "token store"} {
		t.Run(what, func(t *testing.T) {
			p, store := fallbackPlugin(t)
			bl := newProbeBlocklist(0)
			ctx := serverCtx(p, bl, fallbackToken)
			assertToken(t, ctx, "web", "user-1", "read", "write")

			if what == "blocklist" {
				setFailures(bl, 1)
			} else {
				store.failNext(1)
			}
			assertAttributes(t, ctx, "read", "write")
			_, err := auth.IdentityFromContext(ctx)
			require.Error(t, err, "that call")
			assertAttributes(t, ctx, "read", "write")
			assert.Equal(t, "DENIED", heldGuard(ctx, "admin"))

			assertToken(t, ctx, "web", "user-1", "read", "write")
		})
	}
}

// A handler holds the identity from earlier in the request (an interceptor,
// or the opening of a stream). The token then expires or is revoked. The
// helpers go on describing the token, so the scope guard keeps denying, and
// the identity, asked for again, is refused on the very next call.
func TestOAuthRequest_HeldIdentityAcrossExpiryAndRevocation(t *testing.T) {
	const readOnly = "read-only-token"
	for _, how := range []string{"expires", "record removed", "session blocked"} {
		t.Run(how, func(t *testing.T) {
			p, store := fallbackPlugin(t)
			require.NoError(t, store.Create(context.Background(), TokenInfo{ClientID: "web", UserID: "user-1", Scope: "read",
				Access: TokenDigest(readOnly), AccessCreateAt: time.Now(), AccessExpiresIn: time.Hour}))
			bl := newProbeBlocklist(0)
			ctx := serverCtx(p, bl, readOnly)
			_, err := auth.IdentityFromContext(ctx)
			require.NoError(t, err)
			require.Equal(t, "DENIED", heldGuard(ctx, "write"))

			want := auth.ErrInvalidToken
			switch how {
			case "expires":
				expire(t, store, readOnly)
			case "record removed": // What /oauth/revoke does.
				require.NoError(t, store.RemoveByAccess(context.Background(), TokenDigest(readOnly)))
			default:
				_, err := bl.Block(context.Background(), oauthSessionID(readOnly), time.Time{})
				require.NoError(t, err)
				want = auth.ErrRevoked
			}

			for range 3 {
				assert.Equal(t, "DENIED", heldGuard(ctx, "write"), "a read-only token must not pass the write guard")
				assertAttributes(t, ctx, "read")
				_, err = auth.IdentityFromContext(ctx)
				require.ErrorIs(t, err, want)
			}
		})
	}
}

// The helpers do not depend on the context still being alive. On the lazy
// design this replaced, a helper called on a context that had ended said
// "not an OAuth request" and the identity was accepted a moment later.
func TestOAuthRequest_EndedContext(t *testing.T) {
	p, _ := fallbackPlugin(t)
	for _, kind := range []string{"cancelled", "deadline passed"} {
		t.Run(kind, func(t *testing.T) {
			request := serverCtx(p, newProbeBlocklist(0), fallbackToken)
			ctx, cancel := context.WithCancel(request)
			if kind == "deadline passed" {
				ctx, cancel = context.WithDeadline(request, time.Now().Add(-time.Second))
			}
			cancel()

			require.True(t, IsOAuthRequest(ctx))
			assert.Equal(t, "DENIED", heldGuard(ctx, "admin"))
			_, err := auth.IdentityFromContext(ctx)
			require.NoError(t, err, "the in-memory store does not consult the context")
			assertAttributes(t, ctx, "read", "write")
		})
	}

	// The request's own context has ended by the time the injector runs, and
	// the store honours it. The token is refused for the request.
	t.Run("ended before the injector, store honours the context", func(t *testing.T) {
		inner := &probeStore{TokenStore: NewMemoryTokenStore()}
		hp := hashedTestPlugin(ctxStore{inner}, nil)
		require.NoError(t, inner.Create(context.Background(), TokenInfo{ClientID: "web", UserID: "user-1", Scope: "read",
			Access: TokenDigest(fallbackToken), AccessCreateAt: time.Now(), AccessExpiresIn: time.Hour}))
		base, cancel := context.WithCancel(auth.WithBlockist(testCtx(""), auth.NewMemoryBlocklist()))
		cancel()
		ctx := hp.injectOAuthContext(bearerCtx(auth.WithIdentityExtractors(base, hp.extractIdentityFromOAuthToken), fallbackToken))
		assertRefused(t, ctx, nil)
		// Also through a context that is alive again.
		assertRefused(t, context.WithoutCancel(ctx), nil)
	})
}

// ctxStore honours its context, as a database driver does: it waits for the
// hook, if there is one, or for the context to end.
type ctxStore struct{ *probeStore }

func (s ctxStore) GetByAccess(ctx context.Context, access string) (TokenInfo, error) {
	if err := ctx.Err(); err != nil {
		return TokenInfo{}, err
	}
	return s.probeStore.GetByAccess(ctx, access)
}

// hangStore never answers; it returns when its context ends.
type hangStore struct{ TokenStore }

func (hangStore) GetByAccess(ctx context.Context, _ string) (TokenInfo, error) {
	<-ctx.Done()
	return TokenInfo{}, ctx.Err()
}

// Checking a token starts no goroutines and leaves nothing behind when the
// caller goes away.
func TestOAuthRequest_NoGoroutinesLeftBehind(t *testing.T) {
	p := hashedTestPlugin(hangStore{NewMemoryTokenStore()}, nil)
	before := runtime.NumGoroutine()
	for i := range 500 {
		base, cancel := context.WithCancel(auth.WithBlockist(testCtx(""), auth.NewMemoryBlocklist()))
		cancel() // The client hung up.
		base = auth.WithIdentityExtractors(base, p.extractIdentityFromOAuthToken)
		ctx := p.injectOAuthContext(bearerCtx(base, fmt.Sprintf("bearer-%d", i)))
		assert.False(t, IsOAuthRequest(ctx))
		_, err := auth.IdentityFromContext(ctx)
		require.Error(t, err)
	}
	assert.LessOrEqual(t, runtime.NumGoroutine(), before, "goroutines before and after")
}

// A bearer the token store does not know costs one lookup in the injector
// and none in the extractor (four with the raw-value fallback on, which also
// checks that the digest is not another kind of credential and tries the raw
// value). On v0.7.0 every identity call looked it up again.
func TestOAuthRequest_JunkBearerLookups(t *testing.T) {
	for _, tt := range []struct {
		legacy bool
		want   int
	}{{false, 1}, {true, 4}} {
		t.Run(fmt.Sprintf("legacy %v", tt.legacy), func(t *testing.T) {
			var mu sync.Mutex
			n := 0
			fs := &failingStore{recordingStore: newRecordingStore(), fail: func(tokenKind, string) error {
				mu.Lock()
				defer mu.Unlock()
				n++
				return nil
			}}
			p := hashedTestPlugin(fs, func(b *Builder) { b.WithLegacyRawTokenLookup(tt.legacy) })
			bl := newProbeBlocklist(0)
			ctx := serverCtx(p, bl, "junk-opaque-bearer")
			lookups := func() int {
				mu.Lock()
				defer mu.Unlock()
				return n
			}
			assert.Equal(t, tt.want, lookups(), "injector")
			for range 4 {
				_ = IsOAuthRequest(ctx)
				_, err := auth.IdentityFromContext(ctx)
				require.ErrorIs(t, err, auth.ErrInvalidToken)
			}
			assert.Equal(t, tt.want, lookups(), "extractor")
			assert.Zero(t, bl.count())
		})
	}

	// No bearer, or an identity token: the injector looks nothing up.
	p, store := fallbackPlugin(t)
	assertNotOAuth(t, serverCtx(p, newProbeBlocklist(0), ""))
	assertNotOAuth(t, serverCtx(p, newProbeBlocklist(0), "aaa.bbb.ccc"))
	assert.Zero(t, store.count())
}

// WithOAuthClientID and WithOAuthScopes behave as on v0.7.0: an accepted
// token replaces what was set before the plugin's injector, what was set
// before stays when no token is accepted, and what is set after applies.
func TestOAuthRequest_Setters(t *testing.T) {
	p, _ := fallbackPlugin(t)
	pin := func(ctx context.Context) context.Context {
		return WithOAuthClientID(WithOAuthScopes(ctx, []string{"admin"}), "app-set")
	}
	// An earlier injector sets a client ID and scopes, then the plugin's runs.
	early := func(bl auth.Blocklist, bearer string) context.Context {
		ctx := auth.WithBlockist(testCtx(""), bl)
		ctx = auth.WithIdentityExtractors(ctx, p.extractIdentityFromOAuthToken)
		if bearer != "" {
			ctx = bearerCtx(ctx, bearer)
		}
		return p.injectOAuthContext(pin(ctx))
	}
	pinned := func(t *testing.T, ctx context.Context) {
		t.Helper()
		assert.True(t, IsOAuthRequest(ctx))
		assert.Equal(t, "app-set", OAuthClientIDFromContext(ctx))
		assert.Equal(t, []string{"admin"}, OAuthScopesFromContext(ctx))
	}

	t.Run("before the injector, accepted token", func(t *testing.T) {
		ctx := early(newProbeBlocklist(0), fallbackToken)
		assertToken(t, ctx, "web", "user-1", "read", "write")
		assert.False(t, HasScope(ctx, "admin"), "an earlier injector cannot give a token scopes")
	})

	t.Run("before the injector, no accepted token", func(t *testing.T) {
		pinned(t, early(newProbeBlocklist(0), ""))
		pinned(t, early(newProbeBlocklist(0), "aaa.bbb.ccc"))
		pinned(t, early(newProbeBlocklist(1), fallbackToken))
		junk := early(newProbeBlocklist(0), "junk")
		pinned(t, junk)
		_, err := auth.IdentityFromContext(junk)
		require.ErrorIs(t, err, auth.ErrInvalidToken, "the refused token still does not authenticate")
	})

	t.Run("after the injector", func(t *testing.T) {
		request := serverCtx(p, newProbeBlocklist(0), fallbackToken)

		// An interceptor narrows the token's scopes.
		narrowed := WithOAuthScopes(request, []string{"read"})
		assert.Equal(t, []string{"read"}, OAuthScopesFromContext(narrowed))
		assert.False(t, HasScope(narrowed, "write"))
		assert.Equal(t, "web", OAuthClientIDFromContext(narrowed))
		child := context.WithValue(narrowed, struct{ k string }{"k"}, 1)
		assert.False(t, HasScope(child, "write"))
		assert.True(t, HasScope(request, "write"), "the request's own context is unaffected")

		assert.Equal(t, "acting-for", OAuthClientIDFromContext(WithOAuthClientID(request, "acting-for")))
		assert.False(t, IsOAuthRequest(WithOAuthClientID(request, "")))

		// Marking a request the application authenticated itself.
		pinned(t, pin(serverCtx(p, newProbeBlocklist(0), "my-own-opaque-credential")))
		pinned(t, pin(serverCtx(p, newProbeBlocklist(0), "")))

		// The injector run again re-attaches the token's values.
		again := p.injectOAuthContext(narrowed)
		assert.Equal(t, []string{"read", "write"}, OAuthScopesFromContext(again))
	})

	t.Run("without a server", func(t *testing.T) {
		ctx := pin(context.Background())
		pinned(t, ctx)
		require.NoError(t, RequireScope(ctx, "admin"))
		require.ErrorIs(t, RequireScope(ctx, "write"), ErrMissingScope)
		pinned(t, bearerCtx(ctx, "anything"))
		assert.False(t, IsOAuthRequest(WithOAuthScopes(context.Background(), []string{"read"})))
	})
}

// Contexts derived from the request's, with the authorization metadata
// replaced: everything is as on v0.7.0. The client ID and scopes are context
// values and stay; the identity is decided for the bearer the derived
// context presents, by a check of its own.
func TestOAuthRequest_DerivedContexts(t *testing.T) {
	identity := func(ctx context.Context) (string, error) {
		id, err := auth.IdentityFromContext(ctx)
		return id.Subject, err
	}

	t.Run("request with an accepted token", func(t *testing.T) {
		p, _ := fallbackPlugin(t)
		request := serverCtx(p, newProbeBlocklist(0), fallbackToken)
		assertToken(t, request, "web", "user-1", "read", "write")

		noBearer := metadata.NewIncomingContext(request, metadata.Pairs("x-request-id", "1"))
		assertAttributes(t, noBearer, "read", "write")
		_, err := identity(noBearer)
		require.ErrorIs(t, err, auth.ErrNotFound)

		unknown := bearerCtx(request, "unknown-token")
		assertAttributes(t, unknown, "read", "write")
		_, err = identity(unknown)
		require.ErrorIs(t, err, auth.ErrInvalidToken)

		jwtShaped := bearerCtx(request, "a.b.c")
		assertAttributes(t, jwtShaped, "read", "write")
		_, err = p.extractIdentityFromOAuthToken(jwtShaped)
		require.ErrorIs(t, err, auth.ErrNotFound)

		// Another valid token: its identity, the request's attributes. This
		// is the case the verdict does not cover; see oauthVerdict.
		other := bearerCtx(request, otherToken)
		subject, err := identity(other)
		require.NoError(t, err)
		assert.Equal(t, "user-2", subject)
		assertAttributes(t, other, "read", "write")

		assertAttributes(t, context.WithoutCancel(request), "read", "write")
		assertToken(t, request, "web", "user-1", "read", "write")
	})

	// The refusal is for the bearer the injector saw, not for the request
	// whatever it presents.
	t.Run("request with a refused bearer", func(t *testing.T) {
		p, _ := fallbackPlugin(t)
		request := serverCtx(p, newProbeBlocklist(0), "junk")
		assertRefused(t, request, auth.ErrInvalidToken)

		valid := bearerCtx(request, fallbackToken)
		subject, err := identity(valid)
		require.NoError(t, err, "as on v0.7.0")
		assert.Equal(t, "user-1", subject)
		assertNotOAuth(t, valid)

		assertRefused(t, request, auth.ErrInvalidToken)
	})

	// A verdict of another plugin instance does not bind this one.
	t.Run("another plugin's verdict", func(t *testing.T) {
		p, _ := fallbackPlugin(t)
		other := hashedTestPlugin(NewMemoryTokenStore(), nil)
		ctx := auth.WithBlockist(testCtx(""), auth.NewMemoryBlocklist())
		ctx = other.injectOAuthContext(bearerCtx(ctx, fallbackToken)) // Refused: other does not know it.
		_, err := p.extractIdentityFromOAuthToken(ctx)
		require.NoError(t, err)
		_, err = other.extractIdentityFromOAuthToken(ctx)
		require.ErrorIs(t, err, auth.ErrInvalidToken)
	})
}

// A context assembled by hand with only the extractor, as on v0.7.0: the
// extractor checks the token on every call.
func TestOAuthRequest_ExtractorWithoutInjector(t *testing.T) {
	p, store := fallbackPlugin(t)
	ctx := auth.WithBlockist(testCtx(""), auth.NewMemoryBlocklist())
	ctx = auth.WithIdentityExtractors(bearerCtx(ctx, fallbackToken), p.extractIdentityFromOAuthToken)
	for range 3 {
		identity, err := auth.IdentityFromContext(ctx)
		require.NoError(t, err)
		assert.Equal(t, "oauth:web", identity.Provider)
	}
	assert.Equal(t, 3, store.count())
	assert.False(t, IsOAuthRequest(ctx), "nothing set the client ID")

	store.failNext(1)
	_, err := p.extractIdentityFromOAuthToken(ctx)
	require.Error(t, err)
	_, err = p.extractIdentityFromOAuthToken(ctx)
	require.NoError(t, err, "nothing binds a context the injector did not see")

	_, err = p.extractIdentityFromOAuthToken(bearerCtx(ctx, "junk"))
	require.ErrorIs(t, err, auth.ErrInvalidToken)
	_, err = p.extractIdentityFromOAuthToken(bearerCtx(ctx, "aaa.bbb.ccc"))
	require.ErrorIs(t, err, auth.ErrNotFound)
}

// Each request has its own verdict.
func TestOAuthRequest_RequestsAreIndependent(t *testing.T) {
	p, _ := fallbackPlugin(t)
	bl := newProbeBlocklist(0)
	first := serverCtx(p, bl, fallbackToken)
	assertToken(t, first, "web", "user-1", "read", "write")

	_, err := bl.Block(context.Background(), oauthSessionID(fallbackToken), time.Time{})
	require.NoError(t, err)
	assertRefused(t, serverCtx(p, bl, fallbackToken), auth.ErrRevoked)
	assertToken(t, serverCtx(p, bl, otherToken), "other", "user-2", "admin")
}

// Tokens the plugin refuses are not OAuth requests, and a cookie or another
// extractor does not rescue a request that presents a bad opaque bearer.
func TestOAuthRequest_RefusedTokens(t *testing.T) {
	p, store := fallbackPlugin(t)
	require.NoError(t, store.Create(context.Background(), TokenInfo{
		ClientID: "web", UserID: "user-1", Scope: "read",
		Access: TokenDigest("expired-token"), AccessCreateAt: time.Now().Add(-2 * time.Hour), AccessExpiresIn: time.Hour,
	}))
	session := func(context.Context) (auth.Identity, error) {
		return auth.Identity{Subject: "cookie-user", SessionID: "s", Provider: "fake", AuthTime: time.Now()}, nil
	}
	// The OAuth extractor is first in the chain, as on a server.
	withSession := func(bearer string) context.Context {
		ctx := auth.WithBlockist(testCtx(""), auth.NewMemoryBlocklist())
		ctx = auth.WithIdentityExtractors(ctx, p.extractIdentityFromOAuthToken, session)
		if bearer != "" {
			ctx = bearerCtx(ctx, bearer)
		}
		return p.injectOAuthContext(ctx)
	}

	assertRefused(t, withSession("not-a-token"), auth.ErrInvalidToken)
	assertRefused(t, withSession("expired-token"), auth.ErrInvalidToken)

	bl := newProbeBlocklist(0)
	_, err := bl.Block(context.Background(), oauthSessionID(fallbackToken), time.Time{})
	require.NoError(t, err)
	assertRefused(t, serverCtx(p, bl, fallbackToken), auth.ErrRevoked)

	// No bearer, or an identity token: the session authenticates, and it is
	// not an OAuth request.
	for _, bearer := range []string{"", "aaa.bbb.ccc"} {
		ctx := withSession(bearer)
		assertNotOAuth(t, ctx)
		identity, err := auth.IdentityFromContext(ctx)
		require.NoError(t, err)
		assert.Equal(t, "cookie-user", identity.Subject)
	}
}

// Every sequence of four moments in a request: the injector, then three
// calls, each either the identity or the helpers, each under one of five
// conditions (stores fine, token store failing, blocklist failing, token
// expired, token's session blocked) that holds for that moment only.
// Whenever any identity call accepted the token, every helper call in the
// request, earlier or later, must have reported an OAuth request with the
// token's client and exactly its scopes.
func TestOAuthRequest_Invariant(t *testing.T) {
	const token = "invariant-token"
	conditions := []string{"ok", "store error", "blocklist error", "expired", "blocked"}
	const steps = 3
	sequences := 1
	for range steps {
		sequences *= len(conditions) * 2
	}
	accepted := 0
	for _, atInjector := range conditions {
		for seq := range sequences {
			p, store := fallbackPlugin(t)
			info := TokenInfo{ClientID: "web", UserID: "user-1", Scope: "read", Access: TokenDigest(token), AccessExpiresIn: time.Hour}
			memory := auth.NewMemoryBlocklist()
			bl := &probeBlocklist{Blocklist: memory}
			// apply puts one condition in place and lifts the previous one.
			apply := func(condition string) {
				_ = store.RemoveByAccess(context.Background(), info.Access)
				info.AccessCreateAt = time.Now()
				store.failNext(0)
				setFailures(bl, 0)
				bl.mu.Lock()
				bl.Blocklist = memory
				bl.mu.Unlock()
				switch condition {
				case "store error":
					store.failNext(-1)
				case "blocklist error":
					setFailures(bl, -1)
				case "expired":
					info.AccessCreateAt = time.Now().Add(-2 * time.Hour)
				case "blocked":
					blocked := auth.NewMemoryBlocklist()
					_, err := blocked.Block(context.Background(), oauthSessionID(token), time.Time{})
					require.NoError(t, err)
					bl.mu.Lock()
					bl.Blocklist = blocked
					bl.mu.Unlock()
				}
				require.NoError(t, store.Create(context.Background(), info))
			}

			apply(atInjector)
			ctx := serverCtx(p, bl, token)

			var trace []string
			everAccepted, helperNotOAuth := false, false
			n := seq
			for range steps {
				condition := conditions[n%len(conditions)]
				n /= len(conditions)
				askIdentity := n%2 == 0
				n /= 2
				apply(condition)
				if askIdentity {
					identity, err := auth.IdentityFromContext(ctx)
					trace = append(trace, fmt.Sprintf("%s: identity err=%v", condition, err))
					if err == nil {
						everAccepted = true
						require.Equal(t, "ok", condition, "accepted under %q: %v", condition, trace)
						require.Equal(t, "user-1", identity.Subject)
						require.Equal(t, "oauth:web", identity.Provider)
					}
					continue
				}
				isOAuth := IsOAuthRequest(ctx)
				trace = append(trace, fmt.Sprintf("%s: IsOAuthRequest=%v", condition, isOAuth))
				if !isOAuth {
					helperNotOAuth = true
					require.Empty(t, OAuthClientIDFromContext(ctx))
					require.Nil(t, OAuthScopesFromContext(ctx))
					continue
				}
				require.Equal(t, "web", OAuthClientIDFromContext(ctx), "%v", trace)
				require.Equal(t, []string{"read"}, OAuthScopesFromContext(ctx), "%v", trace)
				require.Equal(t, "DENIED", heldGuard(ctx, "write"), "%v", trace)
			}
			if everAccepted {
				accepted++
				require.False(t, helperNotOAuth, "injector under %q, then %v", atInjector, trace)
				require.True(t, IsOAuthRequest(ctx), "injector under %q, then %v", atInjector, trace)
				require.Equal(t, "ok", atInjector, "accepted after the injector refused: %v", trace)
			}
			if atInjector != "ok" {
				require.False(t, IsOAuthRequest(ctx), "injector under %q", atInjector)
			}
		}
	}
	assert.Positive(t, accepted, "the test exercised accepted identities")
}

// The answer comes from the token, not from the look of an identity: another
// extractor that returns an "oauth:" provider does not make the request an
// OAuth request.
func TestOAuthRequest_CannotBeSpoofedByAnotherExtractor(t *testing.T) {
	p, _ := fallbackPlugin(t)
	imitation := func(context.Context) (auth.Identity, error) {
		return auth.Identity{Subject: "user-1", SessionID: "s", Provider: "oauth:web", AuthTime: time.Now()}, nil
	}
	for _, bearer := range []string{"", "not-a-token", "aaa.bbb.ccc"} {
		ctx := serverCtx(p, newProbeBlocklist(0), bearer, imitation)
		identity, err := auth.IdentityFromContext(ctx)
		require.NoError(t, err)
		require.Equal(t, "oauth:web", identity.Provider)
		assertNotOAuth(t, ctx)
	}
}

// A token is checked in a context the auth plugin has not prepared, which is
// what the injector did on v0.7.0 when the oauth plugin was registered first.
// The plugin says so, once, and the token is refused for the request.
func TestOAuthRequest_MissingAuthContextIsLoudAndRefused(t *testing.T) {
	p, _ := fallbackPlugin(t)
	logs := &errorCapture{Logger: logging.NewDevLogger()}
	base := logging.With(context.Background(), logs)
	logged := func() []string {
		logs.mu.Lock()
		defer logs.mu.Unlock()
		return slices.Clone(logs.errors)
	}

	// No blocklist in the context.
	request := func() context.Context {
		ctx := auth.WithIdentityExtractors(bearerCtx(base, fallbackToken), p.extractIdentityFromOAuthToken)
		return p.injectOAuthContext(ctx)
	}
	first := request()
	assertRefused(t, first, auth.ErrNoBlocklist)
	for range 5 {
		assertRefused(t, request(), auth.ErrNoBlocklist)
	}
	require.Len(t, logged(), 1, "logged once, not per request")
	assert.Contains(t, logged()[0], "without the auth plugin's blocklist")

	// This is the v0.7.0 defect: the auth plugin's context arrives after the
	// injector ran. The token stays refused.
	assertRefused(t, auth.WithBlockist(first, auth.NewMemoryBlocklist()), auth.ErrNoBlocklist)

	// A failing blocklist and an unknown token are not wiring errors, and
	// another plugin instance logs for itself.
	assertRefused(t, serverCtx(p, newProbeBlocklist(-1), fallbackToken), nil)
	assertRefused(t, p.injectOAuthContext(bearerCtx(base, "junk")), nil)
	require.Len(t, logged(), 1)
	other, _ := fallbackPlugin(t)
	assertRefused(t, other.injectOAuthContext(bearerCtx(base, fallbackToken)), nil)
	require.Len(t, logged(), 2)
}

// A token record without a client ID would authenticate as its user while
// IsOAuthRequest ("the request has a client ID") is false. The plugin never
// stores one; a record like that from a custom store is refused.
func TestOAuthRequest_RecordWithoutClientIDIsRefused(t *testing.T) {
	p, store := fallbackPlugin(t)
	const token = "access-token-without-a-client"
	require.NoError(t, store.Create(context.Background(), TokenInfo{
		UserID: "user-3", Scope: "read", Access: TokenDigest(token),
		AccessCreateAt: time.Now(), AccessExpiresIn: time.Hour,
	}))

	ctx := serverCtx(p, auth.NewMemoryBlocklist(), token)
	_, err := auth.IdentityFromContext(ctx)
	require.ErrorIs(t, err, auth.ErrInvalidToken)
	assert.False(t, IsOAuthRequest(ctx))
	assert.Empty(t, OAuthScopesFromContext(ctx))
}

// Two plugin instances keep separate verdicts: one instance's verdict on a
// bearer does not replace or lift the other's refusal.
func TestOAuthRequest_VerdictsArePerPlugin(t *testing.T) {
	a, storeA := fallbackPlugin(t)
	b, _ := fallbackPlugin(t)
	bl := auth.NewMemoryBlocklist()

	// A's injector cannot check the token; B's then accepts it.
	storeA.failNext(1)
	ctx := serverCtx(a, bl, fallbackToken)
	ctx = b.injectOAuthContext(ctx)

	_, err := a.extractIdentityFromOAuthToken(ctx)
	require.Error(t, err, "A refused the bearer for this request and must keep refusing it")
}
