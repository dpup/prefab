package magiclink

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dpup/prefab"
	"github.com/dpup/prefab/errors"
	"github.com/dpup/prefab/plugins/auth"
	"github.com/dpup/prefab/plugins/storage"
	"github.com/dpup/prefab/plugins/storage/memstore"
	"github.com/dpup/prefab/plugins/storage/sqlite"
	"github.com/dpup/prefab/serverutil"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// redeemCtx is a request context with what handleToken needs: a key to sign
// the identity token with and a blocklist to record the redemption in.
func redeemCtx(t *testing.T, bl auth.Blocklist) context.Context {
	t.Helper()
	ctx := auth.WithSigningKeyForTest(t.Context())
	if bl != nil {
		ctx = auth.WithBlockist(ctx, bl)
	}
	return ctx
}

func newLinkPlugin() *MagicLinkPlugin {
	return withOptionKeys(Plugin(WithSigningKey(testStrongKey), WithExpiration(15*time.Minute)))
}

func TestHandleToken_linkIsSingleUse(t *testing.T) {
	for name, issueToken := range map[string]bool{"issue_token": true, "cookie": false} {
		t.Run(name, func(t *testing.T) {
			p := newLinkPlugin()
			bl := auth.NewMemoryBlocklist()
			ctx := redeemCtx(t, bl)
			if !issueToken {
				ctx = withCookieSink(ctx)
			}
			link, err := p.generateToken("user@example.com")
			require.NoError(t, err)

			resp, err := p.handleToken(ctx, link, issueToken, "")
			require.NoError(t, err)
			assert.True(t, resp.Issued)

			for range 3 {
				resp, err = p.handleToken(ctx, link, issueToken, "")
				require.ErrorIs(t, err, ErrLinkAlreadyUsed)
				assert.Nil(t, resp)
				assert.Equal(t, codes.InvalidArgument, status.Code(err))
			}

			// The other redemption path is closed as well.
			_, err = p.handleToken(withCookieSink(ctx), link, !issueToken, "")
			require.ErrorIs(t, err, ErrLinkAlreadyUsed)

			// A different link for the same address is unaffected.
			other, err := p.generateToken("user@example.com")
			require.NoError(t, err)
			_, err = p.handleToken(ctx, other, true, "")
			require.NoError(t, err)
		})
	}
}

// Requests racing to redeem one link: exactly one is logged in.
func TestHandleToken_concurrentRedemption(t *testing.T) {
	blocklists := map[string]func() auth.Blocklist{
		"memory":  auth.NewMemoryBlocklist,
		"storage": func() auth.Blocklist { return auth.NewBlocklist(memstore.New()) },
	}
	for name, newBlocklist := range blocklists {
		t.Run(name, func(t *testing.T) {
			p := newLinkPlugin()
			ctx := redeemCtx(t, newBlocklist())

			for round := range 25 {
				link, err := p.generateToken(fmt.Sprintf("user%d@example.com", round))
				require.NoError(t, err)

				const attempts = 24
				var issued, alreadyUsed, other atomic.Int32
				var wg sync.WaitGroup
				start := make(chan struct{})
				for range attempts {
					wg.Go(func() {
						<-start
						resp, err := p.handleToken(ctx, link, true, "")
						switch {
						case err == nil && resp.Token != "":
							issued.Add(1)
						case errors.Is(err, ErrLinkAlreadyUsed):
							alreadyUsed.Add(1)
						default:
							other.Add(1)
						}
					})
				}
				close(start)
				wg.Wait()

				require.Equal(t, int32(1), issued.Load(), "round %d: exactly one redemption succeeds", round)
				require.Equal(t, int32(attempts-1), alreadyUsed.Load(), "round %d", round)
				require.Zero(t, other.Load(), "round %d", round)
			}
		})
	}
}

type failingBlocklist struct{ err error }

func (f failingBlocklist) IsBlocked(context.Context, string) (bool, error) { return false, nil }
func (f failingBlocklist) Block(context.Context, string, time.Time) (bool, error) {
	return false, f.err
}

// recordingBlocklist remembers what was blocked and until when.
type recordingBlocklist struct {
	auth.Blocklist
	mu      sync.Mutex
	expires map[string]time.Time
}

func (r *recordingBlocklist) Block(ctx context.Context, key string, expiresAt time.Time) (bool, error) {
	r.mu.Lock()
	if r.expires == nil {
		r.expires = map[string]time.Time{}
	}
	r.expires[key] = expiresAt
	r.mu.Unlock()
	return r.Blocklist.Block(ctx, key, expiresAt)
}

// If the redemption cannot be recorded, nobody is logged in: the link could
// otherwise be used again.
func TestHandleToken_failsClosedWhenRedemptionCannotBeRecorded(t *testing.T) {
	p := newLinkPlugin()
	link, err := p.generateToken("user@example.com")
	require.NoError(t, err)

	t.Run("blocklist error", func(t *testing.T) {
		boom := errors.New("blocklist unavailable")
		resp, err := p.handleToken(redeemCtx(t, failingBlocklist{err: boom}), link, true, "")
		require.ErrorIs(t, err, boom)
		assert.Nil(t, resp)
		assert.Equal(t, codes.Internal, status.Code(err))
	})

	t.Run("no blocklist in context", func(t *testing.T) {
		// The test helper supplies a blocklist; take it away again.
		resp, err := p.handleToken(auth.WithBlockist(redeemCtx(t, nil), nil), link, true, "")
		require.ErrorIs(t, err, auth.ErrNoBlocklist)
		assert.Nil(t, resp)
	})

	// A server that cannot mint an identity token does not use the link up
	// either: the token is minted before the redemption is recorded.
	t.Run("no identity signing key", func(t *testing.T) {
		bl := &recordingBlocklist{Blocklist: auth.NewMemoryBlocklist()}
		resp, err := p.handleToken(auth.WithBlockist(t.Context(), bl), link, true, "")
		require.Error(t, err)
		assert.Nil(t, resp)
		assert.Empty(t, bl.expires, "nothing was recorded")
	})

	// Neither failure consumed the link.
	resp, err := p.handleToken(redeemCtx(t, auth.NewMemoryBlocklist()), link, true, "")
	require.NoError(t, err)
	assert.NotEmpty(t, resp.Token)
}

// Invalid tokens are rejected before anything is recorded, so a forged or
// expired token cannot be used to fill the blocklist or to burn someone's link.
func TestHandleToken_invalidTokensAreNotRecorded(t *testing.T) {
	p := newLinkPlugin()
	rec := &recordingBlocklist{Blocklist: auth.NewMemoryBlocklist()}
	ctx := redeemCtx(t, rec)

	link, err := p.generateToken("user@example.com")
	require.NoError(t, err)
	claims := &Claims{}
	_, _, err = jwt.NewParser().ParseUnverified(link, claims)
	require.NoError(t, err)

	otherKey := []byte("b7c1e9f24a6d8035c2e4f6a8b0d1c3e5f7a9b2d4c6e8f0a1")
	expired := *claims
	expired.ExpiresAt = jwt.NewNumericDate(time.Now().Add(-time.Minute))
	noID := *claims
	noID.ID = ""
	noEmail := *claims
	noEmail.Email = ""

	for name, token := range map[string]string{
		"garbage":        "not-a-token",
		"wrong key":      signLink(t, jwt.SigningMethodHS256, otherKey, claims),
		"expired":        signLink(t, jwt.SigningMethodHS256, testStrongKey, &expired),
		"no jti":         signLink(t, jwt.SigningMethodHS256, testStrongKey, &noID),
		"no email":       signLink(t, jwt.SigningMethodHS256, testStrongKey, &noEmail),
		"tampered claim": link[:len(link)-4] + "AAAA",
	} {
		_, err := p.handleToken(ctx, token, true, "")
		require.Error(t, err, name)
		require.NotErrorIs(t, err, ErrLinkAlreadyUsed, name)
	}
	assert.Empty(t, rec.expires, "nothing was recorded for invalid tokens")

	// The genuine link still works after all those attempts.
	_, err = p.handleToken(ctx, link, true, "")
	require.NoError(t, err)
}

// The record of a redeemed link lasts as long as the link and is kept apart
// from revoked sessions: redeeming a link must not revoke the session it
// creates.
func TestHandleToken_redemptionRecord(t *testing.T) {
	p := newLinkPlugin()
	rec := &recordingBlocklist{Blocklist: auth.NewMemoryBlocklist()}
	ctx := auth.WithIdentityExtractorsForTest(redeemCtx(t, rec))

	link, err := p.generateToken("user@example.com")
	require.NoError(t, err)
	claims := &Claims{}
	_, _, err = jwt.NewParser().ParseUnverified(link, claims)
	require.NoError(t, err)

	resp, err := p.handleToken(ctx, link, true, "")
	require.NoError(t, err)

	require.Len(t, rec.expires, 1)
	expiresAt, ok := rec.expires[redeemedKeyPrefix+claims.ID]
	require.True(t, ok, "recorded under the namespaced link id")
	assert.WithinDuration(t, claims.ExpiresAt.Add(auth.BlocklistExpiryMargin), expiresAt, time.Second)

	// The identity token that was issued is valid, has its own session id, and
	// that session is not blocked.
	identity, err := auth.ParseIdentityToken(ctx, resp.Token)
	require.NoError(t, err)
	assert.Equal(t, "user@example.com", identity.Subject)
	assert.Equal(t, ProviderName, identity.Provider)
	assert.True(t, identity.EmailVerified)
	assert.NotEmpty(t, identity.SessionID)
	assert.NotEqual(t, claims.ID, identity.SessionID)

	// Revoking a session with the same id as a link does not redeem the link,
	// and the reverse.
	other, err := p.generateToken("other@example.com")
	require.NoError(t, err)
	otherClaims := &Claims{}
	_, _, err = jwt.NewParser().ParseUnverified(other, otherClaims)
	require.NoError(t, err)
	_, err = auth.Block(ctx, otherClaims.ID, time.Now().Add(time.Hour))
	require.NoError(t, err)
	_, err = p.handleToken(ctx, other, true, "")
	require.NoError(t, err, "a blocked session id is not a redeemed link")
}

// --- Token confusion ----------------------------------------------------------

// An identity token is never accepted as a magic link, even in the worst
// case: the same signing key and the issuer and audience of a link.
func TestParseToken_rejectsIdentityTokens(t *testing.T) {
	ctx := serverutil.WithAddress(auth.WithSigningKeyForTest(t.Context()), jwtIssuer)
	sharedKey, err := auth.SigningKeyFromContext(ctx)
	require.NoError(t, err)
	// Constructed directly, as Init refuses to share the key.
	p := withOptionKeys(Plugin(WithSigningKey(sharedKey), WithExpiration(15*time.Minute)))
	bl := auth.NewMemoryBlocklist()

	identity := auth.Identity{Provider: "pwdauth", Subject: "attacker", SessionID: "s1", Email: "victim@example.com", AuthTime: time.Now()}

	// A real identity token.
	idt, err := auth.IdentityToken(ctx, identity)
	require.NoError(t, err)
	_, err = p.parseToken(idt)
	require.Error(t, err)

	// The same claims shaped to pass every claim check a link is subject to:
	// issuer "prefab", audience "magiclink", an email, a jti and an expiry,
	// signed with the link key. Only its type gives it away.
	now := time.Now()
	shaped := &auth.Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        "s1",
			Subject:   "attacker",
			Issuer:    jwtIssuer,
			Audience:  jwt.ClaimStrings{jwtAudience},
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
		},
		Email:    "victim@example.com",
		Provider: "pwdauth",
		AuthTime: jwt.NewNumericDate(now),
	}
	asIdentity, err := jwt.NewWithClaims(jwt.SigningMethodHS256, shaped).SignedString(sharedKey)
	require.NoError(t, err)
	untyped := jwt.NewWithClaims(jwt.SigningMethodHS256, shaped)
	delete(untyped.Header, "typ")
	noTyp, err := untyped.SignedString(sharedKey)
	require.NoError(t, err)

	for name, token := range map[string]string{`typ "JWT"`: asIdentity, "no typ": noTyp} {
		_, err = p.parseToken(token)
		require.Error(t, err, name)
		assert.Contains(t, err.Error(), "not a magic link token", name)

		resp, err := p.handleToken(auth.WithBlockist(ctx, bl), token, true, "")
		require.Error(t, err, name)
		assert.Nil(t, resp, name)
	}

	// Control: with the link type the very same claims are a valid link, which
	// is what makes the type check the thing under test.
	_, err = p.parseToken(signLink(t, jwt.SigningMethodHS256, sharedKey, shaped))
	require.NoError(t, err)
}

// A magic-link token is never accepted as an identity token, even with the
// same signing key and a server whose address and audience match the link's.
func TestMagicLinkToken_isNotAnIdentityToken(t *testing.T) {
	ctx := serverutil.WithAddress(auth.WithIdentityExtractorsForTest(t.Context()), jwtIssuer)
	sharedKey, err := auth.SigningKeyFromContext(ctx)
	require.NoError(t, err)
	p := withOptionKeys(Plugin(WithSigningKey(sharedKey), WithExpiration(15*time.Minute)))

	link, err := p.generateToken("victim@example.com")
	require.NoError(t, err)
	_, err = auth.ParseIdentityToken(ctx, link)
	require.Error(t, err)
}

// The server does not start when both kinds of token would share a key.
func TestMagicLinkPlugin_Init_rejectsSharedSigningKey(t *testing.T) {
	bareConfig(t)
	setConfigForTest(t, "auth.signingKey", nil)

	newRegistry := func(authKey string) *prefab.Registry {
		ap := auth.Plugin(auth.WithSigningKey(authKey), auth.WithExpiration(time.Hour))
		require.NoError(t, ap.Init(prefab.ContextWithEphemeralSigningKeys(t.Context()), &prefab.Registry{}))
		registry := depsRegistry()
		registry.Register(ap)
		return registry
	}

	p := Plugin(WithSigningKey(testStrongKey), WithExpiration(15*time.Minute))
	err := p.Init(t.Context(), newRegistry(string(testStrongKey)))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "auth.magiclink.signingKey must be different from auth.signingKey")
	assert.NotContains(t, err.Error(), string(testStrongKey))

	// A key that differs in bytes but not in what HMAC does with it is the
	// same key: HMAC pads short keys with zero bytes.
	padded := append(append([]byte{}, testStrongKey...), 0)
	require.NoError(t, prefab.ValidateSigningKey(signingKeySpec, padded), "control: the key itself is acceptable")
	for name, keys := range map[string][2][]byte{
		"magic-link key has a trailing NUL": {testStrongKey, padded},
		"auth key has a trailing NUL":       {padded, testStrongKey},
	} {
		p = Plugin(WithSigningKey(keys[1]), WithExpiration(15*time.Minute))
		err = p.Init(t.Context(), newRegistry(string(keys[0])))
		require.Error(t, err, name)
		assert.Contains(t, err.Error(), "auth.magiclink.signingKey must be different from auth.signingKey", name)
	}

	p = withOptionKeys(Plugin(WithSigningKey(testStrongKey), WithExpiration(15*time.Minute)))
	require.NoError(t, p.Init(t.Context(), newRegistry("5e7a9c1b3d2f4068b1d3f5a7c9e0b2d4f6a8c0e2b4d6f8a1")))
}

// --- End to end -----------------------------------------------------------------

// loginHandlerPlugin registers the magic-link login handler without the email
// and template plugins, which need SMTP and template files.
type loginHandlerPlugin struct{ link *MagicLinkPlugin }

func (*loginHandlerPlugin) Name() string   { return "magiclink-under-test" }
func (*loginHandlerPlugin) Deps() []string { return []string{auth.PluginName} }
func (l *loginHandlerPlugin) Init(_ context.Context, r *prefab.Registry) error {
	r.Get(auth.PluginName).(*auth.AuthPlugin).AddLoginHandler(ProviderName, l.link.handleLogin)
	return nil
}

// Over HTTP, against a server with nothing but the auth plugin's defaults (no
// storage plugin, no custom blocklist): concurrent requests with one link log
// in exactly once, and the link stays dead afterwards.
func TestMagicLink_singleUseOverHTTP(t *testing.T) {
	bareConfig(t)
	setConfigForTest(t, "auth.signingKey", nil)

	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := l.Addr().(*net.TCPAddr).Port
	require.NoError(t, l.Close())
	address := fmt.Sprintf("http://127.0.0.1:%d", port)
	setConfigForTest(t, "address", address)

	p := newLinkPlugin()
	s := prefab.New(
		prefab.WithHost("127.0.0.1"),
		prefab.WithPort(port),
		prefab.WithPlugin(auth.Plugin(
			auth.WithSigningKey("5e7a9c1b3d2f4068b1d3f5a7c9e0b2d4f6a8c0e2b4d6f8a1"),
			auth.WithExpiration(time.Hour),
		)),
		prefab.WithPlugin(&loginHandlerPlugin{link: p}),
	)
	// Start only returns after a signal, so it is left running.
	go func() { _ = s.Start() }()
	t.Cleanup(func() { _ = s.Shutdown() })

	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	require.Eventually(t, func() bool {
		resp, err := client.Get(address + "/api/auth/me")
		if err != nil {
			return false
		}
		resp.Body.Close()
		return true
	}, 5*time.Second, 20*time.Millisecond)

	redeem := func(link string) (int, string) {
		payload, _ := json.Marshal(map[string]any{
			"provider": ProviderName, "creds": map[string]string{"token": link}, "issue_token": true,
		})
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, address+"/api/auth/login", bytes.NewReader(payload))
		if err != nil {
			return 0, err.Error()
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Csrf-Protection", "1")
		resp, err := client.Do(req)
		if err != nil {
			return 0, err.Error()
		}
		defer resp.Body.Close()
		var body struct {
			Token   string `json:"token"`
			Message string `json:"message"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&body)
		if resp.StatusCode == http.StatusOK {
			return resp.StatusCode, body.Token
		}
		return resp.StatusCode, body.Message
	}

	link, err := p.generateToken("user@example.com")
	require.NoError(t, err)

	const attempts = 16
	var ok, rejected atomic.Int32
	var token atomic.Value
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range attempts {
		wg.Go(func() {
			<-start
			code, body := redeem(link)
			switch code {
			case http.StatusOK:
				ok.Add(1)
				token.Store(body)
			case http.StatusBadRequest:
				rejected.Add(1)
			}
		})
	}
	close(start)
	wg.Wait()
	assert.Equal(t, int32(1), ok.Load(), "exactly one request is logged in")
	assert.Equal(t, int32(attempts-1), rejected.Load())

	code, msg := redeem(link)
	assert.Equal(t, http.StatusBadRequest, code)
	assert.Contains(t, msg, "already been used")

	// The one identity token that was issued works.
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, address+"/api/auth/me", nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+token.Load().(string))
	me, err := client.Do(req)
	require.NoError(t, err)
	me.Body.Close()
	assert.Equal(t, http.StatusOK, me.StatusCode)

	// And the link itself is not an identity token.
	req.Header.Set("Authorization", "Bearer "+link)
	asIdentity, err := client.Do(req)
	require.NoError(t, err)
	asIdentity.Body.Close()
	assert.NotEqual(t, http.StatusOK, asIdentity.StatusCode)
}

// cookieSink lets handlers that set response headers run outside a server.
type cookieSink struct{}

func (cookieSink) Method() string               { return "/test" }
func (cookieSink) SetHeader(metadata.MD) error  { return nil }
func (cookieSink) SendHeader(metadata.MD) error { return nil }
func (cookieSink) SetTrailer(metadata.MD) error { return nil }

func withCookieSink(ctx context.Context) context.Context {
	return grpc.NewContextWithServerTransportStream(ctx, cookieSink{})
}

// The reviewer's reproduction: 24 requests racing to redeem one link against
// a blocklist in a SQLite file. Exactly one wins and every other one is told
// the link was used; none fails with SQLITE_BUSY, which before the store had
// a busy timeout could leave a round with no winner at all.
func TestHandleToken_concurrentRedemptionOnSQLite(t *testing.T) {
	store := sqlite.New(filepath.Join(t.TempDir(), "blocklist.db"))
	require.NoError(t, storage.Plugin(store).(*storage.StoragePlugin).InitModel(&auth.BlockedToken{}))
	p := newLinkPlugin()
	ctx := redeemCtx(t, auth.NewBlocklist(store))

	for round := range 10 {
		link, err := p.generateToken(fmt.Sprintf("u%d@example.com", round))
		require.NoError(t, err)
		var issued, used, other atomic.Int32
		var sample atomic.Value
		var wg sync.WaitGroup
		start := make(chan struct{})
		for range 24 {
			wg.Go(func() {
				<-start
				resp, err := p.handleToken(ctx, link, true, "")
				switch {
				case err == nil && resp.Token != "":
					issued.Add(1)
				case errors.Is(err, ErrLinkAlreadyUsed):
					used.Add(1)
				default:
					other.Add(1)
					sample.Store(fmt.Sprint(err))
				}
			})
		}
		close(start)
		wg.Wait()
		require.Equal(t, int32(1), issued.Load(), "round %d", round)
		require.Equal(t, int32(23), used.Load(), "round %d", round)
		require.Zero(t, other.Load(), "round %d: %v", round, sample.Load())
	}
}

// What "single use" depends on. With the in-memory blocklist a restart
// forgets which links were redeemed, so one that has not expired works again;
// with a blocklist in a store that outlives the process it does not. The link
// lifetime bounds the first case, which is why it should be short.
func TestHandleToken_singleUseAcrossRestart(t *testing.T) {
	p := newLinkPlugin()

	t.Run("in-memory blocklist forgets", func(t *testing.T) {
		link, err := p.generateToken("user@example.com")
		require.NoError(t, err)
		_, err = p.handleToken(redeemCtx(t, auth.NewMemoryBlocklist()), link, true, "")
		require.NoError(t, err)
		// "Restart": a new process has a new, empty blocklist.
		_, err = p.handleToken(redeemCtx(t, auth.NewMemoryBlocklist()), link, true, "")
		require.NoError(t, err, "documented limit: the redemption was only remembered in memory")
	})

	t.Run("stored blocklist remembers", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "blocklist.db")
		open := func() auth.Blocklist {
			store := sqlite.New(path)
			require.NoError(t, storage.Plugin(store).(*storage.StoragePlugin).InitModel(&auth.BlockedToken{}))
			return auth.NewBlocklist(store)
		}
		link, err := p.generateToken("user@example.com")
		require.NoError(t, err)
		_, err = p.handleToken(redeemCtx(t, open()), link, true, "")
		require.NoError(t, err)
		_, err = p.handleToken(redeemCtx(t, open()), link, true, "")
		require.ErrorIs(t, err, ErrLinkAlreadyUsed)
	})
}
