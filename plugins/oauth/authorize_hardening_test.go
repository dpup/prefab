package oauth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/dpup/prefab/plugins/auth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/metadata"
)

// TestAuthorize_RequiresABrowserSession covers the rule that the endpoint
// does not accept a credential software can hold as the user being present.
// e2e_test.go runs the attacks against a real server; this covers each way
// the credential can show up, for a client that needs consent, a Trusted one
// and an application's own user handler.
func TestAuthorize_RequiresABrowserSession(t *testing.T) {
	type mutate func(r *http.Request) *http.Request
	header := func(name, value string) mutate {
		return func(r *http.Request) *http.Request {
			r.Header.Set(name, value)
			return r
		}
	}
	withCtx := func(f func(context.Context) context.Context) mutate {
		return func(r *http.Request) *http.Request { return r.WithContext(f(r.Context())) }
	}
	refused := map[string]mutate{
		"bearer token":           header("Authorization", "Bearer SOMEOPAQUEACCESSTOKEN"),
		"lower-case scheme":      header("Authorization", "bearer SOMEOPAQUEACCESSTOKEN"),
		"identity JWT as bearer": header("Authorization", "Bearer aaa.bbb.ccc"),
		"token with no scheme":   header("Authorization", "aaa.bbb.ccc"),
		"basic":                  header("Authorization", "Basic YWFhLmJiYi5jY2M6"),
		"API key":                header("Authorization", "pak_0123456789abcdef"),
		"unknown scheme":         header("Authorization", "Negotiate abc"),
		"authorization metadata": withCtx(func(ctx context.Context) context.Context {
			return metadata.NewIncomingContext(ctx, metadata.Pairs("authorization", "Bearer SOMEOPAQUEACCESSTOKEN"))
		}),
		"second metadata value": withCtx(func(ctx context.Context) context.Context {
			return metadata.NewIncomingContext(ctx, metadata.MD{"authorization": {"", "Bearer SOMEOPAQUEACCESSTOKEN"}})
		}),
		"OAuth request context": withCtx(func(ctx context.Context) context.Context {
			return WithOAuthClientID(ctx, "web")
		}),
		"delegated identity": withCtx(func(ctx context.Context) context.Context {
			return auth.WithIdentityExtractors(ctx, func(context.Context) (auth.Identity, error) {
				return auth.Identity{Subject: "user-1", Delegation: &auth.DelegationInfo{DelegatorSub: "admin"}}, nil
			})
		}),
	}

	handlerCalls := 0
	plugins := map[string]*OAuthPlugin{
		"default handler": authorizeTestPlugin(newRecordingStore(), nil),
		"custom handler": authorizeTestPlugin(newRecordingStore(), func(b *Builder) {
			b.WithUserAuthorizationHandler(func(http.ResponseWriter, *http.Request) (string, error) {
				handlerCalls++
				return "user-1", nil
			})
		}),
	}

	for pluginName, p := range plugins {
		store, _ := p.tokenStore.store.(*recordingStore)
		for _, clientID := range []string{"web", "first-party"} {
			for name, mut := range refused {
				t.Run(pluginName+"/"+clientID+"/"+name, func(t *testing.T) {
					before := handlerCalls
					req := httptest.NewRequest(http.MethodGet, authorizePath+"?"+authorizeQuery(clientID).Encode(), nil).
						WithContext(testCtx("user-1"))
					w := httptest.NewRecorder()
					p.authorizeHandler().ServeHTTP(w, mut(req))

					loc, err := url.Parse(w.Header().Get("Location"))
					require.NoError(t, err)
					assert.Equal(t, "access_denied", loc.Query().Get("error"), "status %d body %s", w.Code, w.Body.String())
					assert.Equal(t, "st4te", loc.Query().Get("state"))
					assert.NotContains(t, w.Body.String(), consentTokenField, "no consent form for a token holder")
					assertNoCode(t, w, store)
					assert.Equal(t, before, handlerCalls, "the user handler must not even be consulted")
				})
			}
		}
	}

	t.Run("the consent POST applies the same rule", func(t *testing.T) {
		store := newRecordingStore()
		p := authorizeTestPlugin(store, nil)
		page := authorizeGET(p, "user-1", authorizeQuery("web"))
		fields, cookies := consentForm(t, page), page.Result().Cookies()
		fields.Set(ConsentDecisionField, ConsentApprove)

		for name, mut := range refused {
			req := httptest.NewRequest(http.MethodPost, authorizePath, strings.NewReader(fields.Encode())).
				WithContext(testCtx("user-1"))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			for _, c := range cookies {
				req.AddCookie(c)
			}
			w := httptest.NewRecorder()
			p.authorizeHandler().ServeHTTP(w, mut(req))
			assert.Contains(t, w.Header().Get("Location"), "error=access_denied", name)
			assertNoCode(t, w, store)
		}

		// The refusals left the form usable for the user it was shown to.
		w := authorizePOST(p, "user-1", "", fields, cookies)
		require.Equal(t, http.StatusSeeOther, w.Code, w.Body.String())
		assert.Contains(t, w.Header().Get("Location"), "code=")
	})

	t.Run("control: a session with no Authorization header is accepted", func(t *testing.T) {
		p := authorizeTestPlugin(nil, nil)
		for _, mut := range []mutate{
			func(r *http.Request) *http.Request { return r },
			header("Authorization", ""),
			header("Authorization", "   "),
			withCtx(func(ctx context.Context) context.Context {
				return metadata.NewIncomingContext(ctx, metadata.Pairs("x-other", "1"))
			}),
		} {
			req := httptest.NewRequest(http.MethodGet, authorizePath+"?"+authorizeQuery("first-party").Encode(), nil).
				WithContext(testCtx("user-1"))
			w := httptest.NewRecorder()
			p.authorizeHandler().ServeHTTP(w, mut(req))
			assert.Contains(t, w.Header().Get("Location"), "code=")
		}
	})
}

// consumingBarrierStore is a barrierStore that passes ConsumeCode through to
// the store it wraps, as a shared database-backed store would offer it.
type consumingBarrierStore struct {
	*barrierStore
	consumed atomic.Int32
}

func (s *consumingBarrierStore) ConsumeCode(ctx context.Context, code string) (TokenInfo, error) {
	s.consumed.Add(1)
	return s.TokenStore.(CodeConsumer).ConsumeCode(ctx, code)
}

// plainMissStore reports a missing code with an error the plugin does not
// know, the way sql.ErrNoRows would arrive from a naive store.
type plainMissStore struct{ TokenStore }

func (s plainMissStore) GetByCode(ctx context.Context, code string) (TokenInfo, error) {
	info, err := s.TokenStore.GetByCode(ctx, code)
	if err != nil {
		return info, assert.AnError
	}
	return info, nil
}

// TestToken_CodeSingleUseAcrossInstances: two plugin instances share a token
// store, as two server processes would, and redeem the same code at the same
// moment. Each has its own in-process guard, so only the store can make the
// code single use.
func TestToken_CodeSingleUseAcrossInstances(t *testing.T) {
	race := func(t *testing.T, shared TokenStore) (ok int, statuses []int, bodies []map[string]any) {
		t.Helper()
		clients := newMemoryClientStore()
		instance := func() *OAuthPlugin {
			return NewBuilder().
				WithClient(Client{ID: "fp2", Secret: "fp2-secret", Trusted: true, Scopes: []string{"read", "write"}, RedirectURIs: []string{testRedirectURI}}).
				WithIssuer("https://auth.example.com").WithEnforcePKCE(true).
				WithTokenStore(shared).WithClientStore(clients).Build()
		}
		instances := []*OAuthPlugin{instance(), instance()}
		code := codeFor(t, instances[0], true)

		statuses = make([]int, 2)
		bodies = make([]map[string]any, 2)
		var wg sync.WaitGroup
		for i := range instances {
			wg.Add(1)
			go func() {
				defer wg.Done()
				w, body := postForm(t, instances[i].tokenHandler(), "/oauth/token", url.Values{
					"grant_type": {"authorization_code"}, "code": {code},
					"redirect_uri": {testRedirectURI}, "code_verifier": {testVerifier},
				}, "fp2", "fp2-secret")
				statuses[i], bodies[i] = w.Code, body
			}()
		}
		wg.Wait()
		for _, s := range statuses {
			if s == http.StatusOK {
				ok++
			}
		}
		return ok, statuses, bodies
	}
	barrier := func() *barrierStore {
		b := &barrierStore{TokenStore: NewMemoryTokenStore(), parties: 2}
		b.cond = sync.NewCond(&b.mu)
		return b
	}

	t.Run("a store that implements CodeConsumer redeems the code once", func(t *testing.T) {
		store := &consumingBarrierStore{barrierStore: barrier()}
		ok, statuses, bodies := race(t, store)
		assert.Equal(t, 1, ok, "statuses: %v", statuses)
		assert.Equal(t, int32(2), store.consumed.Load(), "both instances must have got as far as consuming")
		for i, s := range statuses {
			if s != http.StatusOK {
				assert.Equal(t, "invalid_grant", bodies[i]["error"], "the loser is told the code is spent, status %d", s)
				assert.Nil(t, bodies[i]["access_token"])
			}
		}
	})

	// Without the optional interface nothing shared arbitrates, and both
	// instances issue tokens. This is the documented gap, pinned so that the
	// documentation and the code cannot drift apart unnoticed.
	t.Run("a store without it leaves the cross-instance window open", func(t *testing.T) {
		store := barrier() // embeds the TokenStore interface: no ConsumeCode
		_, isConsumer := TokenStore(store).(CodeConsumer)
		require.False(t, isConsumer)
		ok, statuses, _ := race(t, store)
		assert.Equal(t, 2, ok, "statuses: %v", statuses)
	})

	t.Run("the built-in store implements CodeConsumer", func(t *testing.T) {
		store := NewMemoryTokenStore()
		consumer, ok := store.(CodeConsumer)
		require.True(t, ok)
		ctx := context.Background()
		require.NoError(t, store.Create(ctx, TokenInfo{ClientID: "c", Code: "digest-1"}))
		info, err := consumer.ConsumeCode(ctx, "digest-1")
		require.NoError(t, err)
		assert.Equal(t, "c", info.ClientID)
		_, err = consumer.ConsumeCode(ctx, "digest-1")
		require.ErrorIs(t, err, ErrInvalidGrant)
		_, err = store.GetByCode(ctx, "digest-1")
		require.ErrorIs(t, err, ErrInvalidGrant)
	})

	t.Run("ConsumeCode replaces RemoveByCode and gets the digest", func(t *testing.T) {
		rec := newRecordingStore()
		store := &consumingRecorder{recordingStore: rec}
		p := authorizeTestPlugin(store, nil)
		code := codeFor2(t, p)
		w, _ := postForm(t, p.tokenHandler(), "/oauth/token", url.Values{
			"grant_type": {"authorization_code"}, "code": {code},
			"redirect_uri": {testRedirectURI}, "code_verifier": {testVerifier},
		}, "first-party", "fp-secret")
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.Equal(t, []string{TokenDigest(code)}, store.consumed)
		assert.Zero(t, store.removedByCode, "RemoveByCode is not called as well")
	})

	t.Run("a store that reports a missing code with its own error yields a 500", func(t *testing.T) {
		p := authorizeTestPlugin(plainMissStore{NewMemoryTokenStore()}, nil)
		w, body := postForm(t, p.tokenHandler(), "/oauth/token", url.Values{
			"grant_type": {"authorization_code"}, "code": {"never-issued"}, "redirect_uri": {testRedirectURI},
		}, "first-party", "fp-secret")
		assert.Equal(t, http.StatusInternalServerError, w.Code, "documented: only ErrInvalidGrant means 'no such code'")
		assert.Equal(t, "server_error", body["error"])

		// The same request against a store that follows the contract.
		p = authorizeTestPlugin(NewMemoryTokenStore(), nil)
		w, body = postForm(t, p.tokenHandler(), "/oauth/token", url.Values{
			"grant_type": {"authorization_code"}, "code": {"never-issued"}, "redirect_uri": {testRedirectURI},
		}, "first-party", "fp-secret")
		assert.NotEqual(t, http.StatusInternalServerError, w.Code)
		assert.Equal(t, "invalid_grant", body["error"])
	})
}

type consumingRecorder struct {
	*recordingStore
	consumed      []string
	removedByCode int
}

func (s *consumingRecorder) ConsumeCode(ctx context.Context, code string) (TokenInfo, error) {
	s.consumed = append(s.consumed, code)
	return s.TokenStore.(CodeConsumer).ConsumeCode(ctx, code)
}

func (s *consumingRecorder) RemoveByCode(ctx context.Context, code string) error {
	s.removedByCode++
	return s.recordingStore.RemoveByCode(ctx, code)
}

// codeFor2 obtains a code for the trusted "first-party" test client.
func codeFor2(t *testing.T, p *OAuthPlugin) string {
	t.Helper()
	w := authorizeGET(p, "user-1", authorizeQuery("first-party"))
	loc, err := url.Parse(w.Header().Get("Location"))
	require.NoError(t, err)
	code := loc.Query().Get("code")
	require.NotEmpty(t, code, "%d %s", w.Code, w.Body.String())
	return code
}

// TestRedirectURI_Registration covers what may be registered as a redirect URI.
func TestRedirectURI_Registration(t *testing.T) {
	accepted := []string{
		"https://app.example.com/callback",
		"https://app.example.com/cb?tenant=1",
		"https://app.example.com/cb?a=1;b=2&z=1",
		"https://app.example.com/cb?",
		"HTTPS://APP.example.com/cb",
		"http://localhost:3000/callback",
		"http://127.0.0.1/callback",
		"http://127.0.0.1:51004/cb",
		"http://[::1]:51004/cb",
		"http://intranet.example/callback",
		"myapp://callback",
		"com.example.app:/oauth2redirect",
		"com.example.app://auth/callback?source=app",
		"https://app.example.com/cb?codex=1&estate=2&error_code=3",
	}
	for _, u := range accepted {
		require.NoError(t, (&Client{ID: "c", Public: true, RedirectURIs: []string{u}}).Validate(), "%q", u)
	}

	rejected := map[string]string{}
	for _, c := range [][2]string{
		{"", "empty"},
		{"/callback", "absolute"},
		{"app.example.com/callback", "absolute"},
		{"https://app.example.com/cb#frag", "fragment"},
		{"https://app.example.com/cb#", "fragment"},
		{"myapp://callback#x", "fragment"},
		{"javascript:alert(1)", "javascript:"},
		{"javascript:alert(1)//", "javascript:"},
		{"JavaScript:alert(1)", "javascript:"},
		{"data:text/html,<script>alert(1)</script>", "data:"},
		{"DATA:text/html;base64,PHNjcmlwdD4=", "data:"},
		{"vbscript:msgbox(1)", "vbscript:"},
		{"file:///etc/passwd", "file:"},
		{"File:///C:/Users/x", "file:"},
		{"https://app.example.com/cb?code=preset", "code"},
		{"https://app.example.com/cb?a=1&state=x", "state"},
		{"https://app.example.com/cb?a=1;error=x", "error"},
		{"https://app.example.com/cb?%63ode=x", "code"},
		{"https://app.example.com/cb?error_description", "error_description"},
		{"https://app.example.com/a b", "spaces"},
		{"https://app.example.com/cb\nhttps://evil", "control"},
		{"https://app.example.com/cb\x7f", "control"},
	} {
		rejected[c[0]] = c[1]
	}
	for u, why := range rejected {
		err := (&Client{ID: "c", Public: true, RedirectURIs: []string{u}}).Validate()
		require.ErrorIs(t, err, ErrInvalidClient, "%q", u)
		assert.Contains(t, err.Error(), why, "%q", u)
		assert.Panics(t, func() { NewBuilder().WithClient(Client{ID: "c", Public: true, RedirectURIs: []string{u}}) }, "%q", u)
	}

	// A ClientStore is not obliged to validate what it returns. A URI that
	// would be rejected at registration is not honoured at request time
	// either, even on an exact match.
	t.Run("a bad URI from a ClientStore is not redirected to", func(t *testing.T) {
		for u := range rejected {
			if u == "" {
				continue
			}
			clients := newMemoryClientStore()
			clients.clients["sloppy"] = &Client{ID: "sloppy", Secret: "s", Trusted: true, Scopes: []string{"read", "write"}, RedirectURIs: []string{u}}
			p := NewBuilder().WithIssuer("https://auth.example.com").WithEnforcePKCE(true).WithClientStore(clients).Build()
			q := authorizeQuery("sloppy")
			q.Set("redirect_uri", u)
			w := authorizeGET(p, "user-1", q)
			assert.Equal(t, http.StatusBadRequest, w.Code, "%q", u)
			assert.Empty(t, w.Header().Get("Location"), "%q", u)
		}
	})
}

// TestAuthorize_RedirectKeepsTheRegisteredURI: the response parameters are
// appended to the registered URI as text. Nothing the client registered is
// re-encoded, reordered or dropped.
func TestAuthorize_RedirectKeepsTheRegisteredURI(t *testing.T) {
	for _, registered := range []string{
		"https://app.example.com/cb",
		"https://app.example.com/cb?tenant=1",
		"https://app.example.com/cb?a=1;b=2&z=1&c=3",
		"https://app.example.com/cb?z=1&a=2&z=0",
		"https://app.example.com/cb?q=a+b%20c%2Fd&empty=&flag",
		"https://app.example.com/cb?",
		"https://app.example.com/cb?x=1&",
		"HTTPS://APP.example.com/cb",
		"https://app.example.com/p%61th/%2e%2e/cb",
		"com.example.app:/oauth",
		"myapp://callback",
		"http://127.0.0.1:51004/cb",
	} {
		p := NewBuilder().
			WithClient(Client{ID: "fp", Secret: "s", Trusted: true, Scopes: []string{"read", "write"}, RedirectURIs: []string{registered}}).
			WithClient(Client{ID: "tp", Secret: "s", Scopes: []string{"read", "write"}, RedirectURIs: []string{registered}}).
			WithIssuer("https://auth.example.com").WithEnforcePKCE(true).WithConsentSigningKey(testConsentKey).Build()

		wantPrefix := registered
		switch {
		case strings.HasSuffix(registered, "?"), strings.HasSuffix(registered, "&"):
		case strings.Contains(registered, "?"):
			wantPrefix += "&"
		default:
			wantPrefix += "?"
		}

		t.Run("code/"+registered, func(t *testing.T) {
			q := authorizeQuery("fp")
			q.Set("redirect_uri", registered)
			q.Set("state", "a b&c=d#e")
			w := authorizeGET(p, "user-1", q)
			require.Equal(t, http.StatusFound, w.Code, w.Body.String())
			loc := w.Header().Get("Location")
			rest, ok := strings.CutPrefix(loc, wantPrefix)
			require.True(t, ok, "Location %q does not start with %q", loc, wantPrefix)
			added, err := url.ParseQuery(rest)
			require.NoError(t, err)
			assert.Len(t, added, 2, "only code and state are added: %q", rest)
			assert.NotEmpty(t, added.Get("code"))
			assert.Equal(t, "a b&c=d#e", added.Get("state"), "state is encoded, not spliced in")
			assert.NotContains(t, rest, "#")
		})

		t.Run("error after consent denial/"+registered, func(t *testing.T) {
			q := authorizeQuery("tp")
			q.Set("redirect_uri", registered)
			page := authorizeGET(p, "user-1", q)
			w := submitConsent(p, "user-1", consentForm(t, page), ConsentDeny, page.Result().Cookies())
			require.Equal(t, http.StatusSeeOther, w.Code, w.Body.String())
			rest, ok := strings.CutPrefix(w.Header().Get("Location"), wantPrefix)
			require.True(t, ok, "Location %q does not start with %q", w.Header().Get("Location"), wantPrefix)
			added, err := url.ParseQuery(rest)
			require.NoError(t, err)
			assert.Equal(t, "access_denied", added.Get("error"))
			assert.Equal(t, "st4te", added.Get("state"))
		})
	}
}
