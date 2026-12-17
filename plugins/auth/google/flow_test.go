package google

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dpup/prefab"
	"github.com/dpup/prefab/internal/logtest"
	"github.com/dpup/prefab/logging"
	"github.com/dpup/prefab/plugins/auth"
	"github.com/dpup/prefab/serverutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
	"google.golang.org/grpc/metadata"
)

// fakeGoogle stands in for Google's authorization, token and userinfo
// endpoints. It enforces what Google enforces: authorization codes are single
// use and, when a PKCE challenge was sent, can only be redeemed with the
// matching verifier.
type fakeGoogle struct {
	*httptest.Server

	mu          sync.Mutex
	codes       map[string]fakeGrant // code -> grant
	tokens      map[string]string    // access token -> email
	tokenCalls  int
	lastTokenRq url.Values
	failToken   bool
}

type fakeGrant struct {
	challenge string
	email     string
}

func newFakeGoogle(t *testing.T) *fakeGoogle {
	t.Helper()
	g := &fakeGoogle{codes: map[string]fakeGrant{}, tokens: map[string]string{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/token", g.handleToken)
	mux.HandleFunc("/userinfo", g.handleUserInfo)
	g.Server = httptest.NewServer(mux)
	t.Cleanup(g.Close)
	return g
}

// authorize plays the part of the user approving the request at Google: given
// the authorization URL the server redirected to, it returns the code Google
// would send back, signed in as email.
func (g *fakeGoogle) authorize(t *testing.T, authURL *url.URL, email string) string {
	t.Helper()
	q := authURL.Query()
	require.Equal(t, "S256", q.Get("code_challenge_method"), "PKCE must be requested")
	require.Len(t, q.Get("code_challenge"), 43)
	g.mu.Lock()
	defer g.mu.Unlock()
	code := fmt.Sprintf("code-%d", len(g.codes)+1)
	g.codes[code] = fakeGrant{challenge: q.Get("code_challenge"), email: email}
	return code
}

func (g *fakeGoogle) handleToken(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	g.mu.Lock()
	defer g.mu.Unlock()
	g.tokenCalls++
	g.lastTokenRq = r.PostForm

	code := r.PostForm.Get("code")
	grant, ok := g.codes[code]
	delete(g.codes, code) // Single use, also when the attempt fails.
	w.Header().Set("Content-Type", "application/json")
	if g.failToken || !ok || oauth2.S256ChallengeFromVerifier(r.PostForm.Get("code_verifier")) != grant.challenge {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
		return
	}
	token := "access-" + code
	g.tokens[token] = grant.email
	_ = json.NewEncoder(w).Encode(map[string]any{"access_token": token, "token_type": "Bearer", "expires_in": 3600})
}

func (g *fakeGoogle) handleUserInfo(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	email, ok := g.tokens[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
	g.mu.Unlock()
	if !ok {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"sub": "sub-" + email, "email": email, "name": "Name", "email_verified": true})
}

func (g *fakeGoogle) calls() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.tokenCalls
}

// startFlowServer runs a real prefab server with the auth and google plugins,
// with the google plugin pointed at fake. Requests go through the same mux,
// middleware, gateway and GRPC stack as production.
func startFlowServer(t *testing.T, fake *fakeGoogle, opts ...prefab.ServerOption) string {
	t.Helper()
	var lc net.ListenConfig
	l, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := l.Addr().(*net.TCPAddr).Port
	require.NoError(t, l.Close())

	p := Plugin(WithClient("client-id", "client-secret-of-reasonable-length"))
	p.endpoint = oauth2.Endpoint{AuthURL: fake.URL + "/auth", TokenURL: fake.URL + "/token", AuthStyle: oauth2.AuthStyleInParams}
	p.userInfoURL = fake.URL + "/userinfo"

	opts = append([]prefab.ServerOption{
		prefab.WithHost("127.0.0.1"),
		prefab.WithPort(port),
		prefab.WithPlugin(auth.Plugin(auth.WithSigningKey("google-flow-test-signing-key-32b!"))),
		prefab.WithPlugin(p),
	}, opts...)
	s := prefab.New(opts...)
	go func() { _ = s.Start() }()
	t.Cleanup(func() { _ = s.Shutdown() })

	addr := fmt.Sprintf("127.0.0.1:%d", port)
	require.Eventually(t, func() bool {
		var d net.Dialer
		c, err := d.DialContext(t.Context(), "tcp", addr)
		if err != nil {
			return false
		}
		_ = c.Close()
		return true
	}, 5*time.Second, 20*time.Millisecond)
	return "http://" + addr
}

// browser is a minimal user agent: it keeps cookies by name, honors deletions,
// and never follows a redirect on its own, so each test controls every hop.
type browser struct {
	t       *testing.T
	base    string
	cookies map[string]string
}

func newBrowser(t *testing.T, base string) *browser {
	return &browser{t: t, base: base, cookies: map[string]string{}}
}

type response struct {
	status   int
	header   http.Header
	body     string
	location *url.URL
}

func (r response) setCookie(name string) *http.Cookie {
	for _, c := range (&http.Response{Header: r.header}).Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func (b *browser) get(target string) response {
	b.t.Helper()
	if strings.HasPrefix(target, "/") {
		target = b.base + target
	}
	req, err := http.NewRequestWithContext(b.t.Context(), http.MethodGet, target, nil)
	require.NoError(b.t, err)
	for name, value := range b.cookies {
		req.AddCookie(&http.Cookie{Name: name, Value: value})
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	require.NoError(b.t, err)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(b.t, err)

	for _, c := range resp.Cookies() {
		if c.MaxAge < 0 || (!c.Expires.IsZero() && c.Expires.Before(time.Now())) {
			delete(b.cookies, c.Name)
		} else {
			b.cookies[c.Name] = c.Value
		}
	}
	out := response{status: resp.StatusCode, header: resp.Header, body: string(body)}
	if loc := resp.Header.Get("Location"); loc != "" {
		out.location, err = url.Parse(loc)
		require.NoError(b.t, err)
	}
	return out
}

// flow is one login in progress: what the server sent the browser to Google
// with, and what Google sends back.
type flow struct {
	authURL *url.URL
	state   string
	code    string
}

// callbackURL is the URL Google redirects the browser to.
func (f flow) callbackURL() string {
	return "/api/auth/google/callback?" + url.Values{"code": {f.code}, "state": {f.state}}.Encode()
}

// loginURL is the URL the callback handler forwards to, for tests that skip
// the callback hop.
func (f flow) loginURL(redirectURI string) string {
	return "/api/auth/login?" + url.Values{
		"provider":     {"google"},
		"redirect_uri": {redirectURI},
		"creds[code]":  {f.code},
		"creds[state]": {f.state},
	}.Encode()
}

// start begins a login in b and has email approve it at the fake Google.
func start(t *testing.T, b *browser, fake *fakeGoogle, dest, email string) flow {
	t.Helper()
	r := b.get("/api/auth/login?" + url.Values{"provider": {"google"}, "redirect_uri": {dest}}.Encode())
	require.Equal(t, http.StatusFound, r.status, r.body)
	require.NotNil(t, r.location)
	require.Equal(t, fake.URL+"/auth", r.location.Scheme+"://"+r.location.Host+r.location.Path)
	assertNoStore(t, r)
	f := flow{authURL: r.location, state: r.location.Query().Get("state")}
	require.NotEmpty(t, f.state)
	f.code = fake.authorize(t, r.location, email)
	return f
}

func assertNoStore(t *testing.T, r response) {
	t.Helper()
	assert.Equal(t, []string{"no-store"}, r.header.Values("Cache-Control"), "Cache-Control")
	assert.Equal(t, []string{"no-cache"}, r.header.Values("Pragma"), "Pragma")
}

// assertRejected checks that a response neither signs anyone in nor redirects
// anywhere.
func assertRejected(t *testing.T, r response) {
	t.Helper()
	assert.Equal(t, http.StatusBadRequest, r.status, r.body)
	assert.Nil(t, r.location, "a rejected request must not redirect")
	assert.Nil(t, r.setCookie("pf-id"))
	assert.Nil(t, r.setCookie("__Host-pf-id"))
}

const (
	flowCookieName = "pf-google-oauth"
	idCookieName   = "pf-id"
)

func TestGoogleFlow_success(t *testing.T) {
	fake := newFakeGoogle(t)
	base := startFlowServer(t, fake)
	b := newBrowser(t, base)

	f := start(t, b, fake, "/dashboard?tab=1", "walt@example.com")

	// Starting the login set the flow cookie.
	secret := b.cookies[flowCookieName]
	require.True(t, validFlowSecret(secret), "flow cookie must be set when redirecting to Google")
	assert.Equal(t, oauth2.S256ChallengeFromVerifier(secret), f.authURL.Query().Get("code_challenge"))
	assert.NotContains(t, f.authURL.String(), secret, "the secret must not leave in the URL")

	// Google redirects back. The callback only ever forwards to the login
	// endpoint on this server.
	r := b.get(f.callbackURL())
	require.Equal(t, http.StatusFound, r.status, r.body)
	assertNoStore(t, r)
	require.NotNil(t, r.location)
	assert.Empty(t, r.location.Host)
	assert.Equal(t, "/api/auth/login", r.location.Path)
	assert.Equal(t, "/dashboard?tab=1", r.location.Query().Get("redirect_uri"))
	assert.Equal(t, f.loginURL("/dashboard?tab=1"), r.location.String())
	assert.Contains(t, b.cookies, flowCookieName, "the cookie is still needed by the next hop")

	// The login endpoint exchanges the code and redirects to the destination.
	r = b.get(r.location.String())
	require.Equal(t, http.StatusFound, r.status, r.body)
	assertNoStore(t, r)
	assert.Equal(t, "/dashboard?tab=1", r.location.String())
	assert.Contains(t, b.cookies, idCookieName)
	assert.NotContains(t, b.cookies, flowCookieName, "the flow cookie must be cleared once used")
	gone := r.setCookie(flowCookieName)
	require.NotNil(t, gone)
	assert.Negative(t, gone.MaxAge)

	// The exchange used PKCE with the cookie's secret and the registered
	// callback URL.
	assert.Equal(t, 1, fake.calls())
	assert.Equal(t, secret, fake.lastTokenRq.Get("code_verifier"))
	assert.Equal(t, prefab.Config.String("address")+"/api/auth/google/callback", fake.lastTokenRq.Get("redirect_uri"))

	// And the browser is signed in as the Google user.
	r = b.get("/api/auth/me")
	require.Equal(t, http.StatusOK, r.status, r.body)
	assert.Contains(t, r.body, "walt@example.com")
}

func TestGoogleFlow_flowCookieAttributes(t *testing.T) {
	fake := newFakeGoogle(t)

	t.Run("local development", func(t *testing.T) {
		b := newBrowser(t, startFlowServer(t, fake))
		r := b.get("/api/auth/login?provider=google")
		c := r.setCookie("pf-google-oauth")
		require.NotNil(t, c)
		assert.True(t, c.HttpOnly)
		assert.False(t, c.Secure)
		assert.Equal(t, "/", c.Path)
		assert.Empty(t, c.Domain)
		assert.Equal(t, http.SameSiteLaxMode, c.SameSite)
		assert.Equal(t, 300, c.MaxAge)
	})

	t.Run("secure deployment", func(t *testing.T) {
		b := newBrowser(t, startFlowServer(t, fake, prefab.WithSecureCookies(true)))
		f := start(t, b, fake, "/dashboard", "walt@example.com")
		require.NotContains(t, b.cookies, "pf-google-oauth")
		secret := b.cookies["__Host-pf-google-oauth"]
		require.True(t, validFlowSecret(secret))

		// A cookie with the un-prefixed name is what a sibling subdomain could
		// plant. It must not be accepted in place of the real one.
		tossed := newBrowser(t, b.base)
		tossed.cookies["pf-google-oauth"] = secret
		assertRejected(t, tossed.get(f.callbackURL()))
		assertRejected(t, tossed.get(f.loginURL("/dashboard")))
		assert.Zero(t, fake.calls())

		r := b.get(f.loginURL("/dashboard"))
		require.Equal(t, http.StatusFound, r.status, r.body)
		assert.Contains(t, b.cookies, "__Host-pf-id")
		gone := r.setCookie("__Host-pf-google-oauth")
		require.NotNil(t, gone)
		assert.True(t, gone.Secure)
		assert.Negative(t, gone.MaxAge)
	})
}

// Login CSRF: the attacker completes the Google step with their own account
// and gets a victim's browser to finish the login. Before the flow cookie this
// signed the victim in as the attacker.
func TestGoogleFlow_loginCSRF(t *testing.T) {
	fake := newFakeGoogle(t)
	base := startFlowServer(t, fake)

	attacker := newBrowser(t, base)
	f := start(t, attacker, fake, "/dashboard", "attacker@example.com")

	t.Run("victim without a flow cookie", func(t *testing.T) {
		victim := newBrowser(t, base)
		assertRejected(t, victim.get(f.callbackURL()))
		assertRejected(t, victim.get(f.loginURL("/dashboard")))
		assert.NotContains(t, victim.cookies, idCookieName)
	})

	t.Run("victim with a login of their own in progress", func(t *testing.T) {
		victim := newBrowser(t, base)
		own := start(t, victim, fake, "/dashboard", "victim@example.com")
		before := victim.cookies[flowCookieName]

		for _, target := range []string{f.callbackURL(), f.loginURL("/dashboard")} {
			r := victim.get(target)
			assertRejected(t, r)
			assert.Nil(t, r.setCookie(flowCookieName), "a forged callback must not cancel the victim's own login")
		}
		assert.Equal(t, before, victim.cookies[flowCookieName])

		// Mixing the attacker's code into the victim's own flow fails at Google:
		// the code is bound to the attacker's PKCE challenge.
		mixed := flow{state: own.state, code: f.code}
		r := victim.get(mixed.loginURL("/dashboard"))
		assert.NotEqual(t, http.StatusFound, r.status)
		assert.NotContains(t, victim.cookies, idCookieName)
	})

	t.Run("victim who is already signed in keeps their session", func(t *testing.T) {
		victim := newBrowser(t, base)
		own := start(t, victim, fake, "/dashboard", "victim@example.com")
		require.Equal(t, http.StatusFound, victim.get(own.loginURL("/dashboard")).status)
		session := victim.cookies[idCookieName]

		// A fresh attacker flow, since the code above was spent.
		f2 := start(t, attacker, fake, "/dashboard", "attacker@example.com")
		assertRejected(t, victim.get(f2.callbackURL()))
		assertRejected(t, victim.get(f2.loginURL("/dashboard")))
		assert.Equal(t, session, victim.cookies[idCookieName])
		r := victim.get("/api/auth/me")
		assert.Contains(t, r.body, "victim@example.com")
	})

	assert.Empty(t, fake.tokens["access-"+f.code], "the attacker's code must never have been redeemed for the victim")
}

func TestGoogleFlow_cookieFromAnotherFlow(t *testing.T) {
	fake := newFakeGoogle(t)
	b := newBrowser(t, startFlowServer(t, fake))

	first := start(t, b, fake, "/first", "walt@example.com")
	second := start(t, b, fake, "/second", "walt@example.com") // Replaces the cookie.

	calls := fake.calls()
	assertRejected(t, b.get(first.callbackURL()))
	assertRejected(t, b.get(first.loginURL("/first")))
	assert.Equal(t, calls, fake.calls(), "no code may be sent to Google for a state that did not verify")

	// The flow whose cookie the browser holds still works.
	r := b.get(second.loginURL("/second"))
	require.Equal(t, http.StatusFound, r.status, r.body)
	assert.Equal(t, "/second", r.location.String())
}

func TestGoogleFlow_stateIsSingleUse(t *testing.T) {
	fake := newFakeGoogle(t)
	base := startFlowServer(t, fake)
	b := newBrowser(t, base)

	f := start(t, b, fake, "/dashboard", "walt@example.com")
	secret := b.cookies[flowCookieName]
	require.Equal(t, http.StatusFound, b.get(f.loginURL("/dashboard")).status)
	require.NotContains(t, b.cookies, flowCookieName)
	calls := fake.calls()

	t.Run("replay in the same browser", func(t *testing.T) {
		// The cookie was cleared, so the state no longer verifies.
		assertRejected(t, b.get(f.callbackURL()))
		assertRejected(t, b.get(f.loginURL("/dashboard")))
		assert.Equal(t, calls, fake.calls())
	})

	t.Run("replay in another browser", func(t *testing.T) {
		other := newBrowser(t, base)
		assertRejected(t, other.get(f.callbackURL()))
		assertRejected(t, other.get(f.loginURL("/dashboard")))
		assert.Equal(t, calls, fake.calls())
	})

	t.Run("replay with a copy of the cookie", func(t *testing.T) {
		// Someone who captured both the state and the HttpOnly cookie can still
		// present them until the state expires, because nothing is stored on the
		// server. It gets them nothing: Google redeems a code once.
		thief := newBrowser(t, base)
		thief.cookies[flowCookieName] = secret
		r := thief.get(f.loginURL("/dashboard"))
		assert.NotEqual(t, http.StatusFound, r.status)
		assert.NotEqual(t, http.StatusOK, r.status)
		assert.Nil(t, r.setCookie(idCookieName))
		assert.NotContains(t, thief.cookies, idCookieName)
		assert.NotContains(t, thief.cookies, flowCookieName, "the copy is consumed too")
	})

	t.Run("failed exchange also consumes the flow", func(t *testing.T) {
		b := newBrowser(t, base)
		f := start(t, b, fake, "/dashboard", "walt@example.com")
		fake.mu.Lock()
		fake.failToken = true
		fake.mu.Unlock()
		t.Cleanup(func() { fake.mu.Lock(); fake.failToken = false; fake.mu.Unlock() })

		r := b.get(f.loginURL("/dashboard"))
		assert.Equal(t, http.StatusInternalServerError, r.status, r.body)
		assertNoStore(t, r)
		assert.NotContains(t, b.cookies, flowCookieName)
		assert.NotContains(t, b.cookies, idCookieName)
	})
}

func TestGoogleFlow_tamperedState(t *testing.T) {
	fake := newFakeGoogle(t)
	b := newBrowser(t, startFlowServer(t, fake))
	f := start(t, b, fake, "/dashboard", "walt@example.com")

	encoded, mac, ok := strings.Cut(f.state, ".")
	require.True(t, ok)
	payload, err := stateEncoding.DecodeString(encoded)
	require.NoError(t, err)
	rewrite := func(old, repl string) string {
		require.Contains(t, string(payload), old)
		return stateEncoding.EncodeToString([]byte(strings.Replace(string(payload), old, repl, 1))) + "." + mac
	}

	for name, state := range map[string]string{
		"redirect to another origin": rewrite(`"/dashboard"`, `"https://evil.example/"`),
		"redirect to another path":   rewrite(`"/dashboard"`, `"/admin"`),
		"client state":               rewrite(`"s":""`, `"s":"x"`),
		"timestamp":                  rewrite(`"t":`, `"t":1`),
		"extra member":               rewrite(`{`, `{"x":1,`),
		"padded payload":             encoded + "=." + mac,
		"missing mac":                encoded,
		"empty":                      "",
	} {
		t.Run(name, func(t *testing.T) {
			tampered := flow{state: state, code: f.code}
			assertRejected(t, b.get(tampered.callbackURL()))
			for _, dest := range []string{"/dashboard", "/admin", "https://evil.example/"} {
				assertRejected(t, b.get(tampered.loginURL(dest)))
			}
		})
	}
	assert.Zero(t, fake.calls())

	// None of that consumed the genuine flow.
	r := b.get(f.loginURL("/dashboard"))
	require.Equal(t, http.StatusFound, r.status, r.body)
	assert.Equal(t, "/dashboard", r.location.String())
}

// Every redirect the flow issues goes to a target that passed
// auth.ValidateRedirectURI, or to a fixed URL.
func TestGoogleFlow_redirectTargets(t *testing.T) {
	fake := newFakeGoogle(t)
	base := startFlowServer(t, fake)

	t.Run("a disallowed destination never starts a flow", func(t *testing.T) {
		for _, dest := range []string{"https://evil.example/", "//evil.example", `/\evil.example`, "javascript:alert(1)"} {
			b := newBrowser(t, base)
			r := b.get("/api/auth/login?" + url.Values{"provider": {"google"}, "redirect_uri": {dest}}.Encode())
			assertRejected(t, r)
			assert.NotContains(t, b.cookies, flowCookieName)
		}
	})

	t.Run("the destination cannot be swapped at the last hop", func(t *testing.T) {
		b := newBrowser(t, base)
		f := start(t, b, fake, "/dashboard", "walt@example.com")
		calls := fake.calls()

		// Not allowed at all: stopped by auth before the provider runs.
		assertRejected(t, b.get(f.loginURL("https://evil.example/")))
		// Allowed in general, but not what this login was started with.
		r := b.get(f.loginURL("/admin"))
		assertRejected(t, r)
		assert.Contains(t, r.body, "redirect_uri does not match")
		assertRejected(t, b.get(f.loginURL("")))
		assert.Equal(t, calls, fake.calls())

		r = b.get(f.loginURL("/dashboard"))
		require.Equal(t, http.StatusFound, r.status, r.body)
		assert.Equal(t, "/dashboard", r.location.String())
	})

	t.Run("no destination means no redirect", func(t *testing.T) {
		b := newBrowser(t, base)
		f := start(t, b, fake, "", "walt@example.com")
		r := b.get(f.callbackURL())
		require.Equal(t, http.StatusFound, r.status)
		r = b.get(r.location.String())
		require.Equal(t, http.StatusOK, r.status, r.body)
		assert.Nil(t, r.location)
		assert.Contains(t, b.cookies, idCookieName)
	})

	t.Run("google reports an error", func(t *testing.T) {
		b := newBrowser(t, base)
		f := start(t, b, fake, "/dashboard", "walt@example.com")
		r := b.get("/api/auth/google/callback?" + url.Values{
			"error": {"access_denied<script>"}, "state": {f.state},
		}.Encode())
		assertRejected(t, r)
		assertNoStore(t, r)
		assert.NotContains(t, r.body, "script", "the error parameter must not be reflected")
		assert.NotContains(t, b.cookies, flowCookieName, "a finished login must drop its cookie")
	})

	t.Run("an error callback with a bad state leaves the cookie alone", func(t *testing.T) {
		b := newBrowser(t, base)
		start(t, b, fake, "/dashboard", "walt@example.com")
		r := b.get("/api/auth/google/callback?error=access_denied&state=bogus")
		assertRejected(t, r)
		assert.Contains(t, b.cookies, flowCookieName)
	})

	t.Run("callback with nothing", func(t *testing.T) {
		r := newBrowser(t, base).get("/api/auth/google/callback")
		assertRejected(t, r)
		assertNoStore(t, r)
	})
}

// request sends one request with full control over method and headers, which
// the browser helper does not give.
func request(t *testing.T, method, target string, headers map[string]string, body string) response {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(t.Context(), method, target, rd)
	require.NoError(t, err)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return response{status: resp.StatusCode, header: resp.Header, body: string(b)}
}

// An ID token in a GET would let a link sign the person who follows it in to
// the account the token belongs to. Only an unambiguous POST may carry one.
func TestGoogleFlow_idTokenRequiresPost(t *testing.T) {
	fake := newFakeGoogle(t)
	base := startFlowServer(t, fake)

	// Not a JWT, so a request that gets past the method check fails while
	// parsing the token, before anything tries to reach Google.
	const (
		token      = "not-a-jwt"
		inQuery    = "/api/auth/login?provider=google&creds[idtoken]=" + token
		jsonBody   = `{"provider":"google","creds":{"idtoken":"` + token + `"}}`
		formBody   = "provider=google&creds[idtoken]=" + token
		postNeeded = "must be sent in a POST request"
		smuggle    = "Grpc-Metadata-Pf-Http-Method"
		xhr        = "X-CSRF-Protection"
	)
	json := func(extra map[string]string) map[string]string {
		h := map[string]string{"Content-Type": "application/json", xhr: "1"}
		for k, v := range extra {
			h[k] = v
		}
		return h
	}

	for _, tt := range []struct {
		name, method, path, body string
		headers                  map[string]string
	}{
		{name: "GET", method: http.MethodGet, path: inQuery},
		{name: "GET with the CSRF header", method: http.MethodGet, path: inQuery, headers: map[string]string{xhr: "1"}},
		{name: "GET claiming to be POST in metadata", method: http.MethodGet, path: inQuery, headers: map[string]string{smuggle: "POST"}},
		{name: "GET with a second, unknown method value", method: http.MethodGet, path: inQuery, headers: map[string]string{smuggle: "x"}},
		{name: "GET with an empty second method value", method: http.MethodGet, path: inQuery, headers: map[string]string{smuggle: ""}},
		{name: "HEAD", method: http.MethodHead, path: inQuery},
		{name: "POST overridden to GET", method: http.MethodPost, path: inQuery, headers: map[string]string{
			"Content-Type": "application/x-www-form-urlencoded", "X-HTTP-Method-Override": "GET"}},
		{name: "POST with a duplicated method value", method: http.MethodPost, path: "/api/auth/login", body: jsonBody,
			headers: json(map[string]string{smuggle: "POST"})},
		{name: "POST with a conflicting method value", method: http.MethodPost, path: "/api/auth/login", body: jsonBody,
			headers: json(map[string]string{smuggle: "GET"})},
	} {
		t.Run("rejected: "+tt.name, func(t *testing.T) {
			r := request(t, tt.method, base+tt.path, tt.headers, tt.body)
			assert.NotEqual(t, http.StatusOK, r.status, r.body)
			assert.NotEqual(t, http.StatusFound, r.status, r.body)
			assert.Nil(t, r.setCookie(idCookieName))
			if tt.method != http.MethodHead {
				assert.Contains(t, r.body, postNeeded)
			}
			assert.NotContains(t, r.body, "idtoken: invalid token", "the token must not have been looked at")
		})
	}

	// The same token in a real POST reaches token verification, which proves
	// the cases above were stopped by the method check and nothing else.
	for name, tt := range map[string]struct {
		body    string
		headers map[string]string
	}{
		"JSON": {body: jsonBody, headers: json(nil)},
		"form": {body: formBody, headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded", xhr: "1"}},
	} {
		t.Run("accepted for verification: POST "+name, func(t *testing.T) {
			r := request(t, http.MethodPost, base+"/api/auth/login", tt.headers, tt.body)
			assert.NotContains(t, r.body, postNeeded)
			assert.Contains(t, r.body, "idtoken: invalid token")
		})
	}
}

// The transport rule on its own, including the case HTTP tests cannot reach:
// a native GRPC call, which has no HTTP method.
func TestIDTokenTransportAllowed(t *testing.T) {
	key := serverutil.MetadataHTTPPrefix + "method"
	for _, tt := range []struct {
		name string
		md   metadata.MD
		want bool
	}{
		{name: "native GRPC, no metadata at all", md: nil, want: true},
		{name: "native GRPC, unrelated metadata", md: metadata.Pairs("authorization", "x"), want: true},
		{name: "POST", md: metadata.Pairs(key, "POST"), want: true},
		{name: "GET", md: metadata.Pairs(key, "GET"), want: false},
		{name: "HEAD", md: metadata.Pairs(key, "HEAD"), want: false},
		{name: "PUT", md: metadata.Pairs(key, "PUT"), want: false},
		{name: "lower case post", md: metadata.Pairs(key, "post"), want: false},
		{name: "empty value", md: metadata.Pairs(key, ""), want: false},
		{name: "unknown value", md: metadata.Pairs(key, "x"), want: false},
		{name: "GET then POST", md: metadata.Pairs(key, "GET", key, "POST"), want: false},
		{name: "POST then GET", md: metadata.Pairs(key, "POST", key, "GET"), want: false},
		{name: "POST twice", md: metadata.Pairs(key, "POST", key, "POST"), want: false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx := t.Context()
			if tt.md != nil {
				ctx = metadata.NewIncomingContext(ctx, tt.md)
			}
			assert.Equal(t, tt.want, idTokenTransportAllowed(ctx))

			// And through the login handler itself.
			ctx = logging.With(ctx, logging.NewDevLogger())
			_, err := testPlugin().handleLogin(ctx, &auth.LoginRequest{Provider: ProviderName, Creds: map[string]string{"idtoken": "not-a-jwt"}})
			require.Error(t, err)
			if tt.want {
				assert.NotContains(t, err.Error(), "must be sent in a POST request")
			} else {
				assert.Contains(t, err.Error(), "must be sent in a POST request")
			}
		})
	}
}

// The redirect to Google carries the state and the PKCE challenge in its
// query. Neither belongs in a log.
func TestGoogleFlow_authorizationURLIsNotLogged(t *testing.T) {
	fake := newFakeGoogle(t)
	rec := logtest.New()
	b := newBrowser(t, startFlowServer(t, fake, prefab.WithLogger(rec.Logger())))
	f := start(t, b, fake, "/dashboard", "walt@example.com")

	state := f.authURL.Query().Get("state")
	challenge := f.authURL.Query().Get("code_challenge")
	require.NotEmpty(t, state)
	require.NotEmpty(t, challenge)
	payload, _, _ := strings.Cut(state, ".")

	// The request log is written after the response is sent.
	var logged string
	require.Eventually(t, func() bool {
		logged = rec.String()
		return strings.Contains(logged, "finished call")
	}, 5*time.Second, 10*time.Millisecond)

	// Where the user was sent is still recorded.
	assert.Contains(t, logged, "redirectUri="+fake.URL+"/auth\n")
	for name, secret := range map[string]string{
		"state":           state,
		"state payload":   payload,
		"code_challenge":  challenge,
		"flow secret":     b.cookies[flowCookieName],
		"query delimiter": "/auth?",
	} {
		require.NotEmpty(t, secret, name)
		assert.NotContains(t, logged, secret, name)
	}
}

// What the flow cookie does not prevent: any site can make a browser start a
// new login, which replaces the cookie and so cancels a login in progress.
// That is a nuisance only. This test pins the behaviour described in the
// package comment and docs, so they cannot drift from the code unnoticed.
func TestGoogleFlow_forcedStartCancelsLoginButNothingMore(t *testing.T) {
	fake := newFakeGoogle(t)
	b := newBrowser(t, startFlowServer(t, fake))
	f := start(t, b, fake, "/dashboard", "victim@example.com")

	// Another site navigates the browser to the login start.
	forced := b.get("/api/auth/login?provider=google&redirect_uri=/elsewhere")
	require.Equal(t, http.StatusFound, forced.status)

	// The victim's own login is now dead...
	r := b.get(f.callbackURL())
	assertRejected(t, r)
	assert.NotContains(t, b.cookies, idCookieName)

	// ...and the forced one leads to Google's sign-in page, not to a session:
	// nothing is signed in until somebody authenticates at Google from this
	// browser.
	assert.Equal(t, fake.URL+"/auth", forced.location.Scheme+"://"+forced.location.Host+forced.location.Path)
	assert.Zero(t, fake.calls(), "no code was redeemed")
}
