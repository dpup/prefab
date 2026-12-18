package oauth_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dpup/prefab"
	"github.com/dpup/prefab/plugins/auth"
	"github.com/dpup/prefab/plugins/auth/fakeauth"
	"github.com/dpup/prefab/plugins/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The tests in this file run a real prefab server with the auth, fakeauth and
// oauth plugins and talk to it over HTTP, so that what they assert holds for
// the request paths an application actually has: the identity extractor
// chain, the request context the auth plugin builds, and the HTTP handlers.

const (
	e2eVerifier  = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	e2eChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	e2eRedirect  = "https://app.example.com/callback"
)

// e2eBlocklist is an auth.Blocklist whose lookups can be made to fail.
type e2eBlocklist struct {
	mu      sync.Mutex
	blocked map[string]bool
	failing bool
}

func (b *e2eBlocklist) IsBlocked(_ context.Context, key string) (bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.failing {
		return false, errors.New("blocklist storage is down")
	}
	return b.blocked[key], nil
}

func (b *e2eBlocklist) Block(_ context.Context, key string, _ time.Time) (bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	added := !b.blocked[key]
	b.blocked[key] = true
	return added, nil
}

func (b *e2eBlocklist) setFailing(failing bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.failing = failing
}

func (b *e2eBlocklist) keys() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []string
	for k := range b.blocked {
		out = append(out, k)
	}
	return out
}

type e2eServer struct {
	base      string
	plugin    *oauth.OAuthPlugin
	blocklist *e2eBlocklist
}

// startE2E starts a server on a free loopback port. The application handler
// /admin/block-token does what the README tells an application to do to end
// an access token: look the record up by digest and block its session.
func startE2E(t *testing.T, opts ...prefab.ServerOption) *e2eServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := ln.Addr().(*net.TCPAddr).Port
	require.NoError(t, ln.Close())

	s := &e2eServer{
		base:      fmt.Sprintf("http://127.0.0.1:%d", port),
		blocklist: &e2eBlocklist{blocked: map[string]bool{}},
	}
	b := oauth.NewBuilder().
		WithClient(oauth.Client{ID: "third", Secret: "third-secret", Name: "Third Party",
			RedirectURIs: []string{e2eRedirect}, Scopes: []string{"read", "write", "admin"}}).
		WithClient(oauth.Client{ID: "first-spa", Public: true, Trusted: true, Name: "Our SPA",
			RedirectURIs: []string{e2eRedirect}, Scopes: []string{"read", "write", "admin"}}).
		WithClient(oauth.Client{ID: "bare", Secret: "bare-secret", Name: "Registered Without Scopes",
			RedirectURIs: []string{e2eRedirect}}).
		WithIssuer(s.base)
	s.plugin = b.Build()

	// An endpoint whose authorization boundary is an OAuth scope.
	adminOnly := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := oauth.RequireScope(r.Context(), "admin"); err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
		}
	})

	blockToken := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		info, err := s.plugin.GetTokenStore().GetByAccess(r.Context(), oauth.TokenDigest(r.FormValue("token")))
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		// Until the refresh token expires, so that it cannot outlive the block.
		expiresAt := info.RefreshCreateAt.Add(info.RefreshExpiresIn)
		if _, err := auth.Block(r.Context(), oauth.SessionIDForTokenDigest(info.Access), expiresAt); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
	})

	srv := prefab.New(append([]prefab.ServerOption{
		prefab.WithHost("127.0.0.1"), prefab.WithPort(port),
		prefab.WithPlugin(auth.Plugin(auth.WithSigningKey(e2eAuthSigningKey), auth.WithBlocklist(s.blocklist))),
		prefab.WithPlugin(fakeauth.Plugin()),
		prefab.WithPlugin(s.plugin),
		prefab.WithHTTPHandler("/admin/block-token", blockToken),
		prefab.WithHTTPHandler("/scoped/admin", adminOnly),
	}, opts...)...)
	go func() { _ = srv.Start() }()
	t.Cleanup(func() { _ = srv.Shutdown() })

	require.Eventually(t, func() bool {
		c, err := net.Dial("tcp", strings.TrimPrefix(s.base, "http://"))
		if err != nil {
			return false
		}
		_ = c.Close()
		return true
	}, 5*time.Second, 20*time.Millisecond, "server did not start")
	return s
}

// do sends a request and returns the response and its body. Redirects are
// never followed.
func (s *e2eServer) do(t *testing.T, c *http.Client, method, path string, form url.Values, hdr map[string]string) (*http.Response, string) {
	t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequestWithContext(context.Background(), method, s.base+path, body)
	require.NoError(t, err)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp, string(b)
}

func e2eClient(t *testing.T) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	require.NoError(t, err)
	return &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
}

// browser returns an HTTP client with a cookie jar that has signed in through
// the auth plugin's login endpoint, as a user's browser would.
func (s *e2eServer) browser(t *testing.T) *http.Client {
	t.Helper()
	c := e2eClient(t)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, s.base+"/api/auth/login",
		strings.NewReader(`{"provider":"fakeauth"}`))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Csrf-Protection", "1")
	resp, err := c.Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode, "login")
	return c
}

func e2eAuthorizeQuery(clientID, scope string) url.Values {
	return url.Values{
		"client_id": {clientID}, "response_type": {"code"}, "redirect_uri": {e2eRedirect},
		"scope": {scope}, "state": {"s"}, "code_challenge": {e2eChallenge}, "code_challenge_method": {"S256"},
	}
}

var e2eHiddenInput = regexp.MustCompile(`<input type="hidden" name="([^"]*)" value="([^"]*)">`)

// e2eConsentForm returns the hidden fields of a consent page, as a browser
// would submit them, or nil if the body is not a consent page.
func e2eConsentForm(body string) url.Values {
	var form url.Values
	for _, m := range e2eHiddenInput.FindAllStringSubmatch(body, -1) {
		if form == nil {
			form = url.Values{}
		}
		form.Set(html.UnescapeString(m[1]), html.UnescapeString(m[2]))
	}
	return form
}

// authorizeInBrowser runs the authorization request in the signed-in browser,
// approves the consent page if one is shown, and returns the code delivered
// to the client.
func (s *e2eServer) authorizeInBrowser(t *testing.T, browser *http.Client, clientID, scope string) string {
	t.Helper()
	resp, body := s.do(t, browser, http.MethodGet, "/oauth/authorize?"+e2eAuthorizeQuery(clientID, scope).Encode(), nil, nil)
	if form := e2eConsentForm(body); resp.StatusCode == http.StatusOK && form != nil {
		form.Set(oauth.ConsentDecisionField, oauth.ConsentApprove)
		resp, body = s.do(t, browser, http.MethodPost, "/oauth/authorize", form, nil)
	}
	loc, err := url.Parse(resp.Header.Get("Location"))
	require.NoError(t, err)
	code := loc.Query().Get("code")
	require.NotEmpty(t, code, "no code: %d %s %s", resp.StatusCode, resp.Header.Get("Location"), body)
	return code
}

// token posts to the token endpoint and returns the status and decoded body.
func (s *e2eServer) token(t *testing.T, form url.Values) (int, map[string]any) {
	t.Helper()
	resp, body := s.do(t, &http.Client{}, http.MethodPost, "/oauth/token", form, nil)
	var out map[string]any
	_ = json.Unmarshal([]byte(body), &out)
	return resp.StatusCode, out
}

func (s *e2eServer) exchange(t *testing.T, clientID, secret, code string) (int, map[string]any) {
	t.Helper()
	form := url.Values{
		"grant_type": {"authorization_code"}, "code": {code},
		"redirect_uri": {e2eRedirect}, "code_verifier": {e2eVerifier}, "client_id": {clientID},
	}
	if secret != "" {
		form.Set("client_secret", secret)
	}
	return s.token(t, form)
}

// grant signs a user in, authorizes the "third" client for scope=read and
// returns its tokens.
func (s *e2eServer) grant(t *testing.T) (access, refresh string) {
	t.Helper()
	code := s.authorizeInBrowser(t, s.browser(t), "third", "read")
	status, tok := s.exchange(t, "third", "third-secret", code)
	require.Equal(t, http.StatusOK, status, "%v", tok)
	access, _ = tok["access_token"].(string)
	refresh, _ = tok["refresh_token"].(string)
	require.NotEmpty(t, access)
	require.NotEmpty(t, refresh)
	return access, refresh
}

func (s *e2eServer) refresh(t *testing.T, refresh string) (int, map[string]any) {
	t.Helper()
	return s.token(t, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh},
		"client_id": {"third"}, "client_secret": {"third-secret"}})
}

// whoami returns the status of the auth plugin's identity endpoint for a
// bearer token.
func (s *e2eServer) whoami(t *testing.T, bearer string) int {
	t.Helper()
	resp, _ := s.do(t, e2eClient(t), http.MethodGet, "/api/auth/me", nil, map[string]string{"Authorization": "Bearer " + bearer})
	return resp.StatusCode
}

func (s *e2eServer) blockToken(t *testing.T, access string) {
	t.Helper()
	resp, body := s.do(t, e2eClient(t), http.MethodPost, "/admin/block-token", url.Values{"token": {access}}, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, body)
}

// Logout acts on the identity cookie only. It must not be mistaken for a way
// to end an OAuth token: the documentation says so, and this pins it.
func TestE2E_LogoutDoesNotEndOAuthTokens(t *testing.T) {
	s := startE2E(t)
	access, refresh := s.grant(t)
	require.Equal(t, http.StatusOK, s.whoami(t, access))

	resp, _ := s.do(t, e2eClient(t), http.MethodGet, "/api/auth/logout", nil, map[string]string{"Authorization": "Bearer " + access})
	// Logout is idempotent: with nothing of its own to revoke it still succeeds.
	assert.Equal(t, http.StatusFound, resp.StatusCode)
	assert.Empty(t, s.blocklist.keys(), "Logout with a bearer token blocks nothing")
	assert.Equal(t, http.StatusOK, s.whoami(t, access))

	// What does end the grant: the client revoking it.
	resp, _ = s.do(t, e2eClient(t), http.MethodPost, "/oauth/revoke",
		url.Values{"token": {access}, "client_id": {"third"}, "client_secret": {"third-secret"}}, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.NotEqual(t, http.StatusOK, s.whoami(t, access))
	status, tok := s.refresh(t, refresh)
	assert.NotEqual(t, http.StatusOK, status)
	assert.Nil(t, tok["access_token"])
}

// Blocking the session of an access token ends the token and the grant: the
// token stops authenticating, and its refresh token cannot mint a successor.
func TestE2E_BlockedSessionEndsTheGrant(t *testing.T) {
	s := startE2E(t)
	access, refresh := s.grant(t)
	otherAccess, otherRefresh := s.grant(t)
	require.Equal(t, http.StatusOK, s.whoami(t, access))

	s.blockToken(t, access)
	assert.Equal(t, []string{oauth.SessionIDForTokenDigest(oauth.TokenDigest(access))}, s.blocklist.keys())
	assert.Equal(t, http.StatusUnauthorized, s.whoami(t, access), "a blocked access token must not authenticate")

	status, tok := s.refresh(t, refresh)
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "invalid_grant", tok["error"])
	assert.Nil(t, tok["access_token"], "a blocked grant must not be refreshable")

	ctx := context.Background()
	_, err := s.plugin.GetTokenStore().GetByRefresh(ctx, oauth.TokenDigest(refresh))
	require.Error(t, err, "the blocked grant's refresh record must be removed")
	_, err = s.plugin.GetTokenStore().GetByAccess(ctx, oauth.TokenDigest(access))
	require.Error(t, err, "the blocked grant's access record must be removed")

	// Another grant is unaffected.
	assert.Equal(t, http.StatusOK, s.whoami(t, otherAccess))
	status, tok = s.refresh(t, otherRefresh)
	require.Equal(t, http.StatusOK, status, "%v", tok)
}

// If the blocklist cannot be read, nothing is let through.
func TestE2E_BlocklistErrorsFailClosed(t *testing.T) {
	s := startE2E(t)
	access, refresh := s.grant(t)

	s.blocklist.setFailing(true)
	assert.NotEqual(t, http.StatusOK, s.whoami(t, access))
	status, tok := s.refresh(t, refresh)
	assert.Equal(t, http.StatusServiceUnavailable, status)
	assert.Nil(t, tok["access_token"])

	// The grant was not blocked, so it must survive the outage.
	s.blocklist.setFailing(false)
	assert.Equal(t, http.StatusOK, s.whoami(t, access))
	status, tok = s.refresh(t, refresh)
	require.Equal(t, http.StatusOK, status, "%v", tok)
}

// The authorization endpoint is for a user in a browser. A client that holds
// an access token for a user must not be able to stand in for that user
// there: the identity chain accepts the token, but holding it is not the
// user being present. These are the two attacks from the review of the
// consent change, plus the routes by which the same credential can arrive.
func TestE2E_AuthorizeRefusesTokenHolders(t *testing.T) {
	s := startE2E(t)
	access, _ := s.grant(t) // the user really did approve scope=read for "third"

	codeIn := func(resp *http.Response) string {
		loc, err := url.Parse(resp.Header.Get("Location"))
		require.NoError(t, err)
		return loc.Query().Get("code")
	}
	requireRefused := func(t *testing.T, resp *http.Response, body string) {
		t.Helper()
		assert.Empty(t, codeIn(resp), "a code was issued: %s", resp.Header.Get("Location"))
		assert.Nil(t, e2eConsentForm(body), "a consent form was rendered for a token holder")
		loc, err := url.Parse(resp.Header.Get("Location"))
		require.NoError(t, err)
		assert.Equal(t, "access_denied", loc.Query().Get("error"), "status %d, body %s", resp.StatusCode, body)
		assert.Equal(t, "app.example.com", loc.Host)
	}

	carriers := map[string]map[string]string{
		"Authorization: Bearer":         {"Authorization": "Bearer " + access},
		"Authorization: bearer":         {"Authorization": "bearer " + access},
		"bare Authorization":            {"Authorization": access},
		"Authorization: Bearer garbage": {"Authorization": "Bearer not-a-token"},
	}

	// Attack 1: a scope=read token approves read, write and admin for its
	// own client by driving the consent flow itself.
	for name, hdr := range carriers {
		t.Run("self-approving wider scope/"+name, func(t *testing.T) {
			attacker := e2eClient(t)
			resp, body := s.do(t, attacker, http.MethodGet,
				"/oauth/authorize?"+e2eAuthorizeQuery("third", "read write admin").Encode(), nil, hdr)
			requireRefused(t, resp, body)
		})
	}

	// Attack 2: the same third-party token obtains first-party tokens through
	// a Trusted public client, with the attacker's own PKCE pair.
	for name, hdr := range carriers {
		t.Run("minting through a trusted client/"+name, func(t *testing.T) {
			resp, body := s.do(t, e2eClient(t), http.MethodGet,
				"/oauth/authorize?"+e2eAuthorizeQuery("first-spa", "admin").Encode(), nil, hdr)
			requireRefused(t, resp, body)
		})
	}

	// The consent POST applies the same rule. Give the attacker everything a
	// real consent page would: a form and cookie obtained in a browser
	// session. Submitting it with the token attached is still refused.
	t.Run("consent POST with a bearer token", func(t *testing.T) {
		browser := s.browser(t)
		resp, page := s.do(t, browser, http.MethodGet,
			"/oauth/authorize?"+e2eAuthorizeQuery("third", "read write admin").Encode(), nil, nil)
		require.Equal(t, http.StatusOK, resp.StatusCode)
		form := e2eConsentForm(page)
		require.NotNil(t, form)
		form.Set(oauth.ConsentDecisionField, oauth.ConsentApprove)

		for name, hdr := range carriers {
			refused, body := s.do(t, browser, http.MethodPost, "/oauth/authorize", form, hdr)
			assert.Empty(t, codeIn(refused), name)
			assert.Contains(t, refused.Header.Get("Location"), "error=access_denied", "%s: %d %s", name, refused.StatusCode, body)
		}

		// Control: the refusals did not use the form up, and the browser
		// alone, which is the user, can still approve.
		resp, body := s.do(t, browser, http.MethodPost, "/oauth/authorize", form, nil)
		require.NotEmpty(t, codeIn(resp), "%d %s", resp.StatusCode, body)
	})

	// The server drops Grpc-Metadata-* request headers, so a token sent that
	// way is not a credential at all: without a session there is no user to
	// ask and nothing is issued.
	t.Run("Grpc-Metadata-Authorization is inert", func(t *testing.T) {
		hdr := map[string]string{"Grpc-Metadata-Authorization": "Bearer " + access}
		for _, client := range []string{"third", "first-spa"} {
			resp, body := s.do(t, e2eClient(t), http.MethodGet,
				"/oauth/authorize?"+e2eAuthorizeQuery(client, "read").Encode(), nil, hdr)
			assert.Empty(t, codeIn(resp), "%s: a code was issued: %s", client, resp.Header.Get("Location"))
			assert.Nil(t, e2eConsentForm(body), "%s: a consent form was rendered", client)
		}
	})

	// Control: the same requests from a signed-in browser work.
	t.Run("a browser session is still accepted", func(t *testing.T) {
		browser := s.browser(t)
		code := s.authorizeInBrowser(t, browser, "first-spa", "admin")
		status, tok := s.exchange(t, "first-spa", "", code)
		require.Equal(t, http.StatusOK, status, "%v", tok)
	})
}

// e2eAuthSigningKey is the identity token key of every server startE2E
// starts. They must share one, as instances of one deployment do: a test that
// sends one browser session to several servers would otherwise be signed out
// by the second (the sample prefab.yaml no longer carries signing keys).
const e2eAuthSigningKey = "9b1d3f5a7c2e4b6d8f0a1c3e5a7b9d1f7f3a9c1e5b2d8f4a6c0e3e2c0c8e6a4f"

// The consent key must follow the server's effective CSRF key, including one
// set with prefab.WithCSRFSigningKey. Reading only the server.csrfSigningKey
// config value (the same for every server in this test) would make all three
// servers below agree.
func TestE2E_ConsentKeyFollowsWithCSRFSigningKey(t *testing.T) {
	const keyX = "csrf-key-x-set-through-the-option-0123456789"
	const keyY = "csrf-key-y-set-through-the-option-0123456789"
	a := startE2E(t, prefab.WithCSRFSigningKey(keyX))
	sameKey := startE2E(t, prefab.WithCSRFSigningKey(keyX))
	otherKey := startE2E(t, prefab.WithCSRFSigningKey(keyY))

	// One browser. Its cookies are sent to all three servers: they share a
	// host, and cookies are not scoped by port.
	browser := a.browser(t)
	form := func() url.Values {
		resp, page := a.do(t, browser, http.MethodGet, "/oauth/authorize?"+e2eAuthorizeQuery("third", "read").Encode(), nil, nil)
		require.Equal(t, http.StatusOK, resp.StatusCode, page)
		f := e2eConsentForm(page)
		require.NotNil(t, f)
		f.Set(oauth.ConsentDecisionField, oauth.ConsentApprove)
		return f
	}

	resp, body := otherKey.do(t, browser, http.MethodPost, "/oauth/authorize", form(), nil)
	assert.Equal(t, http.StatusOK, resp.StatusCode, "an instance with another CSRF key must ask again")
	assert.NotNil(t, e2eConsentForm(body))
	assert.Empty(t, resp.Header.Get("Location"))

	resp, body = sameKey.do(t, browser, http.MethodPost, "/oauth/authorize", form(), nil)
	require.Equal(t, http.StatusSeeOther, resp.StatusCode, "an instance with the same CSRF key must accept the form: %s", body)
	assert.Contains(t, resp.Header.Get("Location"), "code=")
}

// When the consent key is derived from the CSRF key and the CSRF key is being
// rotated, a consent key is derived from each CSRF key: forms from before
// the rotation are accepted for as long as the old CSRF key is listed.
func TestE2E_ConsentKeyFollowsCSRFKeyRotation(t *testing.T) {
	random := func() string {
		b := make([]byte, 32)
		_, err := rand.Read(b)
		require.NoError(t, err)
		return hex.EncodeToString(b)
	}
	oldKey, newKey := random(), random()
	before := startE2E(t, prefab.WithCSRFSigningKey(oldKey))
	rotating := startE2E(t, prefab.WithCSRFSigningKeys(newKey, oldKey))
	rotated := startE2E(t, prefab.WithCSRFSigningKeys(newKey))

	browser := before.browser(t)
	form := func(from *e2eServer) url.Values {
		resp, page := from.do(t, browser, http.MethodGet, "/oauth/authorize?"+e2eAuthorizeQuery("third", "read").Encode(), nil, nil)
		require.Equal(t, http.StatusOK, resp.StatusCode, page)
		f := e2eConsentForm(page)
		require.NotNil(t, f)
		f.Set(oauth.ConsentDecisionField, oauth.ConsentApprove)
		return f
	}

	resp, body := rotating.do(t, browser, http.MethodPost, "/oauth/authorize", form(before), nil)
	require.Equal(t, http.StatusSeeOther, resp.StatusCode, "the old CSRF key is still listed: %s", body)
	assert.Contains(t, resp.Header.Get("Location"), "code=")

	resp, body = rotated.do(t, browser, http.MethodPost, "/oauth/authorize", form(rotating), nil)
	require.Equal(t, http.StatusSeeOther, resp.StatusCode, "signed with the new key: %s", body)
	assert.Contains(t, resp.Header.Get("Location"), "code=")

	resp, body = rotated.do(t, browser, http.MethodPost, "/oauth/authorize", form(before), nil)
	assert.Equal(t, http.StatusOK, resp.StatusCode, "the old CSRF key has been removed: ask again")
	assert.NotNil(t, e2eConsentForm(body))
	assert.Empty(t, resp.Header.Get("Location"))
}

// The authorization endpoint refuses credentials in the Authorization header.
// It does not, and cannot, tell a browser from a program: the identity cookie
// is a bearer credential. This pins what the documentation says about that:
// a script holding a session cookie can obtain a grant as the browser can,
// the grant outlives that session's logout, and /oauth/revoke ends it.
// e2eSetConfig sets a config key for the length of a test.
func e2eSetConfig(t *testing.T, key string, value any) {
	t.Helper()
	existed, orig := prefab.Config.Exists(key), prefab.Config.Get(key)
	require.NoError(t, prefab.Config.Set(key, value))
	t.Cleanup(func() {
		prefab.Config.Delete(key)
		if existed {
			require.NoError(t, prefab.Config.Set(key, orig))
		}
	})
}

// A server with the OAuth plugin and no consent key from any source must not
// start, whatever its clients are: there is no random fallback key. This is
// the path an application takes (prefab.New and Start), without the
// development opt-in that TestMain sets for the rest of the package.
func TestE2E_ConsentKeyIsRequiredToStart(t *testing.T) {
	e2eSetConfig(t, "server.ephemeralSigningKeys", false)
	require.False(t, prefab.Config.Exists("server.csrfSigningKey"), "the sample config must not set a CSRF key")
	require.False(t, prefab.Config.Exists("oauth.consentSigningKey"))

	server := func(client oauth.Client, opts ...prefab.ServerOption) (*prefab.Server, int) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		port := ln.Addr().(*net.TCPAddr).Port
		require.NoError(t, ln.Close())
		p := oauth.NewBuilder().WithClient(client).WithIssuer(fmt.Sprintf("http://127.0.0.1:%d", port)).Build()
		return prefab.New(append([]prefab.ServerOption{
			prefab.WithHost("127.0.0.1"), prefab.WithPort(port),
			prefab.WithPlugin(auth.Plugin(auth.WithSigningKey(e2eAuthSigningKey))),
			prefab.WithPlugin(p),
		}, opts...)...), port
	}

	clients := map[string]oauth.Client{
		"asked for consent":       {ID: "third", Secret: "third-secret", RedirectURIs: []string{e2eRedirect}, Scopes: []string{"read"}},
		"trusted":                 {ID: "first", Secret: "first-secret", Trusted: true, RedirectURIs: []string{e2eRedirect}, Scopes: []string{"read"}},
		"client credentials only": {ID: "machine", Secret: "machine-secret", Scopes: []string{"read"}},
	}
	for name, client := range clients {
		t.Run("refused: "+name, func(t *testing.T) {
			srv, _ := server(client)
			done := make(chan error, 1)
			go func() { done <- srv.Start() }()
			var err error
			select {
			case err = <-done:
			case <-time.After(5 * time.Second):
				_ = srv.Shutdown()
				t.Fatal("the server started without a consent signing key")
			}
			require.Error(t, err)
			for _, want := range []string{
				"oauth.consentSigningKey", "PF__OAUTH__CONSENT_SIGNING_KEY", "oauth.WithConsentSigningKey",
				"server.csrfSigningKey", "PF__SERVER__CSRF_SIGNING_KEY", "prefab.WithCSRFSigningKey",
				"prefab.WithEphemeralSigningKeys()",
			} {
				assert.Contains(t, err.Error(), want)
			}
		})
	}

	// Either key is enough: the server gets past plugin initialisation and
	// serves the metadata document.
	starts := func(t *testing.T, srv *prefab.Server, port int) {
		t.Helper()
		done := make(chan error, 1)
		go func() { done <- srv.Start() }()
		t.Cleanup(func() { _ = srv.Shutdown() })
		url := fmt.Sprintf("http://127.0.0.1:%d/.well-known/oauth-authorization-server", port)
		require.Eventually(t, func() bool {
			select {
			case err := <-done:
				require.NoError(t, err, "the server must start")
			default:
			}
			req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
			require.NoError(t, err)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				return false
			}
			_ = resp.Body.Close()
			return resp.StatusCode == http.StatusOK
		}, 5*time.Second, 20*time.Millisecond, "server did not start")
	}
	t.Run("starts with the CSRF signing key", func(t *testing.T) {
		srv, port := server(clients["client credentials only"],
			prefab.WithCSRFSigningKey("csrf-key-x-set-through-the-option-0123456789"))
		starts(t, srv, port)
	})
	t.Run("starts with oauth.consentSigningKey", func(t *testing.T) {
		e2eSetConfig(t, "oauth.consentSigningKey", "consent key from the configuration 123")
		srv, port := server(clients["client credentials only"])
		starts(t, srv, port)
	})
}

func TestE2E_SessionCookieIsABearerCredential(t *testing.T) {
	s := startE2E(t)
	authorize := "/oauth/authorize?" + e2eAuthorizeQuery("first-spa", "read").Encode()
	codeIn := func(resp *http.Response) string {
		loc, err := url.Parse(resp.Header.Get("Location"))
		require.NoError(t, err)
		return loc.Query().Get("code")
	}

	// A script signs in and is handed the identity token itself.
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, s.base+"/api/auth/login",
		strings.NewReader(`{"provider":"fakeauth","issue_token":true}`))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Csrf-Protection", "1")
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	var login map[string]any
	require.NoError(t, json.Unmarshal(raw, &login), string(raw))
	jwt, _ := login["token"].(string)
	require.NotEmpty(t, jwt, string(raw))

	// The cookie's name, as a browser of this (plain http) server knows it.
	browser := s.browser(t)
	base, err := url.Parse(s.base)
	require.NoError(t, err)
	var cookieName string
	for _, c := range browser.Jar.Cookies(base) {
		if strings.HasSuffix(c.Name, auth.IdentityTokenCookieName) {
			cookieName = c.Name
		}
	}
	require.NotEmpty(t, cookieName, "no identity cookie in the browser's jar")

	// In the Authorization header the identity token is refused.
	resp, _ = s.do(t, e2eClient(t), http.MethodGet, authorize, nil, map[string]string{"Authorization": "Bearer " + jwt})
	assert.Empty(t, codeIn(resp))
	assert.Contains(t, resp.Header.Get("Location"), "error=access_denied")

	// An OAuth access token is not an identity token, wherever it is put.
	access, _ := s.grant(t)
	for name, hdr := range map[string]map[string]string{
		"identity cookie":       {"Cookie": cookieName + "=" + access},
		"gateway cookie header": {"Grpc-Metadata-Grpcgateway-Cookie": cookieName + "=" + access},
		"pf-header metadata":    {"Grpc-Metadata-Pf-Header-Authorization": "Bearer " + access},
	} {
		resp, _ = s.do(t, e2eClient(t), http.MethodGet, authorize, nil, hdr)
		assert.Empty(t, codeIn(resp), name)
	}
	resp, _ = s.do(t, e2eClient(t), http.MethodGet, authorize+"&access_token="+url.QueryEscape(access), nil, nil)
	assert.Empty(t, codeIn(resp), "access_token query parameter")
	// Nor is an identity token a credential in a Grpc-Metadata-* header.
	resp, _ = s.do(t, e2eClient(t), http.MethodGet, authorize, nil,
		map[string]string{"Grpc-Metadata-Grpcgateway-Cookie": cookieName + "=" + jwt})
	assert.Empty(t, codeIn(resp), "identity token in a Grpc-Metadata cookie header")

	// The same identity token as the identity cookie, no browser involved,
	// is the user: this is inherent, and documented.
	cookie := map[string]string{"Cookie": cookieName + "=" + jwt}
	resp, body := s.do(t, e2eClient(t), http.MethodGet, authorize, nil, cookie)
	code := codeIn(resp)
	require.NotEmpty(t, code, "%d %s", resp.StatusCode, body)
	status, tok := s.exchange(t, "first-spa", "", code)
	require.Equal(t, http.StatusOK, status, "%v", tok)
	scriptAccess, _ := tok["access_token"].(string)
	scriptRefresh, _ := tok["refresh_token"].(string)
	require.NotEmpty(t, scriptAccess)

	// Logging that session out blocks it, and does not end the grant.
	resp, _ = s.do(t, e2eClient(t), http.MethodGet, "/api/auth/logout", nil, cookie)
	require.Less(t, resp.StatusCode, 400, "logout")
	require.NotEmpty(t, s.blocklist.keys(), "the session was not blocked by logout")
	resp, _ = s.do(t, e2eClient(t), http.MethodGet, authorize, nil, cookie)
	assert.Empty(t, codeIn(resp), "the logged-out session can still authorize")
	assert.Equal(t, http.StatusOK, s.whoami(t, scriptAccess), "the grant ended with the session; the documentation says it does not")
	if scriptRefresh != "" {
		status, tok = s.token(t, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {scriptRefresh}, "client_id": {"first-spa"}})
		require.Equal(t, http.StatusOK, status, "%v", tok)
		scriptAccess, _ = tok["access_token"].(string)
	}

	// Revocation is what ends it.
	resp, body = s.do(t, &http.Client{}, http.MethodPost, "/oauth/revoke",
		url.Values{"token": {scriptAccess}, "client_id": {"first-spa"}}, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, body)
	assert.NotEqual(t, http.StatusOK, s.whoami(t, scriptAccess))
}

// A client registered without Scopes must not be able to obtain a scope that
// an endpoint treats as its authorization boundary, by any grant.
func TestE2E_ClientWithoutScopesGetsNoScopes(t *testing.T) {
	s := startE2E(t)
	clientCredentials := func(clientID, scope string) (int, map[string]any) {
		form := url.Values{"grant_type": {"client_credentials"}, "client_id": {clientID}, "client_secret": {clientID + "-secret"}}
		if scope != "" {
			form.Set("scope", scope)
		}
		return s.token(t, form)
	}
	adminStatus := func(access string) int {
		resp, _ := s.do(t, e2eClient(t), http.MethodGet, "/scoped/admin", nil, map[string]string{"Authorization": "Bearer " + access})
		return resp.StatusCode
	}

	t.Run("client credentials", func(t *testing.T) {
		status, body := clientCredentials("bare", "admin")
		assert.Equal(t, http.StatusBadRequest, status)
		assert.Equal(t, "invalid_scope", body["error"])
		assert.NotContains(t, body, "access_token")

		status, body = clientCredentials("bare", "")
		require.Equal(t, http.StatusOK, status, "%v", body)
		assert.NotContains(t, body, "scope")
		access, _ := body["access_token"].(string)
		assert.Equal(t, http.StatusForbidden, adminStatus(access), "a token with no scopes must not pass RequireScope")
	})

	t.Run("authorization code", func(t *testing.T) {
		browser := s.browser(t)
		resp, body := s.do(t, browser, http.MethodGet, "/oauth/authorize?"+e2eAuthorizeQuery("bare", "admin").Encode(), nil, nil)
		assert.NotContains(t, resp.Header.Get("Location"), "code=", body)
		assert.Nil(t, e2eConsentForm(body), "no consent page is offered for a scope that cannot be granted")
		assert.Contains(t, resp.Header.Get("Location"), "error=invalid_scope")
	})

	t.Run("control: a client that lists the scope gets it, and only what it lists", func(t *testing.T) {
		status, body := clientCredentials("third", "admin")
		require.Equal(t, http.StatusOK, status, "%v", body)
		assert.Equal(t, "admin", body["scope"])
		access, _ := body["access_token"].(string)
		assert.Equal(t, http.StatusOK, adminStatus(access))

		status, body = clientCredentials("third", "admin superuser")
		assert.Equal(t, http.StatusBadRequest, status)
		assert.Equal(t, "invalid_scope", body["error"])
	})

	t.Run("refresh cannot add a scope the client is allowed but the user did not grant", func(t *testing.T) {
		access, refresh := s.grant(t) // scope=read
		assert.Equal(t, http.StatusForbidden, adminStatus(access))
		status, body := s.token(t, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh},
			"scope": {"read admin"}, "client_id": {"third"}, "client_secret": {"third-secret"}})
		assert.Equal(t, http.StatusBadRequest, status)
		assert.Equal(t, "invalid_scope", body["error"])
		assert.NotContains(t, body, "access_token")
	})
}
