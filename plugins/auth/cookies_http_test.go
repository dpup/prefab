package auth_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/dpup/prefab"
	"github.com/dpup/prefab/plugins/auth"
	"github.com/dpup/prefab/plugins/auth/fakeauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// startServer runs a real prefab server with the auth and fakeauth plugins on
// a free loopback port and returns its base URL. Requests therefore go through
// the same HTTP mux, gateway and GRPC stack as production traffic.
func startServer(t *testing.T, opts ...prefab.ServerOption) string {
	t.Helper()
	var lc net.ListenConfig
	l, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := l.Addr().(*net.TCPAddr).Port
	require.NoError(t, l.Close())

	opts = append([]prefab.ServerOption{
		prefab.WithHost("127.0.0.1"),
		prefab.WithPort(port),
		prefab.WithPlugin(auth.Plugin(auth.WithSigningKey("5d1f8a3c9e7b2460f1a8c3d5e7092b4d6f8a1c3e5b7d9f02"))),
		prefab.WithPlugin(fakeauth.Plugin()),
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

type httpResult struct {
	status int
	header http.Header
	body   string
}

// cookie returns the Set-Cookie with the given name, or nil.
func (r httpResult) cookie(name string) *http.Cookie {
	for _, c := range (&http.Response{Header: r.header}).Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

// do sends a request without following redirects and without a cookie jar, so
// each test states exactly which cookies the browser would send.
func do(t *testing.T, method, target, body string, headers map[string]string) httpResult {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(t.Context(), method, target, rd)
	require.NoError(t, err)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	resp, err := client.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return httpResult{status: resp.StatusCode, header: resp.Header, body: string(b)}
}

// assertNoStore checks that the response is uncacheable and that the directive
// was not duplicated on its way through the gateway.
func assertNoStore(t *testing.T, r httpResult) {
	t.Helper()
	assert.Equal(t, []string{"no-store"}, r.header.Values("Cache-Control"), "Cache-Control")
	assert.Equal(t, []string{"no-cache"}, r.header.Values("Pragma"), "Pragma")
}

const xhr = "X-CSRF-Protection"

func loginToken(t *testing.T, base string) string {
	t.Helper()
	r := do(t, http.MethodPost, base+"/api/auth/login", `{"provider":"fakeauth","issueToken":true}`, map[string]string{xhr: "1"})
	require.Equal(t, http.StatusOK, r.status, r.body)
	var out struct {
		Token string `json:"token"`
	}
	require.NoError(t, json.Unmarshal([]byte(r.body), &out))
	require.NotEmpty(t, out.Token)
	return out.Token
}

// Every auth response is uncacheable: JSON bodies that carry a token, responses
// that set or clear the session cookie, redirects, identity information and
// errors.
func TestAuthResponsesAreNoStore(t *testing.T) {
	base := startServer(t)
	token := loginToken(t, base)

	t.Run("login returning a token", func(t *testing.T) {
		r := do(t, http.MethodPost, base+"/api/auth/login", `{"provider":"fakeauth","issueToken":true}`, map[string]string{xhr: "1"})
		require.Equal(t, http.StatusOK, r.status, r.body)
		assert.Contains(t, r.body, `"token"`)
		assertNoStore(t, r)
	})

	t.Run("login setting a cookie", func(t *testing.T) {
		r := do(t, http.MethodPost, base+"/api/auth/login", `{"provider":"fakeauth"}`, map[string]string{xhr: "1"})
		require.Equal(t, http.StatusOK, r.status, r.body)
		require.NotNil(t, r.cookie("pf-id"))
		assertNoStore(t, r)
	})

	t.Run("login redirect", func(t *testing.T) {
		r := do(t, http.MethodGet, base+"/api/auth/login?provider=fakeauth&redirect_uri=/dashboard", "", nil)
		require.Equal(t, http.StatusFound, r.status, r.body)
		assert.Equal(t, "/dashboard", r.header.Get("Location"))
		require.NotNil(t, r.cookie("pf-id"))
		assertNoStore(t, r)
	})

	t.Run("login error", func(t *testing.T) {
		r := do(t, http.MethodPost, base+"/api/auth/login", `{"provider":"nope"}`, map[string]string{xhr: "1"})
		require.Equal(t, http.StatusBadRequest, r.status, r.body)
		assertNoStore(t, r)
	})

	t.Run("identity", func(t *testing.T) {
		r := do(t, http.MethodGet, base+"/api/auth/me", "", map[string]string{"Cookie": "pf-id=" + token})
		require.Equal(t, http.StatusOK, r.status, r.body)
		assert.Contains(t, r.body, "fake-user@example.com")
		assertNoStore(t, r)
	})

	t.Run("identity error", func(t *testing.T) {
		r := do(t, http.MethodGet, base+"/api/auth/me", "", nil)
		require.Equal(t, http.StatusUnauthorized, r.status, r.body)
		assertNoStore(t, r)
	})

	t.Run("assume identity", func(t *testing.T) {
		r := do(t, http.MethodPost, base+"/api/auth/assume", `{"provider":"x","subject":"y"}`,
			map[string]string{xhr: "1", "Cookie": "pf-id=" + token})
		require.NotEqual(t, http.StatusOK, r.status, "delegation is off in this test")
		assertNoStore(t, r)
	})

	t.Run("logout", func(t *testing.T) {
		r := do(t, http.MethodGet, base+"/api/auth/logout?redirect_uri=/bye", "", map[string]string{"Cookie": "pf-id=" + token})
		require.Equal(t, http.StatusFound, r.status, r.body)
		assert.Equal(t, "/bye", r.header.Get("Location"))
		c := r.cookie("pf-id")
		require.NotNil(t, c, "logout must clear the cookie it set")
		assert.True(t, c.Expires.Before(time.Now()))
		assertNoStore(t, r)
	})

	// Logging out with no session is not an error: there is nothing to revoke,
	// so the cookie is cleared and the client redirected.
	t.Run("logout without a session", func(t *testing.T) {
		r := do(t, http.MethodGet, base+"/api/auth/logout", "", nil)
		require.Equal(t, http.StatusFound, r.status, r.body)
		assertNoStore(t, r)
	})

	// Responses produced before any handler runs. Nothing in the auth service
	// can set headers on these: they are uncacheable only because the gateway
	// forces no-store for everything under /api/auth/ and /api/meta/.
	for _, tt := range []struct {
		name, method, path, body string
		headers                  map[string]string
		want                     int    // 0: any status but 200
		contains                 string // expected in the body
	}{
		{name: "login rejected by CSRF", method: http.MethodPost, path: "/api/auth/login",
			body: `{"provider":"fakeauth","issueToken":true}`, contains: "csrf"},
		{name: "assume rejected by CSRF", method: http.MethodPost, path: "/api/auth/assume", body: `{}`, contains: "csrf"},
		{name: "login with malformed JSON", method: http.MethodPost, path: "/api/auth/login",
			body: `{"provider":`, headers: map[string]string{xhr: "1"}, want: http.StatusBadRequest},
		{name: "login with unknown query field", method: http.MethodGet, path: "/api/auth/login?nope=1", want: http.StatusBadRequest},
		{name: "method the route does not accept", method: http.MethodPut, path: "/api/auth/me",
			headers: map[string]string{xhr: "1"}, want: http.StatusNotImplemented},
		{name: "HEAD", method: http.MethodHead, path: "/api/auth/me", want: http.StatusNotImplemented},
		{name: "unknown path under the auth prefix", method: http.MethodGet, path: "/api/auth/nope", want: http.StatusNotFound},
		{name: "unknown path under the meta prefix", method: http.MethodGet, path: "/api/meta/nope", want: http.StatusNotFound},
		{name: "identity with a garbage cookie", method: http.MethodGet, path: "/api/auth/me",
			headers: map[string]string{"Cookie": "pf-id=garbage"}, want: http.StatusUnauthorized},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := do(t, tt.method, base+tt.path, tt.body, tt.headers)
			if tt.want != 0 {
				assert.Equal(t, tt.want, r.status, r.body)
			}
			assert.NotEqual(t, http.StatusOK, r.status, r.body)
			assert.Contains(t, r.body, tt.contains)
			assertNoStore(t, r)
		})
	}

	t.Run("csrf token endpoint", func(t *testing.T) {
		r := do(t, http.MethodGet, base+"/api/meta/config", "", nil)
		require.Equal(t, http.StatusOK, r.status, r.body)
		assert.Contains(t, r.body, "csrfToken")
		require.NotNil(t, r.cookie("pf-ct"))
		assertNoStore(t, r)
	})
}

// On plain-http localhost (the development default) cookies keep their plain
// names and are not Secure, because browsers would reject the __Host- prefix.
func TestCookieAttributes_localDevelopment(t *testing.T) {
	base := startServer(t)

	r := do(t, http.MethodPost, base+"/api/auth/login", `{"provider":"fakeauth"}`, map[string]string{xhr: "1"})
	require.Equal(t, http.StatusOK, r.status, r.body)
	id := r.cookie("pf-id")
	require.NotNil(t, id)
	assert.False(t, id.Secure)
	assert.True(t, id.HttpOnly)
	assert.Equal(t, "/", id.Path)
	assert.Empty(t, id.Domain)
	assert.Equal(t, http.SameSiteLaxMode, id.SameSite)
	assert.Nil(t, r.cookie("__Host-pf-id"))

	r = do(t, http.MethodGet, base+"/api/meta/config", "", nil)
	ct := r.cookie("pf-ct")
	require.NotNil(t, ct)
	assert.False(t, ct.Secure)
	assert.Equal(t, "/", ct.Path)
	assert.Empty(t, ct.Domain)
	assert.Equal(t, http.SameSiteLaxMode, ct.SameSite)
}

// A deployment with Secure cookies uses the __Host- names with the attributes
// the prefix requires, and refuses the legacy names outright.
func TestCookieAttributes_secureDeployment(t *testing.T) {
	base := startServer(t, prefab.WithSecureCookies(true))
	token := loginToken(t, base)

	var idCookie *http.Cookie
	t.Run("identity cookie", func(t *testing.T) {
		r := do(t, http.MethodPost, base+"/api/auth/login", `{"provider":"fakeauth"}`, map[string]string{xhr: "1"})
		require.Equal(t, http.StatusOK, r.status, r.body)
		assert.Nil(t, r.cookie("pf-id"), "legacy name must not be set")
		idCookie = r.cookie("__Host-pf-id")
		require.NotNil(t, idCookie)
		assert.True(t, idCookie.Secure)
		assert.True(t, idCookie.HttpOnly)
		assert.Equal(t, "/", idCookie.Path)
		assert.Empty(t, idCookie.Domain)
		assert.Equal(t, http.SameSiteLaxMode, idCookie.SameSite)
	})

	t.Run("prefixed identity cookie authenticates", func(t *testing.T) {
		r := do(t, http.MethodGet, base+"/api/auth/me", "", map[string]string{"Cookie": "__Host-pf-id=" + token})
		require.Equal(t, http.StatusOK, r.status, r.body)
	})

	t.Run("legacy identity cookie is ignored", func(t *testing.T) {
		// The token is perfectly valid; only the cookie name is wrong. This is
		// what a cookie tossed from a sibling subdomain looks like.
		r := do(t, http.MethodGet, base+"/api/auth/me", "", map[string]string{"Cookie": "pf-id=" + token})
		assert.Equal(t, http.StatusUnauthorized, r.status, r.body)

		// Logout does not treat it as a credential either: the session it names
		// is not revoked, and the cookie that is cleared is the prefixed one.
		r = do(t, http.MethodGet, base+"/api/auth/logout", "", map[string]string{"Cookie": "pf-id=" + token})
		assert.Equal(t, http.StatusFound, r.status, r.body)
		assert.Nil(t, r.cookie("pf-id"))
		assert.NotNil(t, r.cookie("__Host-pf-id"))
		r = do(t, http.MethodGet, base+"/api/auth/me", "", map[string]string{"Cookie": "__Host-pf-id=" + token})
		assert.Equal(t, http.StatusOK, r.status, "the session was not revoked through the legacy cookie name: %s", r.body)
	})

	t.Run("tossed legacy cookie cannot shadow the real one", func(t *testing.T) {
		other := loginTokenFor(t, base, "attacker@example.com")
		r := do(t, http.MethodGet, base+"/api/auth/me", "",
			map[string]string{"Cookie": "pf-id=" + other + "; __Host-pf-id=" + token + "; pf-id=" + other})
		require.Equal(t, http.StatusOK, r.status, r.body)
		assert.Contains(t, r.body, "fake-user@example.com")
		assert.NotContains(t, r.body, "attacker@example.com")
	})

	t.Run("logout clears the prefixed cookie", func(t *testing.T) {
		r := do(t, http.MethodGet, base+"/api/auth/logout", "", map[string]string{"Cookie": "__Host-pf-id=" + token})
		require.Equal(t, http.StatusFound, r.status, r.body)
		c := r.cookie("__Host-pf-id")
		require.NotNil(t, c)
		assert.True(t, c.Secure)
		assert.Equal(t, "/", c.Path)
		assert.Empty(t, c.Domain)
		assert.True(t, c.Expires.Before(time.Now()))
	})

	var csrf string
	t.Run("csrf cookie", func(t *testing.T) {
		r := do(t, http.MethodGet, base+"/api/meta/config", "", nil)
		require.Equal(t, http.StatusOK, r.status, r.body)
		assert.Nil(t, r.cookie("pf-ct"), "legacy name must not be set")
		c := r.cookie("__Host-pf-ct")
		require.NotNil(t, c)
		assert.True(t, c.Secure)
		assert.False(t, c.HttpOnly)
		assert.Equal(t, "/", c.Path)
		assert.Empty(t, c.Domain)
		assert.Equal(t, http.SameSiteLaxMode, c.SameSite)
		csrf = c.Value

		// The token in the body is the one in the cookie, so clients never need
		// to know the cookie's name.
		var out struct {
			CsrfToken string `json:"csrfToken"`
		}
		require.NoError(t, json.Unmarshal([]byte(r.body), &out))
		assert.Equal(t, csrf, out.CsrfToken)
	})

	t.Run("double submit needs the prefixed csrf cookie", func(t *testing.T) {
		target := base + "/api/auth/login?csrf-token=" + url.QueryEscape(csrf)
		body := `{"provider":"fakeauth","issueToken":true}`

		r := do(t, http.MethodPost, target, body, map[string]string{"Cookie": "__Host-pf-ct=" + csrf})
		assert.Equal(t, http.StatusOK, r.status, r.body)

		// An attacker who can set cookies for the parent domain plants a token
		// they know under the legacy name. It must not satisfy the check.
		r = do(t, http.MethodPost, target, body, map[string]string{"Cookie": "pf-ct=" + csrf})
		assert.Equal(t, http.StatusBadRequest, r.status, r.body)
		assert.Contains(t, r.body, "csrf: missing token in cookies")
	})

	t.Run("existing prefixed csrf cookie is reused", func(t *testing.T) {
		r := do(t, http.MethodGet, base+"/api/meta/config", "", map[string]string{"Cookie": "__Host-pf-ct=" + csrf})
		require.NotNil(t, r.cookie("__Host-pf-ct"))
		assert.Equal(t, csrf, r.cookie("__Host-pf-ct").Value)

		r = do(t, http.MethodGet, base+"/api/meta/config", "", map[string]string{"Cookie": "pf-ct=" + csrf})
		require.NotNil(t, r.cookie("__Host-pf-ct"))
		assert.NotEqual(t, csrf, r.cookie("__Host-pf-ct").Value, "a legacy-named cookie must not be adopted")
	})
}

// With the address left at http://localhost, a request that a TLS-terminating
// proxy marks as HTTPS still gets Secure, prefixed cookies.
func TestCookieAttributes_forwardedHTTPS(t *testing.T) {
	base := startServer(t)
	fwd := map[string]string{xhr: "1", "X-Forwarded-Proto": "https"}

	r := do(t, http.MethodPost, base+"/api/auth/login", `{"provider":"fakeauth"}`, fwd)
	require.Equal(t, http.StatusOK, r.status, r.body)
	assert.Nil(t, r.cookie("pf-id"))
	c := r.cookie("__Host-pf-id")
	require.NotNil(t, c)
	assert.True(t, c.Secure)

	r = do(t, http.MethodGet, base+"/api/auth/me", "", map[string]string{"X-Forwarded-Proto": "https", "Cookie": "__Host-pf-id=" + c.Value})
	assert.Equal(t, http.StatusOK, r.status, r.body)

	r = do(t, http.MethodGet, base+"/api/auth/me", "", map[string]string{"X-Forwarded-Proto": "https", "Cookie": "pf-id=" + c.Value})
	assert.Equal(t, http.StatusUnauthorized, r.status, r.body)

	r = do(t, http.MethodGet, base+"/api/meta/config", "", fwd)
	require.NotNil(t, r.cookie("__Host-pf-ct"))
	assert.True(t, r.cookie("__Host-pf-ct").Secure)
}

// An explicit secureCookies=false is honored even when a proxy header claims
// HTTPS: it is the documented escape hatch for plain-http deployments.
func TestCookieAttributes_explicitlyInsecure(t *testing.T) {
	base := startServer(t, prefab.WithSecureCookies(false))
	r := do(t, http.MethodPost, base+"/api/auth/login", `{"provider":"fakeauth"}`,
		map[string]string{xhr: "1", "X-Forwarded-Proto": "https"})
	require.Equal(t, http.StatusOK, r.status, r.body)
	require.NotNil(t, r.cookie("pf-id"))
	assert.False(t, r.cookie("pf-id").Secure)
}

func loginTokenFor(t *testing.T, base, email string) string {
	t.Helper()
	r := do(t, http.MethodPost, base+"/api/auth/login",
		`{"provider":"fakeauth","issueToken":true,"creds":{"email":"`+email+`"}}`, map[string]string{xhr: "1"})
	require.Equal(t, http.StatusOK, r.status, r.body)
	var out struct {
		Token string `json:"token"`
	}
	require.NoError(t, json.Unmarshal([]byte(r.body), &out))
	return out.Token
}
