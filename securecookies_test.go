package prefab

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/dpup/prefab/internal/logtest"
	"github.com/dpup/prefab/logging"
	"github.com/dpup/prefab/serverutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCookieModeFor(t *testing.T) {
	yes, no := true, false
	tests := []struct {
		name     string
		address  string
		explicit *bool
		tls      bool
		want     serverutil.CookieMode
		guessed  bool
	}{
		{name: "https address", address: "https://app.example.com", want: serverutil.CookieModeSecure},
		{name: "https address, mixed case scheme", address: "HTTPS://app.example.com", want: serverutil.CookieModeSecure},
		{name: "server terminates TLS, address left at default", address: "http://localhost:8000", tls: true, want: serverutil.CookieModeSecure},
		{name: "server terminates TLS, http address", address: "http://app.example.com", tls: true, want: serverutil.CookieModeSecure},
		{name: "local development", address: "http://localhost:8000", want: serverutil.CookieModeAuto},
		{name: "local development, loopback IP", address: "http://127.0.0.1:8000", want: serverutil.CookieModeAuto},
		{name: "local development, IPv6 loopback", address: "http://[::1]:8000", want: serverutil.CookieModeAuto},
		{name: "local development, subdomain of localhost", address: "http://app.localhost:8000", want: serverutil.CookieModeAuto},

		// The case the finding is about: TLS at a proxy, address not https.
		// Nothing settles it, so cookies are Secure and the caller warns.
		{name: "public http address fails closed", address: "http://app.example.com", want: serverutil.CookieModeSecure, guessed: true},
		{name: "private network http address fails closed", address: "http://10.0.0.5:8000", want: serverutil.CookieModeSecure, guessed: true},
		{name: "wildcard bind address fails closed", address: "http://0.0.0.0:8000", want: serverutil.CookieModeSecure, guessed: true},
		{name: "host that merely starts with localhost fails closed", address: "http://localhost.example.com", want: serverutil.CookieModeSecure, guessed: true},
		{name: "host that merely ends with localhost fails closed", address: "http://notlocalhost:8000", want: serverutil.CookieModeSecure, guessed: true},
		{name: "userinfo trick fails closed", address: "http://localhost@app.example.com", want: serverutil.CookieModeSecure, guessed: true},
		{name: "address without scheme fails closed", address: "localhost:8000", want: serverutil.CookieModeSecure, guessed: true},
		{name: "address starting with https but not a URL fails closed", address: "httpsfoo://x", want: serverutil.CookieModeSecure, guessed: true},
		{name: "empty address fails closed", address: "", want: serverutil.CookieModeSecure, guessed: true},

		{name: "explicit true behind a proxy", address: "http://app.example.com", explicit: &yes, want: serverutil.CookieModeSecure},
		{name: "explicit true on localhost", address: "http://localhost:8000", explicit: &yes, want: serverutil.CookieModeSecure},
		{name: "explicit false for a plain-http deployment", address: "http://intranet:8000", explicit: &no, want: serverutil.CookieModeInsecure},
		{name: "explicit false wins over https", address: "https://app.example.com", explicit: &no, want: serverutil.CookieModeInsecure},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, guessed := cookieModeFor(tt.address, tt.explicit, tt.tls)
			assert.Equal(t, tt.want, got)
			assert.Equal(t, tt.guessed, guessed)
		})
	}
}

// Addresses as people actually write them, and the ones an adversarial review
// tried. Only an http URL for a loopback host may yield non-Secure cookies.
func TestCookieModeFor_addressTable(t *testing.T) {
	const (
		auto    = "auto (not Secure on loopback)"
		secure  = "secure"
		guessed = "secure, with a warning"
	)
	for _, tt := range []struct{ address, want string }{
		{"http://localhost:8000", auto},
		{"HTTP://LOCALHOST:8000", auto},
		{"http://localhost:8000/", auto},
		{"http://localhost:8000/base/path", auto},
		{"http://localhost.:8000", auto},
		{"http://LOCALHOST.", auto},
		{"http://localhost:8000 ", auto},
		{" http://localhost:8000", auto},
		{"http://localhost:8000\n", auto},
		{"http://app.localhost.:8000", auto},
		{"http://[::1]", auto},
		{"http://[::ffff:127.0.0.1]:8000", auto},
		{"http://127.0.0.1:8000", auto},
		{"http://127.255.255.254", auto},

		{"https://app.example.com:8443/base", secure},
		{" https://app.example.com ", secure},

		// Not an IP address to net.ParseIP, so a host name like any other.
		{"http://127.1:8000", guessed},
		{"http://127.0.0.1.nip.io", guessed},
		{"http://localhost..:8000", guessed},
		{"http://[::]:8000", guessed},
		{"http://0.0.0.0:8000", guessed},
		{"http://host.docker.internal:8000", guessed},
		{"http://myservice:8080", guessed},
		{"http://192.168.1.10:8000", guessed},
		{"http://myapp.test", guessed},
		{"https://", guessed},
		{"https:///x", guessed},
		{"https:app.example.com", guessed},
		{"unix:///tmp/sock", guessed},
	} {
		mode, g := cookieModeFor(tt.address, nil, false)
		got := secure
		switch {
		case g:
			got = guessed
			assert.Equal(t, serverutil.CookieModeSecure, mode, tt.address)
		case mode == serverutil.CookieModeAuto:
			got = auto
		default:
			assert.Equal(t, serverutil.CookieModeSecure, mode, tt.address)
		}
		assert.Equal(t, tt.want, got, "%q", tt.address)
	}
}

func setConfig(t *testing.T, key string, value any) {
	t.Helper()
	had, orig := Config.Exists(key), Config.Get(key)
	t.Cleanup(func() {
		if had {
			require.NoError(t, Config.Set(key, orig))
		} else {
			Config.Delete(key)
		}
	})
	require.NoError(t, Config.Set(key, value))
}

func testLogContext(t *testing.T) (context.Context, *logtest.Recorder) {
	t.Helper()
	rec := logtest.New()
	return logging.With(t.Context(), rec.Logger()), rec
}

func TestResolveCookieMode(t *testing.T) {
	t.Run("ambiguous address fails closed with a warning, and the server starts", func(t *testing.T) {
		setConfig(t, "address", "http://billing.internal:8080")
		ctx, rec := testLogContext(t)
		assert.Equal(t, serverutil.CookieModeSecure, (&builder{}).resolveCookieMode(ctx))

		warnings := rec.Level("warn")
		require.Len(t, warnings, 1)
		for _, want := range []string{
			"server.security.secureCookies",
			"prefab.WithSecureCookies",
			"browsers do not store over plain http",
			"http://billing.internal:8080",
		} {
			assert.Contains(t, warnings[0], want)
		}

		// A server with no plugins at all, which may never set a cookie, must
		// not be stopped from starting by a cookie setting. The warning goes to
		// the logger the application configured.
		rec = logtest.New()
		var s *Server
		require.NotPanics(t, func() { s = New(WithLogger(rec.Logger())) })
		assert.Contains(t, rec.String(), "server.security.secureCookies")

		// ...and its cookies are Secure.
		resp := httptest.NewRecorder()
		s.httpMux.ServeHTTP(resp, httptest.NewRequest(http.MethodGet, "/api/meta/nope", nil))
		assert.Equal(t, []string{"no-store"}, resp.Header().Values("Cache-Control"))
	})

	t.Run("settled configurations do not warn", func(t *testing.T) {
		for _, address := range []string{"http://localhost:8000", "https://app.example.com"} {
			setConfig(t, "address", address)
			ctx, rec := testLogContext(t)
			(&builder{}).resolveCookieMode(ctx)
			assert.Empty(t, rec.Entries(), address)
		}
		setConfig(t, "address", "http://app.example.com")
		setConfig(t, secureCookiesKey, true)
		ctx, rec := testLogContext(t)
		(&builder{}).resolveCookieMode(ctx)
		assert.Empty(t, rec.Entries())
	})

	t.Run("config key overrides", func(t *testing.T) {
		setConfig(t, "address", "http://app.example.com")
		setConfig(t, secureCookiesKey, true)
		ctx, rec := testLogContext(t)
		assert.Equal(t, serverutil.CookieModeSecure, (&builder{}).resolveCookieMode(ctx))

		// Environment variables arrive as strings.
		setConfig(t, secureCookiesKey, " false ")
		assert.Equal(t, serverutil.CookieModeInsecure, (&builder{}).resolveCookieMode(ctx))

		// Opting out is allowed but never silent.
		warnings := rec.Level("warn")
		require.Len(t, warnings, 1)
		assert.Contains(t, warnings[0], "server.security.secureCookies is false")
	})

	t.Run("unparseable config value is an error, not false", func(t *testing.T) {
		setConfig(t, "address", "https://app.example.com")
		ctx, _ := testLogContext(t)
		for _, bad := range []string{"nope", "yes", "2", "true false"} {
			setConfig(t, secureCookiesKey, bad)
			assert.PanicsWithValue(t, "prefab: server.security.secureCookies must be true or false, got "+strconv.Quote(bad),
				func() { (&builder{}).resolveCookieMode(ctx) })
			assert.Panics(t, func() { New() }, "New must refuse it too")
		}
	})

	t.Run("set but empty counts as unset", func(t *testing.T) {
		ctx, rec := testLogContext(t)
		for _, empty := range []string{"", "  "} {
			setConfig(t, secureCookiesKey, empty)

			setConfig(t, "address", "http://localhost:8000")
			assert.Equal(t, serverutil.CookieModeAuto, (&builder{}).resolveCookieMode(ctx))
			assert.Empty(t, rec.Entries())

			setConfig(t, "address", "https://app.example.com")
			assert.Equal(t, serverutil.CookieModeSecure, (&builder{}).resolveCookieMode(ctx))
			assert.Empty(t, rec.Entries())
			assert.NotPanics(t, func() { New() }, "config validation must accept it too")
		}
	})

	t.Run("option wins over config", func(t *testing.T) {
		setConfig(t, "address", "http://localhost:8000")
		setConfig(t, secureCookiesKey, false)
		b := &builder{}
		WithSecureCookies(true)(b)
		ctx, rec := testLogContext(t)
		assert.Equal(t, serverutil.CookieModeSecure, b.resolveCookieMode(ctx))
		assert.Empty(t, rec.Entries())
	})

	t.Run("WithTLS implies secure cookies", func(t *testing.T) {
		setConfig(t, "address", "http://localhost:8000")
		b := &builder{}
		WithTLS("cert.pem", "key.pem")(b)
		ctx, _ := testLogContext(t)
		assert.Equal(t, serverutil.CookieModeSecure, b.resolveCookieMode(ctx))
	})

	t.Run("every request sees the resolved mode", func(t *testing.T) {
		ctx := cookieModeInjector(serverutil.CookieModeSecure)(serverutil.WithAddress(t.Context(), "http://localhost:8000"))
		assert.True(t, serverutil.SecureCookies(ctx))
		assert.Equal(t, "__Host-pf-ct", CSRFCookieName(ctx))

		ctx = cookieModeInjector(serverutil.CookieModeInsecure)(serverutil.WithAddress(t.Context(), "https://app.example.com"))
		assert.False(t, serverutil.SecureCookies(ctx))
		assert.Equal(t, "pf-ct", CSRFCookieName(ctx))
	})
}

// The server as New wires it: these fail if noStoreResponses, the proxy
// annotator or the cookie mode injector is dropped from builder.go.
func TestServerWiring_cookiesAndNoStore(t *testing.T) {
	setConfig(t, "address", "http://localhost:8000")
	rec := logtest.New()
	s := New(WithLogger(rec.Logger()), WithCSRFSigningKey(randomHexKey(t)), WithHTTPHandlerFunc("/probe", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(CSRFCookieName(r.Context())))
	}))
	get := func(path string, mutate func(*http.Request)) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.Host = "localhost:8000"
		if mutate != nil {
			mutate(r)
		}
		resp := httptest.NewRecorder()
		s.httpMux.ServeHTTP(resp, r)
		return resp
	}

	t.Run("responses the gateway produces itself are no-store under the auth and meta prefixes", func(t *testing.T) {
		// No auth plugin is installed and nothing matches these paths, so no
		// handler runs: the headers can only come from the gateway wrapper.
		for _, path := range []string{"/api/meta/nope", "/api/meta", "/api/meta/", "/api/auth/login", "/api/auth/me", "/api/auth"} {
			resp := get(path, nil)
			assert.Equal(t, http.StatusNotFound, resp.Code, path)
			assert.Equal(t, []string{"no-store"}, resp.Header().Values("Cache-Control"), path)
			assert.Equal(t, []string{"no-cache"}, resp.Header().Values("Pragma"), path)
		}
		resp := httptest.NewRecorder()
		s.httpMux.ServeHTTP(resp, httptest.NewRequest(http.MethodPost, "/api/meta/config", nil))
		assert.NotEqual(t, http.StatusOK, resp.Code)
		assert.Equal(t, []string{"no-store"}, resp.Header().Values("Cache-Control"), "wrong method")
	})

	t.Run("other gateway paths are not forced", func(t *testing.T) {
		for _, path := range []string{"/api/nope", "/api/authz/x", "/api/metadata", "/api/x/api/auth/"} {
			assert.Empty(t, get(path, nil).Header().Values("Cache-Control"), path)
		}
	})

	t.Run("proxy signals reach the cookie decision", func(t *testing.T) {
		// An HTTP handler sees the context every request gets: the gateway's
		// metadata annotators followed by the server's config injectors.
		cookieName := func(mutate func(*http.Request)) string {
			r := httptest.NewRequest(http.MethodGet, "/probe", nil).WithContext(s.baseContext)
			r.Host = "localhost:8000"
			mutate(r)
			resp := httptest.NewRecorder()
			s.httpMux.ServeHTTP(resp, r)
			require.Equal(t, http.StatusOK, resp.Code)
			return resp.Body.String()
		}
		assert.Equal(t, "pf-ct", cookieName(func(*http.Request) {}))
		assert.NotContains(t, rec.String(), "Secure")

		assert.Equal(t, "__Host-pf-ct", cookieName(func(r *http.Request) { r.Header.Set("X-Forwarded-Proto", "https") }))
		assert.Contains(t, rec.String(), "X-Forwarded-Proto: https")

		assert.NotContains(t, rec.String(), "WITHOUT the Secure attribute")
		assert.Equal(t, "pf-ct", cookieName(func(r *http.Request) { r.Host = "app.example.com" }))
		assert.Equal(t, "pf-ct", cookieName(func(r *http.Request) { r.Header.Set("X-Forwarded-For", "203.0.113.9") }))
		assert.Len(t, rec.Level("warn"), 3, "config keys, forwarded https, not local: each once")
		assert.Contains(t, rec.String(), `Host is "app.example.com"`)
	})
}

func TestNoStoreResponses(t *testing.T) {
	serve := func(h http.HandlerFunc) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		noStoreResponses(h).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/x", nil))
		return rec
	}

	t.Run("response that sets a cookie becomes no-store", func(t *testing.T) {
		rec := serve(func(w http.ResponseWriter, _ *http.Request) {
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "v"})
			w.Header().Set("Cache-Control", "public, max-age=3600")
			_, _ = w.Write([]byte("{}"))
		})
		assert.Equal(t, []string{"no-store"}, rec.Header().Values("Cache-Control"))
		assert.Equal(t, []string{"no-cache"}, rec.Header().Values("Pragma"))
	})

	t.Run("cookie set before an explicit status code", func(t *testing.T) {
		rec := serve(func(w http.ResponseWriter, _ *http.Request) {
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "v"})
			w.WriteHeader(http.StatusFound)
		})
		assert.Equal(t, http.StatusFound, rec.Code)
		assert.Equal(t, []string{"no-store"}, rec.Header().Values("Cache-Control"))
	})

	t.Run("duplicate no-store directives collapse to one", func(t *testing.T) {
		rec := serve(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Add("Cache-Control", "no-store")
			w.Header().Add("Cache-Control", "No-Store")
			w.Header().Add("Pragma", "no-cache")
			w.Header().Add("Pragma", "no-cache")
			_, _ = w.Write([]byte("{}"))
		})
		assert.Equal(t, []string{"no-store"}, rec.Header().Values("Cache-Control"))
		assert.Equal(t, []string{"no-cache"}, rec.Header().Values("Pragma"))
	})

	t.Run("other responses are left alone", func(t *testing.T) {
		rec := serve(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Cache-Control", "public, max-age=3600")
			_, _ = w.Write([]byte("{}"))
		})
		assert.Equal(t, []string{"public, max-age=3600"}, rec.Header().Values("Cache-Control"))
		assert.Empty(t, rec.Header().Values("Pragma"))

		rec = serve(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("{}")) })
		assert.Empty(t, rec.Header().Values("Cache-Control"))
	})

	t.Run("auth and meta prefixes are always no-store", func(t *testing.T) {
		for _, path := range []string{"/api/auth/login", "/api/auth/", "/api/auth", "/api/auth/google/x", "/api/meta/config"} {
			for name, h := range map[string]http.HandlerFunc{
				"handler writes nothing": func(http.ResponseWriter, *http.Request) {},
				"error status":           func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) },
				"handler says cacheable": func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Cache-Control", "public, max-age=3600")
					w.Header().Del("Pragma")
					_, _ = w.Write([]byte("{}"))
				},
			} {
				rec := httptest.NewRecorder()
				noStoreResponses(h).ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, nil))
				assert.Equal(t, []string{"no-store"}, rec.Header().Values("Cache-Control"), path+": "+name)
				assert.Equal(t, []string{"no-cache"}, rec.Header().Values("Pragma"), path+": "+name)
			}
		}
		for _, path := range []string{"/api/authz", "/api/authentication/x", "/api/metadata", "/api/other", "/API/AUTH/login"} {
			assert.False(t, isNoStorePath(path), path)
		}
	})
}
