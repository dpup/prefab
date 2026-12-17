package serverutil

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/dpup/prefab/internal/logtest"
	"github.com/dpup/prefab/logging"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/metadata"
)

func forwarded(ctx context.Context, proto string) context.Context {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Host = "localhost:8000"
	if proto != "" {
		r.Header.Set("X-Forwarded-Proto", proto)
	}
	return metadata.NewIncomingContext(ctx, ForwardedProtoAnnotator(ctx, r))
}

func TestSecureCookies(t *testing.T) {
	const local = "http://localhost:8000"
	tests := []struct {
		name      string
		mode      *CookieMode
		address   string
		forwarded string
		want      bool
	}{
		{name: "auto, loopback http", address: local, want: false},
		{name: "auto, https", address: "https://app.example.com", want: true},
		{name: "auto, non-loopback http fails closed", address: "http://app.example.com", want: true},
		{name: "auto, unparseable address fails closed", address: "://", want: true},
		{name: "auto, loopback, proxy says https", address: local, forwarded: "https", want: true},
		{name: "auto, loopback, proxy says HTTPS", address: local, forwarded: "HTTPS", want: true},
		{name: "auto, loopback, proxy chain starting with https", address: local, forwarded: "https, http", want: true},
		{name: "auto, loopback, proxy chain starting with http", address: local, forwarded: "http, https", want: false},
		{name: "auto, loopback, proxy says http", address: local, forwarded: "http", want: false},
		{name: "secure ignores address", mode: new(CookieModeSecure), address: local, want: true},
		{name: "secure cannot be downgraded by a header", mode: new(CookieModeSecure), address: local, forwarded: "http", want: true},
		{name: "insecure is honored", mode: new(CookieModeInsecure), address: "https://app.example.com", want: false},
		{name: "insecure ignores the proxy header", mode: new(CookieModeInsecure), address: local, forwarded: "https", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := WithAddress(t.Context(), tt.address)
			if tt.mode != nil {
				ctx = WithCookieMode(ctx, *tt.mode)
			}
			ctx = forwarded(ctx, tt.forwarded)
			assert.Equal(t, tt.want, SecureCookies(ctx))
			if tt.want {
				assert.Equal(t, "__Host-pf-id", CookieName(ctx, "pf-id"))
			} else {
				assert.Equal(t, "pf-id", CookieName(ctx, "pf-id"))
			}
		})
	}

	t.Run("bare context uses the default loopback address", func(t *testing.T) {
		assert.False(t, SecureCookies(t.Context()))
	})
}

func TestIsLoopbackHTTPAddress(t *testing.T) {
	for address, want := range map[string]bool{
		"http://localhost":             true,
		"http://localhost:8000":        true,
		"http://LOCALHOST:8000":        true,
		"http://app.localhost:8000":    true,
		"http://127.0.0.1:8000":        true,
		"http://127.1.2.3":             true,
		"http://[::1]:8000":            true,
		"http://localhost.:8000":       true,
		"http://LOCALHOST.":            true,
		"http://localhost:8000 ":       true,
		" http://localhost:8000":       true,
		"http://[::ffff:127.0.0.1]:80": true,
		"http://localhost..":           false,
		"http://127.1:8000":            false,
		"http://127.0.0.1.nip.io":      false,
		"http://[::]:8000":             false,
		"https://localhost:8000":       false,
		"http://localhost.example.com": false,
		"http://localhost@example.com": false,
		"http://notlocalhost":          false,
		"http://0.0.0.0:8000":          false,
		"http://192.168.1.10:8000":     false,
		"http://example.com":           false,
		"localhost:8000":               false,
		"//localhost":                  false,
		"":                             false,
	} {
		assert.Equal(t, want, IsLoopbackHTTPAddress(address), address)
	}
}

func TestIsHTTPSAddress(t *testing.T) {
	for address, want := range map[string]bool{
		"https://example.com":      true,
		"HTTPS://example.com":      true,
		"https://localhost:8443":   true,
		" https://example.com ":    true,
		"http://example.com":       false,
		"httpsfoo://example.com":   false,
		"https":                    false,
		"https://":                 false,
		"https:example.com":        false,
		"":                         false,
		"http://https.example.com": false,
	} {
		assert.Equal(t, want, IsHTTPSAddress(address), address)
	}
}

// A server whose address was left at the localhost default but which is
// evidently not being used for local development issues non-Secure cookies.
// That cannot be fixed per request, so it has to be visible in the log.
func TestSecureCookies_warnsWhenNotLocal(t *testing.T) {
	const local = "http://localhost:8000"
	run := func(t *testing.T, mode *CookieMode, address string, mutate func(*http.Request)) (bool, []string) {
		t.Helper()
		processCookieWarnings = &cookieWarnings{}
		rec := logtest.New()
		ctx := logging.With(WithAddress(t.Context(), address), rec.Logger())
		if mode != nil {
			ctx = WithCookieMode(ctx, *mode)
		}
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Host = "localhost:8000"
		mutate(r)
		ctx = metadata.NewIncomingContext(ctx, ForwardedProtoAnnotator(ctx, r))
		secure := SecureCookies(ctx)
		// Asking again, as every cookie helper does, must not log again.
		assert.Equal(t, secure, SecureCookies(ctx))
		return secure, rec.Level("warn")
	}
	header := func(k, v string) func(*http.Request) {
		return func(r *http.Request) { r.Header.Set(k, v) }
	}

	warns := map[string]func(*http.Request){
		"public Host":                  func(r *http.Request) { r.Host = "app.example.com" },
		"LAN Host":                     func(r *http.Request) { r.Host = "192.168.1.10:8000" },
		"Host that starts with local":  func(r *http.Request) { r.Host = "localhost.example.com" },
		"X-Forwarded-Host":             header("X-Forwarded-Host", "app.example.com"),
		"X-Forwarded-Host, local":      header("X-Forwarded-Host", "localhost:3000"),
		"X-Forwarded-Host list":        header("X-Forwarded-Host", "app.example.com, localhost"),
		"X-Forwarded-For":              header("X-Forwarded-For", "203.0.113.9"),
		"X-Forwarded-Port":             header("X-Forwarded-Port", "443"),
		"Forwarded":                    header("Forwarded", "for=203.0.113.9;proto=https"),
		"X-Forwarded-Proto: http":      header("X-Forwarded-Proto", "http"),
		"X-Forwarded-Proto: http list": header("X-Forwarded-Proto", "http, https"),
	}
	for name, mutate := range warns {
		t.Run("warns: "+name, func(t *testing.T) {
			secure, logged := run(t, nil, local, mutate)
			// The cookie is not changed: a real plain-http request by a LAN name
			// would otherwise silently lose it.
			assert.False(t, secure)
			require.Len(t, logged, 1)
			assert.Contains(t, logged[0], "WITHOUT the Secure attribute")
			assert.Contains(t, logged[0], "server.security.secureCookies")
			assert.Contains(t, logged[0], "prefab.WithSecureCookies")
		})
	}

	quiet := map[string]func(*http.Request){
		"localhost":              func(*http.Request) {},
		"loopback IP":            func(r *http.Request) { r.Host = "127.0.0.1:8000" },
		"IPv6 loopback":          func(r *http.Request) { r.Host = "[::1]:8000" },
		"IPv6 loopback, no port": func(r *http.Request) { r.Host = "[::1]" },
		"subdomain of localhost": func(r *http.Request) { r.Host = "app.localhost" },
		"trailing dot":           func(r *http.Request) { r.Host = "LOCALHOST.:8000" },
		"unrelated header":       header("X-Requested-With", "XMLHttpRequest"),
		"dev proxy that says https": func(r *http.Request) {
			// Handled by the other, separately tested, warning.
			r.Header.Set("X-Forwarded-Proto", "https")
			r.Header.Set("X-Forwarded-For", "127.0.0.1")
		},
	}
	for name, mutate := range quiet {
		t.Run("quiet: "+name, func(t *testing.T) {
			_, logged := run(t, nil, local, mutate)
			for _, l := range logged {
				assert.NotContains(t, l, "WITHOUT the Secure attribute")
			}
		})
	}

	t.Run("explicit settings and non-loopback addresses never warn here", func(t *testing.T) {
		proxied := func(r *http.Request) {
			r.Host = "app.example.com"
			r.Header.Set("X-Forwarded-For", "203.0.113.9")
		}
		_, logged := run(t, new(CookieModeInsecure), local, proxied)
		assert.Empty(t, logged)
		_, logged = run(t, new(CookieModeSecure), local, proxied)
		assert.Empty(t, logged)
		_, logged = run(t, nil, "https://app.example.com", proxied)
		assert.Empty(t, logged)
	})

	t.Run("forwarded https warning goes to the request logger, once", func(t *testing.T) {
		secure, logged := run(t, nil, local, header("X-Forwarded-Proto", "https"))
		assert.True(t, secure)
		require.Len(t, logged, 1)
		assert.Contains(t, logged[0], "X-Forwarded-Proto: https")
	})

	t.Run("no logger in the context does not panic", func(t *testing.T) {
		processCookieWarnings = &cookieWarnings{}
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Host = "app.example.com"
		ctx := metadata.NewIncomingContext(WithAddress(t.Context(), local), ForwardedProtoAnnotator(t.Context(), r))
		assert.False(t, SecureCookies(ctx))
	})

	t.Run("each server warns once, independently of the others", func(t *testing.T) {
		request := func(inject func(context.Context) context.Context, rec *logtest.Recorder) bool {
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			r.Host = "app.example.com"
			ctx := logging.With(WithAddress(t.Context(), local), rec.Logger())
			return SecureCookies(metadata.NewIncomingContext(inject(ctx), ForwardedProtoAnnotator(ctx, r)))
		}
		first, second := CookieModeInjector(CookieModeAuto), CookieModeInjector(CookieModeAuto)
		rec1, rec2 := logtest.New(), logtest.New()
		assert.False(t, request(first, rec1))
		assert.False(t, request(first, rec1))
		assert.False(t, request(second, rec2))
		assert.Len(t, rec1.Level("warn"), 1)
		assert.Len(t, rec2.Level("warn"), 1)

		rec3 := logtest.New()
		assert.True(t, request(CookieModeInjector(CookieModeSecure), rec3))
		assert.Empty(t, rec3.Entries())
	})
}
