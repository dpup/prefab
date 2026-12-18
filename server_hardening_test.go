package prefab

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/knadh/koanf/parsers/yaml"
	"github.com/knadh/koanf/providers/confmap"
	"github.com/knadh/koanf/providers/file"
	"github.com/knadh/koanf/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// useTestConfig replaces the global Config with one holding only the given
// values for the duration of the test.
func useTestConfig(t *testing.T, values map[string]any) {
	t.Helper()
	orig := Config
	t.Cleanup(func() { Config = orig })
	Config = koanf.New(".")
	require.NoError(t, Config.Load(confmap.Provider(values, "."), nil))
}

func headersFor(t *testing.T, sh *SecurityHeaders) http.Header {
	t.Helper()
	w := httptest.NewRecorder()
	require.NoError(t, sh.Apply(w, httptest.NewRequest(http.MethodGet, "https://example.com/", nil)))
	return w.Result().Header
}

func TestSecurityHeaders_XFrameOptions(t *testing.T) {
	tests := map[XFramesOptions]string{
		XFramesOptionsDefault:    "SAMEORIGIN",
		XFramesOptionsSameOrigin: "SAMEORIGIN",
		XFramesOptionsDeny:       "DENY",
		"deny":                   "DENY",
		"SameOrigin":             "SAMEORIGIN",
		XFramesOptionsNone:       "",
		"none":                   "",
	}
	for in, want := range tests {
		assert.Equal(t, want, headersFor(t, &SecurityHeaders{XFramesOptions: in}).Get("X-Frame-Options"), "%q", in)
	}

	// Struct values are trimmed like config values.
	for in, want := range map[XFramesOptions]string{" deny ": "DENY", "\tSAMEORIGIN\n": "SAMEORIGIN", " none": "", " ": "SAMEORIGIN"} {
		sh := &SecurityHeaders{XFramesOptions: in}
		require.NoError(t, sh.Validate(), "%q", in)
		assert.Equal(t, want, headersFor(t, sh).Get("X-Frame-Options"), "%q", in)
	}

	for _, bad := range []XFramesOptions{"ALLOW", "ALLOWALL", "ALLOW-FROM https://a.example", "DENY, SAMEORIGIN", "DENY\r\nX-Evil: 1", "false", "off"} {
		sh := &SecurityHeaders{XFramesOptions: bad}
		require.ErrorIs(t, sh.Validate(), ErrBadXFrameOptions, "%q", bad)
		// The error recurs: an invalid policy is never served half-built.
		for range 2 {
			require.ErrorIs(t, sh.Apply(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil)), ErrBadXFrameOptions)
		}
		assert.Panics(t, func() { New(WithSecurityHeaders(sh)) })
	}
}

func TestSecurityHeaders_HSTSDefaults(t *testing.T) {
	const year = "max-age=31536000"
	tests := []struct {
		name string
		conf *SecurityHeaders
		want string
	}{
		{"no TLS, unset: off", &SecurityHeaders{}, ""},
		// includeSubDomains is never implied: a zero struct must not send it.
		{"TLS, zero struct: one year, no subdomains", &SecurityHeaders{terminatesTLS: true}, year},
		{"TLS, subdomains opted in", &SecurityHeaders{terminatesTLS: true, HSTSIncludeSubdomains: true}, year + "; includeSubDomains"},
		{"TLS, subdomains and preload", &SecurityHeaders{terminatesTLS: true, HSTSIncludeSubdomains: true, HSTSPreload: true}, year + "; includeSubDomains; preload"},
		{"TLS, disabled", &SecurityHeaders{terminatesTLS: true, HSTSExpiration: HSTSDisabled}, ""},
		{"TLS, disabled ignores other flags", &SecurityHeaders{terminatesTLS: true, HSTSExpiration: HSTSDisabled, HSTSIncludeSubdomains: true, HSTSPreload: true}, ""},
		{"TLS, negative expiration is off", &SecurityHeaders{terminatesTLS: true, HSTSExpiration: -5 * time.Hour}, ""},
		{"TLS, explicit expiration", &SecurityHeaders{terminatesTLS: true, HSTSExpiration: time.Hour}, "max-age=3600"},
		{"TLS, explicit with subdomains", &SecurityHeaders{terminatesTLS: true, HSTSExpiration: time.Hour, HSTSIncludeSubdomains: true}, "max-age=3600; includeSubDomains"},
		{"fractional seconds are rounded down", &SecurityHeaders{HSTSExpiration: 1999 * time.Millisecond}, "max-age=1"},
		{"no TLS, explicit (behind a proxy)", &SecurityHeaders{HSTSExpiration: time.Hour, HSTSIncludeSubdomains: true}, "max-age=3600; includeSubDomains"},
		{"no TLS, subdomains alone send nothing", &SecurityHeaders{HSTSIncludeSubdomains: true}, ""},
		{"no TLS, disabled", &SecurityHeaders{HSTSExpiration: HSTSDisabled}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.NoError(t, tt.conf.Validate())
			assert.Equal(t, tt.want, headersFor(t, tt.conf).Get("Strict-Transport-Security"))
		})
	}

	invalid := []struct {
		name string
		conf *SecurityHeaders
		want error
	}{
		{"preload with short expiration", &SecurityHeaders{terminatesTLS: true, HSTSExpiration: time.Hour, HSTSIncludeSubdomains: true, HSTSPreload: true}, ErrBadHSTSExpiration},
		{"preload just under a year", &SecurityHeaders{HSTSExpiration: DefaultHSTSExpiration - time.Second, HSTSIncludeSubdomains: true, HSTSPreload: true}, ErrBadHSTSExpiration},
		{"preload without subdomains, default expiration", &SecurityHeaders{terminatesTLS: true, HSTSPreload: true}, ErrHSTSPreloadSubdomains},
		{"preload without subdomains, one year", &SecurityHeaders{HSTSExpiration: DefaultHSTSExpiration, HSTSPreload: true}, ErrHSTSPreloadSubdomains},
		{"preload without subdomains, no TLS", &SecurityHeaders{HSTSPreload: true}, ErrHSTSPreloadSubdomains},
		// max-age=0 tells browsers to delete the policy.
		{"sub-second expiration", &SecurityHeaders{terminatesTLS: true, HSTSExpiration: 500 * time.Millisecond}, ErrHSTSExpirationTooShort},
		{"one nanosecond", &SecurityHeaders{HSTSExpiration: 1}, ErrHSTSExpirationTooShort},
	}
	for _, tt := range invalid {
		t.Run("invalid/"+tt.name, func(t *testing.T) {
			require.ErrorIs(t, tt.conf.Validate(), tt.want)
			// The error recurs: an invalid policy is never served half-built.
			for range 2 {
				w := httptest.NewRecorder()
				require.ErrorIs(t, tt.conf.Apply(w, httptest.NewRequest(http.MethodGet, "/", nil)), tt.want)
				assert.Empty(t, w.Header().Get("Strict-Transport-Security"))
			}
			assert.Panics(t, func() { New(WithSecurityHeaders(tt.conf)) })
		})
	}

	t.Run("valid preload", func(t *testing.T) {
		sh := &SecurityHeaders{HSTSExpiration: DefaultHSTSExpiration, HSTSIncludeSubdomains: true, HSTSPreload: true}
		require.NoError(t, sh.Validate())
		assert.Equal(t, year+"; includeSubDomains; preload", headersFor(t, sh).Get("Strict-Transport-Security"))
	})

	t.Run("CORS max age is whole seconds", func(t *testing.T) {
		for _, d := range []time.Duration{-time.Second, 1, 999 * time.Millisecond} {
			require.Error(t, (&SecurityHeaders{CORSMaxAge: d}).Validate(), "%s", d)
		}
		require.NoError(t, (&SecurityHeaders{CORSMaxAge: 0}).Validate())
		require.NoError(t, (&SecurityHeaders{CORSMaxAge: time.Hour}).Validate())
	})
}

func TestSecurityHeaders_OptionalHeaders(t *testing.T) {
	t.Run("not sent by default", func(t *testing.T) {
		h := headersFor(t, &SecurityHeaders{terminatesTLS: true})
		for _, name := range []string{
			"Content-Security-Policy", "Cross-Origin-Opener-Policy", "Cross-Origin-Resource-Policy", "Permissions-Policy",
		} {
			assert.Empty(t, h.Values(name), name)
		}
		assert.Equal(t, "nosniff", h.Get("X-Content-Type-Options"))
		assert.Equal(t, "strict-origin-when-cross-origin", h.Get("Referrer-Policy"))
	})

	t.Run("sent when configured", func(t *testing.T) {
		h := headersFor(t, &SecurityHeaders{
			ContentSecurityPolicy:     " default-src 'self'; frame-ancestors 'none' ",
			CrossOriginOpenerPolicy:   "same-origin",
			CrossOriginResourcePolicy: "same-site",
			PermissionsPolicy:         "camera=(), microphone=()",
		})
		assert.Equal(t, "default-src 'self'; frame-ancestors 'none'", h.Get("Content-Security-Policy"))
		assert.Equal(t, "same-origin", h.Get("Cross-Origin-Opener-Policy"))
		assert.Equal(t, "same-site", h.Get("Cross-Origin-Resource-Policy"))
		assert.Equal(t, "camera=(), microphone=()", h.Get("Permissions-Policy"))
	})

	t.Run("control characters are rejected", func(t *testing.T) {
		for _, sh := range []*SecurityHeaders{
			{ContentSecurityPolicy: "default-src 'self'\r\nSet-Cookie: a=b"},
			{CrossOriginOpenerPolicy: "same-origin\nx"},
			{CrossOriginResourcePolicy: "same\x00origin"},
			{PermissionsPolicy: "camera=()\x7f"},
		} {
			require.Error(t, sh.Validate())
			assert.Panics(t, func() { New(WithSecurityHeaders(sh)) })
		}
	})
}

func TestSecurityHeadersFromConfig(t *testing.T) {
	tlsHSTS := func(t *testing.T) string {
		t.Helper()
		sh := securityHeadersFromConfig()
		sh.terminatesTLS = true
		require.NoError(t, sh.Validate())
		return headersFor(t, sh).Get("Strict-Transport-Security")
	}

	t.Run("unset keys leave defaults in charge", func(t *testing.T) {
		useTestConfig(t, nil)
		sh := securityHeadersFromConfig()
		assert.Equal(t, XFramesOptionsDefault, sh.XFramesOptions)
		assert.Equal(t, time.Duration(0), sh.HSTSExpiration)
		assert.False(t, sh.HSTSIncludeSubdomains)

		assert.Equal(t, "SAMEORIGIN", headersFor(t, sh).Get("X-Frame-Options"))
		assert.Empty(t, headersFor(t, sh).Get("Strict-Transport-Security"))
		assert.Equal(t, "max-age=31536000", tlsHSTS(t))
	})

	t.Run("documented xFrameOptions key", func(t *testing.T) {
		useTestConfig(t, map[string]any{"server.security.xFrameOptions": "deny"})
		assert.Equal(t, "DENY", headersFor(t, securityHeadersFromConfig()).Get("X-Frame-Options"))
	})
	t.Run("deprecated xFramesOptions key", func(t *testing.T) {
		useTestConfig(t, map[string]any{"server.security.xFramesOptions": "DENY"})
		assert.Equal(t, "DENY", headersFor(t, securityHeadersFromConfig()).Get("X-Frame-Options"))
	})
	t.Run("both spellings with the same value", func(t *testing.T) {
		useTestConfig(t, map[string]any{
			"server.security.xFramesOptions": "deny ",
			"server.security.xFrameOptions":  "DENY",
		})
		require.Empty(t, ValidateConfig())
		assert.Equal(t, "DENY", headersFor(t, securityHeadersFromConfig()).Get("X-Frame-Options"))
	})
	t.Run("both spellings with different values fail at startup", func(t *testing.T) {
		for _, pair := range [][2]string{{"DENY", "NONE"}, {"NONE", "DENY"}, {"SAMEORIGIN", "DENY"}} {
			useTestConfig(t, map[string]any{
				"server.security.xFrameOptions":  pair[0],
				"server.security.xFramesOptions": pair[1],
			})
			errs := ValidateConfig()
			require.Len(t, errs, 1, "%v", pair)
			assert.Equal(t, "server.security.xFrameOptions", errs[0].Key)
			assert.Contains(t, errs[0].Message, "server.security.xFramesOptions")
			assert.Panics(t, func() { New() })
		}
	})
	t.Run("NONE sends no header", func(t *testing.T) {
		for _, v := range []string{"NONE", "none", " None "} {
			useTestConfig(t, map[string]any{"server.security.xFrameOptions": v})
			assert.Empty(t, headersFor(t, securityHeadersFromConfig()).Values("X-Frame-Options"), "%q", v)
		}
	})

	t.Run("explicit zero hstsExpiration disables HSTS under TLS", func(t *testing.T) {
		for _, v := range []any{0, "0", "0s"} {
			useTestConfig(t, map[string]any{"server.security.hstsExpiration": v})
			require.Empty(t, ValidateConfig(), "%v", v)
			assert.Empty(t, tlsHSTS(t), "%v", v)
		}
	})
	t.Run("explicit hstsExpiration", func(t *testing.T) {
		useTestConfig(t, map[string]any{"server.security.hstsExpiration": "8760h"})
		require.Empty(t, ValidateConfig())
		assert.Equal(t, "max-age=31536000", tlsHSTS(t))
	})
	t.Run("includeSubdomains is opt-in", func(t *testing.T) {
		useTestConfig(t, map[string]any{"server.security.hstsIncludeSubdomains": false})
		assert.Equal(t, "max-age=31536000", tlsHSTS(t))
		useTestConfig(t, map[string]any{"server.security.hstsIncludeSubdomains": true})
		assert.Equal(t, "max-age=31536000; includeSubDomains", tlsHSTS(t))
	})
	t.Run("preload needs includeSubdomains", func(t *testing.T) {
		for _, values := range []map[string]any{
			{"server.security.hstsPreload": true},
			{"server.security.hstsPreload": true, "server.security.hstsIncludeSubdomains": false},
			{"server.security.hstsPreload": true, "server.security.hstsExpiration": "8760h"},
		} {
			useTestConfig(t, values)
			require.ErrorIs(t, securityHeadersFromConfig().Validate(), ErrHSTSPreloadSubdomains, "%v", values)
			assert.Panics(t, func() { New() }, "%v", values)
		}
		useTestConfig(t, map[string]any{
			"server.security.hstsPreload": true, "server.security.hstsIncludeSubdomains": true,
			"server.security.hstsExpiration": "1h",
		})
		require.ErrorIs(t, securityHeadersFromConfig().Validate(), ErrBadHSTSExpiration)
		useTestConfig(t, map[string]any{"server.security.hstsPreload": true, "server.security.hstsIncludeSubdomains": true})
		assert.Equal(t, "max-age=31536000; includeSubDomains; preload", tlsHSTS(t))
	})
	t.Run("optional headers", func(t *testing.T) {
		useTestConfig(t, map[string]any{
			"server.security.contentSecurityPolicy":     "default-src 'none'",
			"server.security.crossOriginOpenerPolicy":   "same-origin",
			"server.security.crossOriginResourcePolicy": "same-origin",
			"server.security.permissionsPolicy":         "geolocation=()",
		})
		h := headersFor(t, securityHeadersFromConfig())
		assert.Equal(t, "default-src 'none'", h.Get("Content-Security-Policy"))
		assert.Equal(t, "same-origin", h.Get("Cross-Origin-Opener-Policy"))
		assert.Equal(t, "same-origin", h.Get("Cross-Origin-Resource-Policy"))
		assert.Equal(t, "geolocation=()", h.Get("Permissions-Policy"))
	})
}

// hstsExpiration and corsMaxAge are sent in whole seconds. A value that koanf
// would read as (nearly) zero must stop the server: `31536000` is 31ms, which
// was sent as max-age=0 and deletes the policy from browsers, and `1y` parses
// as zero, which silently turned the default off.
func TestSecurityDurationConfigIsValidated(t *testing.T) {
	for _, key := range []string{"server.security.hstsExpiration", "server.security.corsMaxAge"} {
		for _, bad := range []any{31536000, "31536000", 1, "1y", "1d", "soon", "500ms", "999ms", "1ns", "-1s", -1, "1 year"} {
			t.Run(fmt.Sprintf("%s=%v is rejected", key, bad), func(t *testing.T) {
				useTestConfig(t, map[string]any{key: bad})
				errs := ValidateConfig()
				require.Len(t, errs, 1)
				assert.Equal(t, key, errs[0].Key)
				assert.Panics(t, func() { New() })
			})
		}
		for _, good := range []any{0, "0", "0s", "1s", "1h", "8760h", "1.5s", time.Hour} {
			t.Run(fmt.Sprintf("%s=%v is accepted", key, good), func(t *testing.T) {
				useTestConfig(t, map[string]any{key: good})
				assert.Empty(t, ValidateConfig())
			})
		}
	}
}

// useYAMLConfig replaces the global Config with the given YAML document.
func useYAMLConfig(t *testing.T, doc string) {
	t.Helper()
	orig := Config
	t.Cleanup(func() { Config = orig })
	Config = koanf.New(".")
	path := filepath.Join(t.TempDir(), "prefab.yaml")
	require.NoError(t, os.WriteFile(path, []byte(doc), 0o600))
	require.NoError(t, Config.Load(file.Provider(path), yaml.Parser()))
}

// A key that is present but has no value (`idleTimeout:` in YAML, an empty
// environment variable) means "unset" everywhere: the default applies. It must
// never quietly turn a protection off, and it must not stop the server.
func TestNullAndBlankConfigKeysMeanUnset(t *testing.T) {
	docs := map[string]string{
		"null values": `
server:
  readHeaderTimeout:
  readTimeout:
  writeTimeout:
  idleTimeout:
  maxHeaderBytes:
  tls:
    minVersion:
  security:
    xFrameOptions:
    xFramesOptions:
    hstsExpiration:
    hstsIncludeSubdomains:
    hstsPreload:
    contentSecurityPolicy:
    crossOriginOpenerPolicy:
    crossOriginResourcePolicy:
    permissionsPolicy:
    corsMaxAge:
`,
		"tilde and explicit null": `
server:
  idleTimeout: ~
  readHeaderTimeout: null
  maxHeaderBytes: ~
  security: {xFrameOptions: ~, hstsExpiration: null, corsMaxAge: ~}
`,
		"blank strings": `
server:
  readHeaderTimeout: ""
  readTimeout: " "
  writeTimeout: ''
  idleTimeout: ""
  maxHeaderBytes: ""
  tls: {minVersion: ""}
  security: {xFrameOptions: "", xFramesOptions: " ", hstsExpiration: "", contentSecurityPolicy: "", corsMaxAge: ""}
`,
		"empty sections": "server: {tls: , security: }",
	}
	for name, doc := range docs {
		t.Run(name, func(t *testing.T) {
			useYAMLConfig(t, doc)
			require.Empty(t, ValidateConfig())

			var s *Server
			require.NotPanics(t, func() { s = New(WithCSRFSigningKey(gwTestKey)) })
			assert.Equal(t, defaultReadHeaderTimeout, s.readHeaderTimeout)
			assert.Equal(t, defaultIdleTimeout, s.idleTimeout)
			assert.Equal(t, defaultMaxHeaderBytes, s.maxHeaderBytes)
			assert.Equal(t, time.Duration(0), s.readTimeout)
			assert.Equal(t, time.Duration(0), s.writeTimeout)
			assert.Equal(t, uint16(tls.VersionTLS13), s.tlsMinVersion, "a null or blank minVersion must not lower the minimum")

			sh := securityHeadersFromConfig()
			assert.Equal(t, "SAMEORIGIN", headersFor(t, sh).Get("X-Frame-Options"))
			assert.Empty(t, headersFor(t, sh).Get("Strict-Transport-Security"))
			sh = securityHeadersFromConfig()
			sh.terminatesTLS = true
			assert.Equal(t, "max-age=31536000", headersFor(t, sh).Get("Strict-Transport-Security"),
				"a null hstsExpiration must not turn the TLS default off")
		})
	}

	t.Run("a null new key does not hide the deprecated key", func(t *testing.T) {
		useYAMLConfig(t, "server: {security: {xFrameOptions: , xFramesOptions: DENY}}")
		require.Empty(t, ValidateConfig())
		assert.Equal(t, "DENY", headersFor(t, securityHeadersFromConfig()).Get("X-Frame-Options"))
	})

	t.Run("disabling takes an explicit value", func(t *testing.T) {
		useYAMLConfig(t, "server: {idleTimeout: 0, readHeaderTimeout: 0s, security: {xFrameOptions: NONE, hstsExpiration: 0}}")
		require.Empty(t, ValidateConfig())
		s := New(WithCSRFSigningKey(gwTestKey))
		assert.Equal(t, time.Duration(0), s.idleTimeout)
		assert.Equal(t, time.Duration(0), s.readHeaderTimeout)
		sh := securityHeadersFromConfig()
		sh.terminatesTLS = true
		assert.Empty(t, headersFor(t, sh).Values("X-Frame-Options"))
		assert.Empty(t, headersFor(t, sh).Values("Strict-Transport-Security"))
	})

	t.Run("YAML booleans are not X-Frame-Options values", func(t *testing.T) {
		for _, v := range []string{"false", "off", "no"} {
			useYAMLConfig(t, "server: {security: {xFrameOptions: "+v+"}}")
			require.ErrorIs(t, securityHeadersFromConfig().Validate(), ErrBadXFrameOptions, v)
		}
	})
}

func TestHTTPServerLimits_Defaults(t *testing.T) {
	// Defaults come from the config registry via New.
	s := New()
	hs := s.newHTTPServer(t.Context(), "127.0.0.1:0")
	assert.Equal(t, 10*time.Second, hs.ReadHeaderTimeout)
	assert.Equal(t, 120*time.Second, hs.IdleTimeout)
	assert.Equal(t, 1<<20, hs.MaxHeaderBytes)
	// Streams, SSE and uploads share this server: no hard request deadlines
	// unless the application asks for them.
	assert.Equal(t, time.Duration(0), hs.ReadTimeout)
	assert.Equal(t, time.Duration(0), hs.WriteTimeout)
	assert.Equal(t, uint16(tls.VersionTLS13), s.tlsMinVersion)
	assert.Equal(t, "1.3", Config.String("server.tls.minVersion"))
}

func TestHTTPServerLimits_Options(t *testing.T) {
	s := New(
		WithReadHeaderTimeout(time.Second),
		WithReadTimeout(2*time.Second),
		WithWriteTimeout(3*time.Second),
		WithIdleTimeout(4*time.Second),
		WithMaxHeaderBytes(8192),
		WithTLSMinVersion(tls.VersionTLS12),
	)
	hs := s.newHTTPServer(t.Context(), "127.0.0.1:0")
	assert.Equal(t, time.Second, hs.ReadHeaderTimeout)
	assert.Equal(t, 2*time.Second, hs.ReadTimeout)
	assert.Equal(t, 3*time.Second, hs.WriteTimeout)
	assert.Equal(t, 4*time.Second, hs.IdleTimeout)
	assert.Equal(t, 8192, hs.MaxHeaderBytes)
	assert.Equal(t, uint16(tls.VersionTLS12), s.tlsMinVersion)

	for name, opt := range map[string]ServerOption{
		"negative read header timeout": WithReadHeaderTimeout(-time.Second),
		"negative read timeout":        WithReadTimeout(-1),
		"negative write timeout":       WithWriteTimeout(-1),
		"negative idle timeout":        WithIdleTimeout(-1),
		"zero max header bytes":        WithMaxHeaderBytes(0),
		"negative max header bytes":    WithMaxHeaderBytes(-1),
		"max header bytes under floor": WithMaxHeaderBytes(4095),
	} {
		t.Run(name, func(t *testing.T) {
			assert.Panics(t, func() { New(opt) })
		})
	}

	t.Run("max header bytes floor names the limit", func(t *testing.T) {
		assert.PanicsWithValue(t,
			"prefab: invalid server options: server.maxHeaderBytes (WithMaxHeaderBytes) must be at least 4096 bytes, got: 1024",
			func() { New(WithMaxHeaderBytes(1024)) })
		assert.NotPanics(t, func() { New(WithMaxHeaderBytes(4096)) })
	})

	t.Run("the first problem reported is always the same", func(t *testing.T) {
		for range 20 {
			assert.PanicsWithValue(t,
				"prefab: invalid server options: server.readHeaderTimeout (WithReadHeaderTimeout) must not be negative, got: -1s",
				func() {
					New(WithIdleTimeout(-1), WithWriteTimeout(-1), WithReadTimeout(-1), WithReadHeaderTimeout(-time.Second), WithMaxHeaderBytes(0))
				})
		}
	})
}

func TestTLSMinVersionOption(t *testing.T) {
	certFile, keyFile := writeTestCert(t)
	withTLS := WithTLS(certFile, keyFile)

	t.Run("unsupported versions are rejected when TLS is on", func(t *testing.T) {
		for name, v := range map[string]uint16{
			"TLS 1.1": tls.VersionTLS11, "TLS 1.0": tls.VersionTLS10, "SSL 3": 0x0300, "future": 0x0305,
		} {
			assert.PanicsWithValue(t,
				fmt.Sprintf("prefab: invalid server options: server.tls.minVersion (WithTLSMinVersion) must be "+
					"tls.VersionTLS12 or tls.VersionTLS13, got: %#x", v),
				func() { New(withTLS, WithTLSMinVersion(v)) }, name)
			// Option order must not matter.
			assert.Panics(t, func() { New(WithTLSMinVersion(v), withTLS) }, name)
		}
	})

	t.Run("not checked when TLS is off", func(t *testing.T) {
		for _, v := range []uint16{tls.VersionTLS11, tls.VersionTLS10, 0x0300, 0x0305} {
			assert.NotPanics(t, func() { New(WithTLSMinVersion(v)) }, "%#x", v)
		}
		useTestConfig(t, map[string]any{"server.tls.minVersion": "1.1"})
		assert.Empty(t, ValidateConfig())
		assert.NotPanics(t, func() { New() })
	})

	t.Run("zero means default", func(t *testing.T) {
		assert.Equal(t, uint16(tls.VersionTLS13), New(WithTLSMinVersion(0)).tlsMinVersion)
		assert.Equal(t, uint16(tls.VersionTLS13), New(withTLS).tlsMinVersion)
		assert.Equal(t, uint16(tls.VersionTLS13), New(withTLS, WithTLSMinVersion(0)).tlsMinVersion)
		assert.Equal(t, uint16(tls.VersionTLS12), New(withTLS, WithTLSMinVersion(tls.VersionTLS12), WithTLSMinVersion(0)).tlsMinVersion)

		// The default includes the configured value.
		useTestConfig(t, map[string]any{"server.tls.minVersion": "1.2"})
		assert.Equal(t, uint16(tls.VersionTLS12), New(withTLS, WithTLSMinVersion(0)).tlsMinVersion)
		// And an option wins over it.
		assert.Equal(t, uint16(tls.VersionTLS13), New(withTLS, WithTLSMinVersion(tls.VersionTLS13)).tlsMinVersion)
	})

	t.Run("accepting TLS 1.2 is warned about at startup", func(t *testing.T) {
		warned := func(opts ...ServerOption) bool {
			logger := newRecLogger()
			New(append([]ServerOption{WithLogger(logger)}, opts...)...)
			return logger.any(func(e recEntry) bool { return strings.Contains(e.msg, "TLS 1.2 is accepted") })
		}
		assert.True(t, warned(withTLS, WithTLSMinVersion(tls.VersionTLS12)))
		assert.True(t, warned(WithTLSMinVersion(tls.VersionTLS12), withTLS))
		assert.False(t, warned(withTLS))
		assert.False(t, warned(withTLS, WithTLSMinVersion(tls.VersionTLS13)))
		// Not when the server does not terminate TLS: the setting is unused.
		assert.False(t, warned(WithTLSMinVersion(tls.VersionTLS12)))

		useTestConfig(t, map[string]any{"server.tls.minVersion": "1.2"})
		assert.True(t, warned(withTLS))
		assert.False(t, warned(withTLS, WithTLSMinVersion(tls.VersionTLS13)))
	})

	t.Run("bad config value with TLS turned on by an option", func(t *testing.T) {
		useTestConfig(t, map[string]any{"server.tls.minVersion": "TLSv1.3"})
		// ValidateConfig cannot know that an option will enable TLS...
		assert.Empty(t, ValidateConfig())
		// ...so New reports it, rather than silently falling back to the default.
		var msg any
		func() {
			defer func() { msg = recover() }()
			New(withTLS)
		}()
		require.NotNil(t, msg, "New must panic")
		assert.Contains(t, msg, "server.tls.minVersion")
		assert.Contains(t, msg, "TLSv1.3")

		// A valid option replaces the bad config value; zero does not.
		assert.Equal(t, uint16(tls.VersionTLS12), New(withTLS, WithTLSMinVersion(tls.VersionTLS12)).tlsMinVersion)
		assert.Panics(t, func() { New(withTLS, WithTLSMinVersion(0)) })

		// With TLS off the bad value is ignored, and what is left behind is
		// the default, not TLS 1.2.
		assert.Equal(t, uint16(tls.VersionTLS13), New().tlsMinVersion)
	})

	t.Run("bad config value with TLS turned on by config", func(t *testing.T) {
		for _, v := range []any{"1.1", "TLSv1.3", 13, "VersionTLS13", 1.4} {
			useTestConfig(t, map[string]any{
				"server.tls.certFile": certFile, "server.tls.keyFile": keyFile, "server.tls.minVersion": v,
			})
			errs := ValidateConfig()
			require.Len(t, errs, 1, "%v", v)
			assert.Equal(t, "server.tls.minVersion", errs[0].Key)
			assert.Panics(t, func() { New() })
		}
	})
}

func TestHTTPServerLimits_Config(t *testing.T) {
	t.Run("values are read from config", func(t *testing.T) {
		useTestConfig(t, map[string]any{
			"server.host":              "127.0.0.1",
			"server.port":              8000,
			"server.readHeaderTimeout": "3s",
			"server.readTimeout":       "4s",
			"server.writeTimeout":      "5s",
			"server.idleTimeout":       "6s",
			"server.maxHeaderBytes":    "8192", // As an environment variable would supply it.
			"server.tls.minVersion":    "1.2",
		})
		require.Empty(t, ValidateConfig())
		s := New()
		hs := s.newHTTPServer(t.Context(), "127.0.0.1:0")
		assert.Equal(t, 3*time.Second, hs.ReadHeaderTimeout)
		assert.Equal(t, 4*time.Second, hs.ReadTimeout)
		assert.Equal(t, 5*time.Second, hs.WriteTimeout)
		assert.Equal(t, 6*time.Second, hs.IdleTimeout)
		assert.Equal(t, 8192, hs.MaxHeaderBytes)
		assert.Equal(t, uint16(tls.VersionTLS12), s.tlsMinVersion)
	})

	bad := []struct {
		key   string
		value any
	}{
		{"server.readHeaderTimeout", "-1s"},
		{"server.readTimeout", "soon"},
		{"server.writeTimeout", 30}, // A bare number would be nanoseconds.
		{"server.idleTimeout", "120"},
		{"server.idleTimeout", "1d"},
		{"server.maxHeaderBytes", 0},
		{"server.maxHeaderBytes", -1},
		{"server.maxHeaderBytes", 4095},
		{"server.maxHeaderBytes", "1MB"},
		{"server.maxHeaderBytes", "1e6"},
		{"server.maxHeaderBytes", 1.5},
	}
	for _, tt := range bad {
		t.Run(fmt.Sprintf("%s=%v is rejected", tt.key, tt.value), func(t *testing.T) {
			useTestConfig(t, map[string]any{tt.key: tt.value})
			errs := ValidateConfig()
			require.Len(t, errs, 1)
			assert.Equal(t, tt.key, errs[0].Key)
			assert.Panics(t, func() { New() })
		})
	}

	t.Run("maxHeaderBytes messages say what is expected", func(t *testing.T) {
		useTestConfig(t, map[string]any{"server.maxHeaderBytes": "1MB"})
		errs := ValidateConfig()
		require.Len(t, errs, 1)
		assert.Equal(t, `must be a size in bytes written as a whole number without a unit, such as 1048576, got: "1MB"`, errs[0].Message)

		useTestConfig(t, map[string]any{"server.maxHeaderBytes": 1024})
		errs = ValidateConfig()
		require.Len(t, errs, 1)
		assert.Equal(t, "must be at least 4096 bytes, got: 1024", errs[0].Message)
	})

	t.Run("errors are reported in a fixed order", func(t *testing.T) {
		useYAMLConfig(t, `
server:
  idleTimeout: 30
  readTimeout: abc
  maxHeaderBytes: 1MB
  readHeaderTimeout: -5s
  security: {corsMaxAge: 5, hstsExpiration: 1y, xFramesOptions: DENY, xFrameOptions: NONE}
`)
		want := []string{
			"server.readHeaderTimeout", "server.readTimeout", "server.idleTimeout", "server.maxHeaderBytes",
			"server.security.hstsExpiration", "server.security.corsMaxAge", "server.security.xFrameOptions",
		}
		first := FormatValidationErrors(ValidateConfig())
		for range 20 {
			errs := ValidateConfig()
			var keys []string
			for _, e := range errs {
				keys = append(keys, e.Key)
			}
			require.Equal(t, want, keys)
			require.Equal(t, first, FormatValidationErrors(errs))
		}
	})

	t.Run("limits do not depend on registry defaults being loaded", func(t *testing.T) {
		useTestConfig(t, map[string]any{"server.host": "127.0.0.1", "server.port": 8000})
		hs := New().newHTTPServer(t.Context(), "127.0.0.1:0")
		assert.Equal(t, 10*time.Second, hs.ReadHeaderTimeout)
		assert.Equal(t, 120*time.Second, hs.IdleTimeout)
		assert.Equal(t, 1<<20, hs.MaxHeaderBytes)
	})

	t.Run("zero disables a timeout", func(t *testing.T) {
		useTestConfig(t, map[string]any{"server.readHeaderTimeout": 0, "server.idleTimeout": "0", "server.maxHeaderBytes": 4096})
		assert.Empty(t, ValidateConfig())
		s := New()
		assert.Equal(t, time.Duration(0), s.readHeaderTimeout)
		assert.Equal(t, time.Duration(0), s.idleTimeout)
	})
}

func TestParseTLSMinVersion(t *testing.T) {
	for in, want := range map[string]uint16{
		"1.2": tls.VersionTLS12, " 1.2 ": tls.VersionTLS12, "TLS1.2": tls.VersionTLS12,
		"1.3": tls.VersionTLS13, "tls1.3": tls.VersionTLS13,
		// Unset is the default.
		"": tls.VersionTLS13, "  ": tls.VersionTLS13,
	} {
		got, err := parseTLSMinVersion(in)
		require.NoError(t, err, in)
		assert.Equal(t, want, got, in)
	}
	for _, in := range []string{"1.0", "1.1", "1", "1.4", "ssl3", "TLS", "1.2.0", "13", "0x0304"} {
		_, err := parseTLSMinVersion(in)
		require.Error(t, err, in)
	}
}

// The minimum version knob must not narrow anything else: CurvePreferences
// and CipherSuites stay nil so Go's defaults (including the hybrid
// post-quantum key exchange on TLS 1.3) apply.
func TestTLSConfigWithMinVersion(t *testing.T) {
	for in, want := range map[uint16]uint16{
		tls.VersionTLS12: tls.VersionTLS12,
		tls.VersionTLS13: tls.VersionTLS13,
		// TLS 1.2 takes exactly that value; nothing else lowers the floor.
		0:                tls.VersionTLS13,
		tls.VersionTLS10: tls.VersionTLS13,
		tls.VersionTLS11: tls.VersionTLS13,
		0x0300:           tls.VersionTLS13,
		0x0305:           tls.VersionTLS13,
	} {
		cfg := tlsConfigWithMinVersion(in)
		assert.Equal(t, want, cfg.MinVersion)
		assert.Equal(t, uint16(tls.VersionTLS13), cfg.MaxVersion)
		assert.Nil(t, cfg.CurvePreferences)
		assert.Nil(t, cfg.CipherSuites)
		assert.Equal(t, []string{"h2"}, cfg.NextProtos)
	}
}

// writeTestCert writes a self-signed certificate for 127.0.0.1 and returns the
// cert and key file paths.
func writeTestCert(t *testing.T) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "prefab test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	keyDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)

	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	require.NoError(t, os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
	require.NoError(t, os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600))
	return certFile, keyFile
}

func tlsTestClient(t *testing.T, certFile string, minVersion, maxVersion uint16) *http.Client {
	t.Helper()
	pemBytes, err := os.ReadFile(certFile)
	require.NoError(t, err)
	pool := x509.NewCertPool()
	require.True(t, pool.AppendCertsFromPEM(pemBytes))
	tr := &http.Transport{
		TLSClientConfig:   &tls.Config{RootCAs: pool, MinVersion: minVersion, MaxVersion: maxVersion},
		ForceAttemptHTTP2: true,
	}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 5 * time.Second}
}

func getOK(t *testing.T, c *http.Client, url string) *http.Response {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	require.NoError(t, err)
	resp, err := c.Do(req)
	require.NoError(t, err)
	_, _ = io.Copy(io.Discard, resp.Body)
	require.NoError(t, resp.Body.Close())
	require.Equal(t, http.StatusOK, resp.StatusCode)
	return resp
}

// End to end over TLS: the Gateway (which dials the server over TLS itself)
// works, HSTS is on by default, and the minimum version is enforced.
func TestServer_TLS(t *testing.T) {
	certFile, keyFile := writeTestCert(t)

	t.Run("default minimum is TLS 1.3 and HSTS defaults on", func(t *testing.T) {
		// Zero-value headers, so that the repository's prefab.yaml (which turns
		// HSTS off) does not decide the outcome.
		e := startGWTestServer(t, WithTLS(certFile, keyFile), WithSecurityHeaders(&SecurityHeaders{}))
		base := "https://" + e.addr

		resp := getOK(t, tlsTestClient(t, certFile, 0, 0), base+"/api/gwtest/auto")
		assert.Equal(t, uint16(tls.VersionTLS13), resp.TLS.Version)
		if g := os.Getenv("GODEBUG"); !strings.Contains(g, "tlsmlkem=0") && !strings.Contains(g, "fips140=only") {
			assert.Equal(t, tls.X25519MLKEM768, resp.TLS.CurveID, "hybrid key exchange on TLS 1.3")
		}
		// One year, and no includeSubDomains unless the application opts in.
		assert.Equal(t, "max-age=31536000", resp.Header.Get("Strict-Transport-Security"))
		assert.Equal(t, "SAMEORIGIN", resp.Header.Get("X-Frame-Options"))
		assert.Equal(t, "nosniff", resp.Header.Get("X-Content-Type-Options"))
		assert.Empty(t, resp.Header.Get("Content-Security-Policy"))

		// A TLS 1.2-only client is refused during the handshake, with the
		// protocol_version alert. The same for anything older.
		for _, v := range []uint16{tls.VersionTLS12, tls.VersionTLS11, tls.VersionTLS10} {
			c := tlsTestClient(t, certFile, v, v)
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, base+"/api/gwtest/auto", nil)
			require.NoError(t, err)
			_, err = c.Do(req)
			require.Error(t, err, "%#x", v)
			assert.Contains(t, err.Error(), "remote error: tls: protocol version not supported", "%#x", v)
		}
		// A client that can do both is not affected.
		resp = getOK(t, tlsTestClient(t, certFile, tls.VersionTLS12, 0), base+"/api/gwtest/auto")
		assert.Equal(t, uint16(tls.VersionTLS13), resp.TLS.Version)
	})

	// The opt-out, by option and by config, and the explicit default.
	for name, tc := range map[string]struct {
		opt       ServerOption
		config    string
		accepts12 bool
	}{
		"WithTLSMinVersion(TLS 1.2) accepts TLS 1.2 clients": {opt: WithTLSMinVersion(tls.VersionTLS12), accepts12: true},
		`minVersion "1.2" accepts TLS 1.2 clients`:           {config: "1.2", accepts12: true},
		"WithTLSMinVersion(TLS 1.3) rejects TLS 1.2 clients": {opt: WithTLSMinVersion(tls.VersionTLS13)},
		`minVersion "1.3" rejects TLS 1.2 clients`:           {config: "1.3"},
		"an option wins over config, upwards":                {opt: WithTLSMinVersion(tls.VersionTLS13), config: "1.2"},
		"an option wins over config, downwards":              {opt: WithTLSMinVersion(tls.VersionTLS12), config: "1.3", accepts12: true},
	} {
		t.Run(name, func(t *testing.T) {
			if tc.config != "" {
				useTestConfig(t, map[string]any{"server.tls.minVersion": tc.config})
			}
			opts := []ServerOption{WithTLS(certFile, keyFile)}
			if tc.opt != nil {
				opts = append(opts, tc.opt)
			}
			e := startGWTestServer(t, opts...)
			base := "https://" + e.addr

			// TLS 1.3 clients always connect, and still get the hybrid group.
			resp := getOK(t, tlsTestClient(t, certFile, 0, 0), base+"/api/gwtest/auto")
			assert.Equal(t, uint16(tls.VersionTLS13), resp.TLS.Version)

			c := tlsTestClient(t, certFile, tls.VersionTLS12, tls.VersionTLS12)
			if tc.accepts12 {
				// Through the Gateway, whose loopback client requires TLS 1.3
				// whatever the server accepts.
				resp = getOK(t, c, base+"/api/gwtest/auto")
				assert.Equal(t, uint16(tls.VersionTLS12), resp.TLS.Version)
				assert.NotEqual(t, tls.X25519MLKEM768, resp.TLS.CurveID)
			} else {
				req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, base+"/api/gwtest/auto", nil)
				require.NoError(t, err)
				_, err = c.Do(req)
				require.Error(t, err)
				assert.Contains(t, err.Error(), "protocol version")
			}

			// TLS 1.1 never connects.
			c = tlsTestClient(t, certFile, tls.VersionTLS11, tls.VersionTLS11)
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, base+"/api/gwtest/auto", nil)
			require.NoError(t, err)
			_, err = c.Do(req)
			require.Error(t, err)
		})
	}

	t.Run("includeSubDomains is opt-in", func(t *testing.T) {
		e := startGWTestServer(t, WithTLS(certFile, keyFile), WithSecurityHeaders(&SecurityHeaders{HSTSIncludeSubdomains: true}))
		resp := getOK(t, tlsTestClient(t, certFile, 0, 0), "https://"+e.addr+"/api/gwtest/auto")
		assert.Equal(t, "max-age=31536000; includeSubDomains", resp.Header.Get("Strict-Transport-Security"))
	})

	t.Run("HSTS can be disabled", func(t *testing.T) {
		e := startGWTestServer(t, WithTLS(certFile, keyFile),
			WithSecurityHeaders(&SecurityHeaders{HSTSExpiration: HSTSDisabled, XFramesOptions: XFramesOptionsNone}))
		resp := getOK(t, tlsTestClient(t, certFile, 0, 0), "https://"+e.addr+"/api/gwtest/auto")
		assert.Empty(t, resp.Header.Values("Strict-Transport-Security"))
		assert.Empty(t, resp.Header.Values("X-Frame-Options"))
	})
}

func TestServer_NoHSTSWithoutTLS(t *testing.T) {
	e := startGWTestServer(t, WithSecurityHeaders(&SecurityHeaders{}))
	r := e.do(http.MethodGet, "/api/gwtest/auto", nil)
	require.Equal(t, http.StatusOK, r.status)
	assert.Empty(t, r.header.Values("Strict-Transport-Security"))
	assert.Equal(t, "SAMEORIGIN", r.header.Get("X-Frame-Options"))
}

// The end-to-end timeout tests below show that the limits are wired into the
// running server. The values themselves are guarded by the field assertions in
// TestHTTPServerLimits_*, which do not depend on timing. To stay reliable on a
// loaded machine the tests only assert that the server closed the connection
// (a read returning EOF rather than the generous client-side deadline firing),
// never how quickly.
const e2eReadDeadline = 30 * time.Second

func TestServer_ReadHeaderTimeoutClosesSlowClients(t *testing.T) {
	e := startGWTestServer(t, WithReadHeaderTimeout(300*time.Millisecond))
	assert.Equal(t, 300*time.Millisecond, e.server.newHTTPServer(t.Context(), "").ReadHeaderTimeout)

	var d net.Dialer
	conn, err := d.DialContext(t.Context(), "tcp", e.addr)
	require.NoError(t, err)
	defer conn.Close()

	// Send an incomplete request and then stall.
	_, err = io.WriteString(conn, "GET /api/gwtest/auto HTTP/1.1\r\nHost: x\r\n")
	require.NoError(t, err)

	require.NoError(t, conn.SetReadDeadline(time.Now().Add(e2eReadDeadline)))
	_, err = io.ReadAll(conn) // Returns nil when the server closes the connection.
	require.NoError(t, err, "server did not close the stalled connection")
}

func TestServer_IdleTimeoutClosesIdleConnections(t *testing.T) {
	e := startGWTestServer(t, WithIdleTimeout(300*time.Millisecond))
	assert.Equal(t, 300*time.Millisecond, e.server.newHTTPServer(t.Context(), "").IdleTimeout)

	var d net.Dialer
	conn, err := d.DialContext(t.Context(), "tcp", e.addr)
	require.NoError(t, err)
	defer conn.Close()

	_, err = io.WriteString(conn, "GET /api/gwtest/auto HTTP/1.1\r\nHost: x\r\n\r\n")
	require.NoError(t, err)
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	require.NoError(t, err)
	_, _ = io.Copy(io.Discard, resp.Body)
	require.NoError(t, resp.Body.Close())
	require.Equal(t, http.StatusOK, resp.StatusCode)

	// The keep-alive connection is now idle; the server closes it.
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(e2eReadDeadline)))
	_, err = br.ReadByte()
	require.ErrorIs(t, err, io.EOF)
}

// The Gateway reaches the gRPC server over a loopback HTTP/2 connection to the
// same http.Server, so the idle timeout closes that connection too. It must
// reconnect transparently.
func TestServer_GatewayConnectionSurvivesIdleTimeout(t *testing.T) {
	e := startGWTestServer(t, WithIdleTimeout(50*time.Millisecond))
	for i := range 6 {
		r := e.do(http.MethodGet, "/api/gwtest/auto", nil)
		require.Equal(t, http.StatusOK, r.status, "request %d: %s", i, r.body)
		time.Sleep(250 * time.Millisecond)
	}
}

func TestServer_MaxHeaderBytes(t *testing.T) {
	// The smallest accepted limit still leaves room for the gateway's own
	// loopback request.
	e := startGWTestServer(t, WithMaxHeaderBytes(4096))
	require.Equal(t, http.StatusOK, e.do(http.MethodGet, "/api/gwtest/auto", nil).status)
	r := e.do(http.MethodGet, "/api/gwtest/auto", h("X-Padding", strings.Repeat("a", 64<<10)))
	assert.Equal(t, http.StatusRequestHeaderFieldsTooLarge, r.status)
}

// Short header and idle timeouts must not cut off a long-lived response such
// as an SSE stream: there is no write timeout unless one is configured.
func TestServer_LongResponsesSurviveDefaultLimits(t *testing.T) {
	stream := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		for i := range 5 {
			fmt.Fprintf(w, "data: %d\n\n", i)
			w.(http.Flusher).Flush()
			time.Sleep(300 * time.Millisecond)
		}
	}
	// The stream takes at least 1.5s: several times longer than the header and
	// idle limits it must outlive, and than the write timeout that must cut it.

	t.Run("no write timeout", func(t *testing.T) {
		e := startGWTestServer(t,
			WithReadHeaderTimeout(250*time.Millisecond),
			WithIdleTimeout(100*time.Millisecond),
			WithHTTPHandlerFunc("/stream", stream),
		)
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, e.base+"/stream", nil)
		require.NoError(t, err)
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		assert.Equal(t, 5, strings.Count(string(body), "data: "))
	})

	t.Run("a write timeout cuts the stream off", func(t *testing.T) {
		e := startGWTestServer(t,
			WithWriteTimeout(500*time.Millisecond),
			WithHTTPHandlerFunc("/stream", stream),
		)
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, e.base+"/stream", nil)
		require.NoError(t, err)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return // The connection was cut before any response arrived.
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		assert.Less(t, strings.Count(string(body), "data: "), 5, "documented caveat: WriteTimeout is a hard deadline")
	})
}
