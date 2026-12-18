package prefab

import (
	"fmt"
	"net/http"
	"net/textproto"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dpup/prefab/errors"
	"github.com/dpup/prefab/logging"
	"google.golang.org/grpc/codes"
)

// XFramesOptions is the value of the X-Frame-Options response header.
type XFramesOptions string

const (
	// XFramesOptionsDefault (the zero value) applies prefab's default,
	// SAMEORIGIN: pages may only be framed by pages on the same origin.
	XFramesOptionsDefault XFramesOptions = ""
	// XFramesOptionsNone sends no X-Frame-Options header, for applications
	// that are meant to be embedded by other sites. Prefer a
	// Content-Security-Policy with frame-ancestors to name the allowed sites.
	XFramesOptionsNone XFramesOptions = "NONE"
	// XFramesOptionsDeny forbids all framing.
	XFramesOptionsDeny XFramesOptions = "DENY"
	// XFramesOptionsSameOrigin allows framing by the same origin only.
	XFramesOptionsSameOrigin XFramesOptions = "SAMEORIGIN"
)

const (
	// DefaultHSTSExpiration is the Strict-Transport-Security max-age sent when
	// the server terminates TLS itself and HSTSExpiration is not set.
	DefaultHSTSExpiration = time.Hour * 24 * 365

	// HSTSDisabled, used as HSTSExpiration, turns Strict-Transport-Security
	// off even when the server terminates TLS.
	HSTSDisabled time.Duration = -1
)

// HSTS preload lists require a max-age of at least one year.
const minHSTSPreloadExpiration = time.Hour * 24 * 365

var (
	// HSTS requires a minimum expiration of 1 year for preload.
	ErrBadHSTSExpiration = errors.NewC("prefab: HSTS preload requires expiration of at least 1 year", codes.FailedPrecondition)

	// ErrHSTSPreloadSubdomains is returned when HSTSPreload is set without
	// HSTSIncludeSubdomains. The preload list only accepts policies that cover
	// subdomains, and prefab does not turn that on implicitly.
	ErrHSTSPreloadSubdomains = errors.NewC("prefab: HSTS preload requires HSTSIncludeSubdomains "+
		"(server.security.hstsIncludeSubdomains: true)", codes.FailedPrecondition)

	// ErrHSTSExpirationTooShort is returned for a positive HSTSExpiration under
	// one second. The header carries whole seconds, so it would be sent as
	// `max-age=0`, which removes the policy from browsers that have it.
	ErrHSTSExpirationTooShort = errors.NewC("prefab: HSTS expiration must be at least 1s; use 0 "+
		"(config) or HSTSDisabled (code) to turn HSTS off", codes.FailedPrecondition)

	// ErrBadXFrameOptions is returned for an X-Frame-Options value other than
	// DENY, SAMEORIGIN or NONE.
	ErrBadXFrameOptions = errors.NewC("prefab: X-Frame-Options must be DENY, SAMEORIGIN or NONE (server.security.xFrameOptions)", codes.FailedPrecondition)

	// ErrCORSWildcardCredentials is returned when the wildcard origin "*" is
	// combined with credentialed CORS. The Fetch spec forbids the pairing
	// (browsers reject "*" alongside Access-Control-Allow-Credentials: true), so
	// prefab refuses it at startup rather than shipping a policy that is either
	// unusable or — if an implementation "fixed" it by reflecting the origin
	// instead — a credential-leaking hole.
	ErrCORSWildcardCredentials = errors.NewC(`prefab: CORS wildcard origin "*" cannot be combined with CORSAllowCredentials`, codes.FailedPrecondition)
)

// SecurityHeaders contains the security headers that should be set on HTTP
// responses. They are applied to Gateway responses and to every handler
// registered with the server (static files, WithHTTPHandler, ...).
//
// Always sent: `X-Content-Type-Options: nosniff` and
// `Referrer-Policy: strict-origin-when-cross-origin`.
type SecurityHeaders struct {
	// X-Frame-Options controls whether the browser should allow the page to be
	// rendered in a frame or iframe. The zero value sends SAMEORIGIN; use
	// XFramesOptionsNone to send no header.
	XFramesOptions XFramesOptions

	// Strict-Transport-Security (HSTS) tells the browser to always use HTTPS
	// when connecting to the site.
	//
	// When HSTSExpiration is zero and the server terminates TLS itself (WithTLS
	// or server.tls.*), prefab sends `max-age=31536000` (DefaultHSTSExpiration).
	// Set HSTSExpiration to choose the max-age yourself, or to HSTSDisabled to
	// send no header. A server that runs behind a TLS-terminating proxy gets no
	// default; set HSTSExpiration there. The max-age is sent in whole seconds,
	// so a positive value under one second is rejected by Validate (it would be
	// sent as `max-age=0`, which tells browsers to forget the policy).
	//
	// HSTSIncludeSubdomains is always opt-in, including for the default: it
	// forces HTTPS on every subdomain of the host, which the server cannot know
	// to be safe. HSTSPreload requires HSTSIncludeSubdomains and an expiration
	// of at least one year (the preload list's own rules).
	HSTSExpiration        time.Duration
	HSTSIncludeSubdomains bool
	HSTSPreload           bool

	// Content-Security-Policy header value. Not sent when empty: a useful policy
	// depends on the application. A JSON-only API can use
	// "default-src 'none'; frame-ancestors 'none'".
	ContentSecurityPolicy string

	// Cross-Origin-Opener-Policy header value, e.g. "same-origin". Not sent
	// when empty. "same-origin" breaks OAuth and payment popups that rely on
	// window.opener.
	CrossOriginOpenerPolicy string

	// Cross-Origin-Resource-Policy header value, e.g. "same-origin" or
	// "same-site". Not sent when empty. "same-origin" stops other sites from
	// embedding the server's images, scripts and other resources.
	CrossOriginResourcePolicy string

	// Permissions-Policy header value, e.g.
	// "camera=(), microphone=(), geolocation=()". Not sent when empty.
	PermissionsPolicy string

	// Access-Control headers define which origins are allowed to access the
	// resource and what methods are allowed. Origins are matched exactly, with
	// one special value: a single "*" entry opts into wildcard CORS, emitting a
	// literal Access-Control-Allow-Origin: * for every request. That is distinct
	// from — and safer than — reflecting the caller's Origin: "*" cannot be
	// paired with credentials (see ErrCORSWildcardCredentials), so it can never
	// silently become a credentialed cross-origin hole.
	// TODO: Should this allow for prefix/suffix patterns too, not just "*"?
	CORSOrigins          []string
	CORSAllowMethods     []string
	CORSAllowHeaders     []string
	CORSExposeHeaders    []string
	CORSAllowCredentials bool
	CORSMaxAge           time.Duration

	// Precomputed fields.
	staticHeaders    map[string]string
	preflightHeaders map[string]string
	allowedOrigins   map[string]bool
	corsWildcard     bool // CORSOrigins contains "*": emit a literal ACAO: *.

	// Set by the server builder.
	terminatesTLS bool       // The server itself serves TLS: HSTS defaults on.
	mu            sync.Mutex // Protects precomputed fields.
}

// Validate reports configuration that prefab refuses to serve, such as a
// wildcard CORS origin combined with credentials (ErrCORSWildcardCredentials),
// HSTS preload with a short expiration (ErrBadHSTSExpiration) or without
// includeSubDomains (ErrHSTSPreloadSubdomains). prefab.New calls it and panics
// on error, so that a bad policy stops the server from starting instead of
// failing every request. Checks run in a fixed order, so the same
// configuration always reports the same error.
func (s *SecurityHeaders) Validate() error {
	if s == nil {
		return nil
	}
	switch s.xFrameOptions() {
	case XFramesOptionsDefault, XFramesOptionsNone, XFramesOptionsDeny, XFramesOptionsSameOrigin:
	default:
		return errors.Mark(ErrBadXFrameOptions, 0)
	}
	if s.HSTSExpiration > 0 && s.HSTSExpiration < time.Second {
		return errors.Mark(ErrHSTSExpirationTooShort, 0)
	}
	if s.HSTSPreload && !s.HSTSIncludeSubdomains {
		return errors.Mark(ErrHSTSPreloadSubdomains, 0)
	}
	if s.HSTSPreload && s.HSTSExpiration > 0 && s.HSTSExpiration < minHSTSPreloadExpiration {
		return errors.Mark(ErrBadHSTSExpiration, 0)
	}
	if s.CORSMaxAge < 0 || (s.CORSMaxAge > 0 && s.CORSMaxAge < time.Second) {
		return errors.Codef(codes.FailedPrecondition,
			"prefab: CORS max age (server.security.corsMaxAge) must be 0 or at least 1s, got: %s", s.CORSMaxAge)
	}
	optional := s.optionalHeaders()
	for _, name := range optionalHeaderNames {
		if strings.ContainsFunc(optional[name], func(r rune) bool { return r < 0x20 || r == 0x7f }) {
			return errors.Codef(codes.FailedPrecondition, "prefab: %s header value contains control characters", name)
		}
	}
	for _, origin := range s.CORSOrigins {
		if origin == "*" && s.CORSAllowCredentials {
			return errors.Mark(ErrCORSWildcardCredentials, 0)
		}
	}
	return nil
}

// xFrameOptions returns the X-Frame-Options setting with surrounding
// whitespace removed and in upper case, so that " deny " means DENY whether it
// came from configuration or from a struct literal.
func (s *SecurityHeaders) xFrameOptions() XFramesOptions {
	return XFramesOptions(strings.ToUpper(strings.TrimSpace(string(s.XFramesOptions))))
}

// optionalHeaderNames fixes the order in which optional headers are validated.
var optionalHeaderNames = []string{
	"Content-Security-Policy",
	"Cross-Origin-Opener-Policy",
	"Cross-Origin-Resource-Policy",
	"Permissions-Policy",
}

// optionalHeaders returns the headers that are only sent when configured.
func (s *SecurityHeaders) optionalHeaders() map[string]string {
	return map[string]string{
		"Content-Security-Policy":      strings.TrimSpace(s.ContentSecurityPolicy),
		"Cross-Origin-Opener-Policy":   strings.TrimSpace(s.CrossOriginOpenerPolicy),
		"Cross-Origin-Resource-Policy": strings.TrimSpace(s.CrossOriginResourcePolicy),
		"Permissions-Policy":           strings.TrimSpace(s.PermissionsPolicy),
	}
}

// hstsMaxAge returns the effective HSTS max-age, applying the default for
// servers that terminate TLS. Zero means no header.
func (s *SecurityHeaders) hstsMaxAge() time.Duration {
	switch {
	case s.HSTSExpiration > 0:
		return s.HSTSExpiration
	case s.HSTSExpiration == 0 && s.terminatesTLS:
		return DefaultHSTSExpiration
	default:
		return 0
	}
}

// Apply the security headers to the given response.
func (s *SecurityHeaders) Apply(w http.ResponseWriter, r *http.Request) error {
	if err := s.compute(); err != nil {
		return err
	}
	for k, v := range s.staticHeaders {
		w.Header().Set(k, v)
	}

	if len(s.CORSOrigins) > 0 {
		// Wildcard emits a constant "*" for every request; otherwise the caller's
		// Origin is echoed back only when it exactly matches the allowlist.
		allowOrigin := ""
		if s.corsWildcard {
			allowOrigin = "*"
		} else if s.allowedOrigins[r.Header.Get("Origin")] {
			allowOrigin = r.Header.Get("Origin")
		}
		if allowOrigin != "" {
			w.Header().Set("Access-Control-Allow-Origin", allowOrigin)
			if r.Method == http.MethodOptions {
				for k, v := range s.preflightHeaders {
					w.Header().Set(k, v)
				}
			} else if len(s.CORSExposeHeaders) > 0 {
				w.Header().Set("Access-Control-Expose-Headers", strings.Join(s.CORSExposeHeaders, ", "))
			}
		}
	}

	return nil
}

func (s *SecurityHeaders) compute() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.normalizeHeaders(s.CORSAllowHeaders)
	s.normalizeHeaders(s.CORSExposeHeaders)

	// Detect wildcard CORS and reject the credentialed pairing. Done before the
	// staticHeaders memoization guard below so the invariant is re-checked on
	// every call — a returned error must not stop recurring just because a prior
	// call already populated staticHeaders.
	s.corsWildcard = false
	for _, origin := range s.CORSOrigins {
		if origin == "*" {
			s.corsWildcard = true
			break
		}
	}
	if s.corsWildcard && s.CORSAllowCredentials {
		return errors.Mark(ErrCORSWildcardCredentials, 0)
	}

	if s.staticHeaders == nil {
		if err := s.Validate(); err != nil {
			return err
		}

		// Built in a local and only stored on success, so that an invalid policy
		// keeps failing instead of being served half-built.
		h := make(map[string]string)
		h["X-Content-Type-Options"] = "nosniff"
		h["Referrer-Policy"] = "strict-origin-when-cross-origin"

		switch xfo := s.xFrameOptions(); xfo {
		case XFramesOptionsNone:
		case XFramesOptionsDefault:
			h["X-Frame-Options"] = string(XFramesOptionsSameOrigin)
		default:
			h["X-Frame-Options"] = string(xfo)
		}

		if hsts := s.hstsHeader(); hsts != "" {
			h["Strict-Transport-Security"] = hsts
		}

		for name, v := range s.optionalHeaders() {
			if v != "" {
				h[name] = v
			}
		}

		s.staticHeaders = h
		if len(s.CORSOrigins) > 0 {
			s.computeCORSHeaders()
		}
	}
	return nil
}

func (s *SecurityHeaders) hstsHeader() string {
	maxAge := s.hstsMaxAge()
	if maxAge <= 0 {
		return ""
	}
	// Whole seconds, rounded down. Validate rejects positive values under one
	// second, so this never produces max-age=0.
	h := fmt.Sprintf("max-age=%d", int64(maxAge/time.Second))
	if s.HSTSIncludeSubdomains {
		h += "; includeSubDomains"
	}
	if s.HSTSPreload {
		h += "; preload"
	}
	return h
}

// See https://fetch.spec.whatwg.org/#http-responses for details on
// headers required on preflight and non-preflight requests.
func (s *SecurityHeaders) computeCORSHeaders() {
	// Vary: Origin matters only for the reflected-origin path, where the response
	// depends on the request's Origin. A wildcard emits a constant "*", so Vary
	// would needlessly defeat shared-cache reuse.
	if !s.corsWildcard {
		s.staticHeaders["Vary"] = "Origin"
	}

	if s.CORSAllowCredentials {
		s.staticHeaders["Access-Control-Allow-Credentials"] = "true"
	}

	s.preflightHeaders = make(map[string]string)
	if len(s.CORSAllowMethods) > 0 {
		s.preflightHeaders["Access-Control-Allow-Methods"] = strings.Join(s.CORSAllowMethods, ", ")
	} else {
		s.preflightHeaders["Access-Control-Allow-Methods"] = "GET, POST, PUT, DELETE, PATCH"
	}
	if len(s.CORSAllowHeaders) > 0 {
		s.preflightHeaders["Access-Control-Allow-Headers"] = strings.Join(s.CORSAllowHeaders, ", ")
	}
	if s.CORSMaxAge > 0 {
		s.preflightHeaders["Access-Control-Max-Age"] = strconv.FormatInt(int64(s.CORSMaxAge/time.Second), 10)
	}

	s.allowedOrigins = map[string]bool{}
	for _, origin := range s.CORSOrigins {
		s.allowedOrigins[origin] = true
	}
}

func (s *SecurityHeaders) normalizeHeaders(h []string) {
	for i, v := range h {
		h[i] = textproto.CanonicalMIMEHeaderKey(v)
	}
}

func securityMiddleware(h http.Handler, sh *SecurityHeaders) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := sh.Apply(w, r); err != nil {
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			logging.Errorw(r.Context(), "Failed to apply security headers", "error", err)
			return
		}
		if r.Method == http.MethodOptions {
			return // Only send headers on OPTIONS requests.
		}

		h.ServeHTTP(w, r)
	})
}
