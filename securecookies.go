package prefab

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/dpup/prefab/internal/config"
	"github.com/dpup/prefab/logging"
	"github.com/dpup/prefab/serverutil"
)

const secureCookiesKey = "server.security.secureCookies"

func init() {
	config.RegisterConfigKeys(ConfigKeyInfo{
		Key: secureCookiesKey,
		Description: "Whether cookies are issued with the Secure attribute and the __Host- name prefix. " +
			"Unset: decided from `address` and TLS. Set true behind a TLS-terminating proxy, false only for plain-http deployments",
		Type: "bool",
	})
}

// WithSecureCookies overrides how prefab decides whether the cookies it issues
// (identity, CSRF and login-flow cookies) carry the Secure attribute.
//
// Without it, cookies are Secure when `address` is an https URL or the server
// terminates TLS itself (WithTLS), and not Secure when `address` is an http URL
// for a loopback host such as http://localhost:8000. For any other address
// prefab cannot tell a TLS-terminating proxy from a plain-http deployment, so
// it fails closed: cookies are Secure, and a warning at startup says so.
//
// Pass true when TLS is terminated by a proxy and `address` is not an https
// URL. Pass false only for a deployment that browsers really reach over plain
// http (browsers do not store Secure cookies there, so nobody could sign in).
//
// Secure cookies are also renamed with the "__Host-" prefix; see
// serverutil.CookieName.
//
// Config key: `server.security.secureCookies`.
func WithSecureCookies(secure bool) ServerOption {
	return func(b *builder) {
		b.secureCookies = &secure
	}
}

// CSRFCookieName returns the name of the cookie that holds the CSRF token for
// the request in ctx: "__Host-pf-ct" when cookies are Secure, "pf-ct" for
// plain-http local development. Clients normally do not need it: the token is
// returned by `/api/meta/config`.
func CSRFCookieName(ctx context.Context) string {
	return serverutil.CookieName(ctx, csrfCookie)
}

// resolveCookieMode decides how cookie security is determined for every
// request served by this server, and logs a warning when the outcome is one
// the operator should look at. ctx must carry a logger.
//
// The only configuration it refuses is a value that is not a bool: nothing
// about cookies stops a server from starting otherwise, because many servers
// never issue one.
func (b *builder) resolveCookieMode(ctx context.Context) serverutil.CookieMode {
	explicit := b.secureCookies
	// A key that is set but empty (PF__SERVER__SECURITY__SECURE_COOKIES= in a
	// compose file or a Helm chart with no value) counts as unset.
	if raw := strings.TrimSpace(Config.String(secureCookiesKey)); explicit == nil && raw != "" {
		v, err := strconv.ParseBool(raw)
		if err != nil {
			panic(fmt.Sprintf("prefab: %s must be true or false, got %q", secureCookiesKey, raw))
		}
		explicit = &v
	}
	address := Config.String("address")
	mode, guessed := cookieModeFor(address, explicit, b.isSecure())
	switch {
	case guessed:
		logging.Warnw(ctx, "⚠️  Cannot tell whether this server is reached over https: `address` is neither an https URL "+
			"nor an http URL for localhost, and the server is not terminating TLS. Cookies will be issued with the Secure "+
			"attribute and the "+serverutil.HostCookiePrefix+" name prefix, which browsers do not store over plain http. "+
			"If TLS is terminated by a proxy, set `address` to the public https URL or set "+secureCookiesKey+": true "+
			"(prefab.WithSecureCookies(true)) to confirm. If the service really is served over plain http, set "+
			secureCookiesKey+": false (prefab.WithSecureCookies(false)), or nobody will be able to sign in.",
			"address", address)
	case mode == serverutil.CookieModeInsecure:
		logging.Warn(ctx, "⚠️  "+secureCookiesKey+" is false: cookies are issued without the Secure attribute and without "+
			"the "+serverutil.HostCookiePrefix+" name prefix, so session cookies travel over plain http. Do not use this in production.")
	}
	return mode
}

// cookieModeFor is the decision behind resolveCookieMode. explicit is the
// operator's override, if any; tlsTerminating says whether this server serves
// TLS itself. guessed reports that nothing in the configuration settled the
// question and the safe answer was chosen.
//
// The rule is built so that non-Secure cookies need either a loopback address
// or an explicit opt-out:
//
//   - an explicit setting always wins;
//   - an https address, or a server that terminates TLS, means Secure;
//   - an http address for a loopback host means local development: cookies are
//     not Secure, except on requests a proxy marks as HTTPS (CookieModeAuto);
//   - anything else is either a production deployment behind a TLS-terminating
//     proxy with a wrong `address`, where "not Secure" would leak session
//     cookies, or a real plain-http deployment, where "Secure" makes browsers
//     drop every cookie. The first mistake is silent and the second is loud, so
//     the answer is Secure, with a warning.
func cookieModeFor(address string, explicit *bool, tlsTerminating bool) (mode serverutil.CookieMode, guessed bool) {
	switch {
	case explicit != nil && *explicit:
		return serverutil.CookieModeSecure, false
	case explicit != nil:
		return serverutil.CookieModeInsecure, false
	case serverutil.IsHTTPSAddress(address) || tlsTerminating:
		return serverutil.CookieModeSecure, false
	case serverutil.IsLoopbackHTTPAddress(address):
		return serverutil.CookieModeAuto, false
	default:
		return serverutil.CookieModeSecure, true
	}
}

// cookieModeInjector returns the request config injector that makes the
// resolved cookie mode available to serverutil.SecureCookies.
func cookieModeInjector(mode serverutil.CookieMode) ConfigInjector {
	return serverutil.CookieModeInjector(mode)
}

// noStorePrefixes are the gateway path prefixes under which every response is
// forced to be uncacheable, including the ones produced before a handler runs:
// a CSRF rejection, a request body that does not parse, a 404 or a 501. The
// paths of the auth and meta services are fixed by the HTTP annotations in
// their .proto files (there is no configurable gateway prefix), so they are
// named here; cookies_http_test.go in plugins/auth checks every route.
var noStorePrefixes = []string{"/api/auth/", "/api/meta/"}

func isNoStorePath(path string) bool {
	for _, prefix := range noStorePrefixes {
		if strings.HasPrefix(path+"/", prefix) {
			return true
		}
	}
	return false
}

// noStoreResponses wraps the gateway so that:
//
//   - every response under noStorePrefixes is uncacheable, whatever produced it;
//   - any other response which sets a cookie is uncacheable too, whether or not
//     the handler remembered to say so;
//   - a no-store directive is sent exactly once.
//
// Responses that set cookies or describe the signed-in user are specific to
// one user; a shared cache that stored one would hand the cookie, and usually
// the body, to somebody else.
//
// Like conditionalResponse it is applied only to the Gateway mux, whose
// responses are unary, so it does not forward Flush/Hijack.
func noStoreResponses(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		force := isNoStorePath(r.URL.Path)
		if force {
			// Set now as well, for a handler that returns without writing.
			serverutil.SetNoStore(w)
		}
		next.ServeHTTP(&noStoreWriter{ResponseWriter: w, force: force}, r)
	})
}

type noStoreWriter struct {
	http.ResponseWriter
	force       bool
	wroteHeader bool
}

func (w *noStoreWriter) WriteHeader(code int) {
	w.apply()
	w.ResponseWriter.WriteHeader(code)
}

func (w *noStoreWriter) Write(b []byte) (int, error) {
	w.apply()
	return w.ResponseWriter.Write(b)
}

func (w *noStoreWriter) apply() {
	if w.wroteHeader {
		return
	}
	w.wroteHeader = true
	h := w.Header()
	noStore := w.force || len(h.Values("Set-Cookie")) > 0
	for _, v := range h.Values("Cache-Control") {
		if strings.Contains(strings.ToLower(v), "no-store") {
			noStore = true
		}
	}
	if noStore {
		serverutil.SetNoStore(w)
	}
}
