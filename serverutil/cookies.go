package serverutil

import (
	"context"
	"log"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/dpup/prefab/logging"
	"google.golang.org/grpc/metadata"
)

// HostCookiePrefix is the cookie name prefix that browsers only accept on
// cookies that are Secure, have Path=/ and have no Domain attribute. A cookie
// with this prefix can therefore only have been set by the exact host it is
// sent to, over HTTPS: a sibling subdomain or a plain-http page cannot
// overwrite ("toss") it.
const HostCookiePrefix = "__Host-"

// CookieMode says how the Secure attribute, and with it the cookie names, are
// decided for the cookies prefab issues.
type CookieMode int

const (
	// CookieModeAuto derives the answer from the server address: Secure for an
	// https address and for any http address that is not a loopback host.
	// Cookies are only issued without Secure for a loopback http address (local
	// development), and even then a request that a proxy marks as having arrived
	// over HTTPS gets Secure cookies. A request that looks proxied in any other
	// way (a Host that is not loopback, X-Forwarded-* or Forwarded headers) only
	// triggers a warning in the log: its cookies are still not Secure.
	CookieModeAuto CookieMode = iota

	// CookieModeSecure always issues Secure cookies with the __Host- prefix.
	CookieModeSecure

	// CookieModeInsecure never sets Secure. Only for deployments that are
	// deliberately served over plain http.
	CookieModeInsecure
)

type cookieModeKey struct{}

// WithCookieMode records how cookie security is decided for requests handled
// with ctx. Prefab sets this for every request from the server configuration
// (see prefab.WithSecureCookies); tests can use it to simulate a deployment.
func WithCookieMode(ctx context.Context, mode CookieMode) context.Context {
	return context.WithValue(ctx, cookieModeKey{}, mode)
}

// CookieModeInjector returns a function that records mode in a context, like
// WithCookieMode, for use on every request of one server. The once-only
// warnings SecureCookies logs in CookieModeAuto are then logged once for that
// server; with WithCookieMode alone they are logged once per process.
func CookieModeInjector(mode CookieMode) func(context.Context) context.Context {
	warned := &cookieWarnings{}
	return func(ctx context.Context) context.Context {
		return context.WithValue(WithCookieMode(ctx, mode), cookieWarningsKey{}, warned)
	}
}

type cookieWarningsKey struct{}

// cookieWarnings remembers which deployment warnings have been logged. They
// describe the deployment, not the request, so each is logged once.
type cookieWarnings struct {
	forwardedHTTPS, notLocal sync.Once
}

var processCookieWarnings = &cookieWarnings{}

func cookieWarningsFrom(ctx context.Context) *cookieWarnings {
	if w, ok := ctx.Value(cookieWarningsKey{}).(*cookieWarnings); ok {
		return w
	}
	return processCookieWarnings
}

// SecureCookies reports whether cookies issued for the request in ctx must
// carry the Secure attribute.
//
// A context that never passed through the server's request configuration is
// treated as CookieModeAuto, which fails closed: anything other than a
// loopback http address yields Secure cookies.
func SecureCookies(ctx context.Context) bool {
	mode, _ := ctx.Value(cookieModeKey{}).(CookieMode)
	switch mode {
	case CookieModeSecure:
		return true
	case CookieModeInsecure:
		return false
	case CookieModeAuto:
	}
	address := AddressFromContext(ctx)
	if !IsLoopbackHTTPAddress(address) {
		return true
	}
	md, _ := metadata.FromIncomingContext(ctx)
	if forwardedOverHTTPS(md) {
		cookieWarningsFrom(ctx).forwardedHTTPS.Do(func() {
			cookieWarning(ctx, "A request arrived with X-Forwarded-Proto: https but the server address is "+strconv.Quote(address)+". "+
				"Cookies for such requests are issued Secure with the "+HostCookiePrefix+" prefix. Set `address` to the public https URL, "+
				"or set server.security.secureCookies (prefab.WithSecureCookies) explicitly.")
		})
		return true
	}
	if why := looksProxied(md); why != "" {
		// Only a warning. Making the cookie Secure here would silently break
		// sign-in for somebody who really does reach a development server over
		// plain http by a LAN name, and every one of these signals is under the
		// client's control anyway.
		cookieWarningsFrom(ctx).notLocal.Do(func() {
			cookieWarning(ctx, "The server address is "+strconv.Quote(address)+", so cookies are issued WITHOUT the Secure attribute, "+
				"but a request does not look like local development ("+why+"). If this server is deployed behind a "+
				"TLS-terminating proxy, session cookies are being issued without Secure: set `address` to the public https URL, "+
				"or set server.security.secureCookies: true (prefab.WithSecureCookies(true)). If it is deliberately served "+
				"over plain http, set server.security.secureCookies: false to silence this warning.")
		})
	}
	return false
}

// cookieWarning logs through the request's logger when there is one, so the
// warning reaches wherever the application sends its logs.
func cookieWarning(ctx context.Context, msg string) {
	if l := logging.FromContext(ctx); l != nil {
		l.Warn(msg)
		return
	}
	log.Print("⚠️  WARNING: " + msg)
}

// CookieName returns the name under which a prefab cookie is set and read for
// the request in ctx: "__Host-"+name when cookies are Secure (see
// SecureCookies), and the plain name otherwise, because browsers reject the
// prefix on cookies that are not Secure.
//
// Cookies that use this name must be set with Path=/ and without a Domain, or
// browsers will refuse them.
func CookieName(ctx context.Context, name string) string {
	if SecureCookies(ctx) {
		return HostCookiePrefix + name
	}
	return name
}

// IsLoopbackHTTPAddress reports whether address is a plain http URL for a
// loopback host: "localhost", a name under ".localhost", or a loopback IP such
// as 127.0.0.1 or [::1]. This is the only kind of address for which prefab
// issues cookies without the Secure attribute unless told otherwise.
//
// Surrounding whitespace and one trailing dot on the host are ignored. IP
// addresses are recognized exactly as net.ParseIP does: shorthand such as
// "127.1" is not an IP address to the standard library and so is not treated
// as loopback.
func IsLoopbackHTTPAddress(address string) bool {
	u, err := url.Parse(strings.TrimSpace(address))
	if err != nil || !strings.EqualFold(u.Scheme, "http") {
		return false
	}
	return isLoopbackHostname(u.Hostname())
}

// IsLoopbackAddress reports whether address is an http or https URL for a
// loopback host, as classified for IsLoopbackHTTPAddress. Prefab uses it to
// confine development-only settings to a machine's own loopback interface.
func IsLoopbackAddress(address string) bool {
	u, err := url.Parse(strings.TrimSpace(address))
	if err != nil || (!strings.EqualFold(u.Scheme, "http") && !strings.EqualFold(u.Scheme, "https")) {
		return false
	}
	return isLoopbackHostname(u.Hostname())
}

// isLoopbackHostname classifies a host name or IP literal without a port.
func isLoopbackHostname(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// isLoopbackHostPort is isLoopbackHostname for the value of a Host header,
// which may carry a port.
func isLoopbackHostPort(hostport string) bool {
	hostport = strings.TrimSpace(hostport)
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return isLoopbackHostname(h)
	}
	return isLoopbackHostname(strings.Trim(hostport, "[]"))
}

// IsHTTPSAddress reports whether address is an https URL. Surrounding
// whitespace is ignored.
func IsHTTPSAddress(address string) bool {
	u, err := url.Parse(strings.TrimSpace(address))
	return err == nil && strings.EqualFold(u.Scheme, "https") && u.Host != ""
}

const (
	forwardedProtoKey = MetadataHTTPPrefix + "forwarded-proto"
	requestHostKey    = MetadataHTTPPrefix + "host"
	forwardedHostKey  = MetadataHTTPPrefix + "forwarded-host"
	proxyHeaderKey    = MetadataHTTPPrefix + "proxy-header"
)

// ForwardedProtoAnnotator is a gateway option that records, in the incoming
// GRPC metadata, the scheme a TLS-terminating proxy says the client used
// (X-Forwarded-Proto) together with the other signs that a request came
// through a proxy or was not addressed to this machine: the Host header,
// X-Forwarded-Host, and the name of the first X-Forwarded-* or Forwarded
// header present.
//
// All of these are client-controllable when no proxy overwrites them, so the
// scheme is only ever used to make cookies stricter (see CookieModeAuto),
// never to relax them, and the rest only to log a warning.
func ForwardedProtoAnnotator(_ context.Context, r *http.Request) metadata.MD {
	md := metadata.MD{}
	if proto := r.Header.Get("X-Forwarded-Proto"); proto != "" {
		md.Set(forwardedProtoKey, proto)
	}
	if r.Host != "" {
		md.Set(requestHostKey, r.Host)
	}
	if host := r.Header.Get("X-Forwarded-Host"); host != "" {
		md.Set(forwardedHostKey, host)
	}
	names := make([]string, 0, len(r.Header))
	for name := range r.Header {
		if name == "Forwarded" || strings.HasPrefix(name, "X-Forwarded-") {
			names = append(names, name)
		}
	}
	if len(names) > 0 {
		sort.Strings(names)
		md.Set(proxyHeaderKey, names[0])
	}
	return md
}

func forwardedOverHTTPS(md metadata.MD) bool {
	for _, v := range md.Get(forwardedProtoKey) {
		// Proxies append to the header, so the first element is the scheme the
		// client used.
		first, _, _ := strings.Cut(v, ",")
		if strings.EqualFold(strings.TrimSpace(first), "https") {
			return true
		}
	}
	return false
}

// looksProxied explains why a request does not look like it was sent straight
// to a local development server, or returns "" when it does look like that.
func looksProxied(md metadata.MD) string {
	for _, v := range md.Get(requestHostKey) {
		if !isLoopbackHostPort(v) {
			return "Host is " + strconv.Quote(v)
		}
	}
	for _, v := range md.Get(forwardedHostKey) {
		first, _, _ := strings.Cut(v, ",")
		if !isLoopbackHostPort(first) {
			return "X-Forwarded-Host is " + strconv.Quote(v)
		}
	}
	if v := md.Get(proxyHeaderKey); len(v) > 0 {
		return "it carries a " + v[0] + " header but not X-Forwarded-Proto: https"
	}
	return ""
}

// SendNoStore marks the response to the current GRPC request as uncacheable.
// Use it for any response that carries credentials, session cookies or
// information about the signed-in user, so that neither a shared cache nor the
// browser's own cache keeps a copy.
func SendNoStore(ctx context.Context) error {
	if err := SendHeader(ctx, "cache-control", "no-store"); err != nil {
		return err
	}
	return SendHeader(ctx, "pragma", "no-cache")
}

// SetNoStore is the plain HTTP handler equivalent of SendNoStore.
func SetNoStore(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
}
