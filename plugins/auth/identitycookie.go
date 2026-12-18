package auth

import (
	"context"
	"net/http"
	"time"

	"github.com/dpup/prefab/errors"
	"github.com/dpup/prefab/serverutil"
)

// IdentityTokenCookieName is the base name of the cookie that stores the
// prefab identity token.
//
// It is the name on the wire only when cookies are not Secure (plain-http local
// development). Whenever cookies are Secure the cookie is called
// "__Host-pf-id"; use IdentityCookieName to get the name for a request.
const IdentityTokenCookieName = "pf-id"

// IdentityCookieName returns the name under which the identity cookie is set
// and read for the request in ctx: "__Host-pf-id" when cookies are Secure, and
// "pf-id" otherwise.
//
// The __Host- prefix makes browsers refuse the cookie unless it was set over
// HTTPS by this exact host, with Path=/ and no Domain. A sibling subdomain or a
// plain-http page therefore cannot plant ("toss") an identity cookie to fixate
// a session. For that reason a secure deployment does not read the un-prefixed
// name at all.
func IdentityCookieName(ctx context.Context) string {
	return serverutil.CookieName(ctx, IdentityTokenCookieName)
}

// SendIdentityCookie attaches the token to the outgoing GRPC metadata such
// that it will be propagated as a `Set-Cookie` HTTP header by the Gateway.
//
// The cookie is HttpOnly, SameSite=Lax, has Path=/ and no Domain, and is Secure
// with the __Host- name prefix unless the server is running on plain http for
// local development (see prefab.WithSecureCookies). The Gateway sends every
// response that sets a cookie with `Cache-Control: no-store`.
func SendIdentityCookie(ctx context.Context, token string) error {
	return serverutil.SendCookie(ctx, identityCookie(ctx, token, time.Now().Add(expirationFromContext(ctx))))
}

// SetIdentityCookie is the plain http.Handler equivalent of
// SendIdentityCookie: it sets the same cookie directly on the response. The
// handler is responsible for making the response uncacheable (see
// serverutil.SetNoStore).
func SetIdentityCookie(ctx context.Context, w http.ResponseWriter, token string) error {
	cookie := identityCookie(ctx, token, time.Now().Add(expirationFromContext(ctx)))
	if err := cookie.Valid(); err != nil {
		return err
	}
	http.SetCookie(w, cookie)
	return nil
}

// clearIdentityCookie expires the identity cookie in the browser.
func clearIdentityCookie(ctx context.Context) error {
	return serverutil.SendCookie(ctx, identityCookie(ctx, "[invalidated]", time.Now().Add(-24*time.Hour)))
}

// identityCookie builds the identity cookie. Setting and clearing must use the
// same name, Path and (absent) Domain or the browser treats them as different
// cookies.
//
// SameSite is Lax, not Strict: the login flows end with a redirect that was
// started on another site (the mail client for a magic link, accounts.google.com
// for Google), and browsers do not send Strict cookies on such a redirect chain,
// so the user would land on the application signed out. Lax still keeps the
// cookie off cross-site POSTs and subrequests.
//
// Path must be "/" and Domain must stay unset: both are required by the
// __Host- prefix.
func identityCookie(ctx context.Context, value string, expires time.Time) *http.Cookie {
	return &http.Cookie{
		Name:     IdentityCookieName(ctx),
		Value:    value,
		Path:     "/",
		Secure:   serverutil.SecureCookies(ctx),
		HttpOnly: true,
		Expires:  expires,
		SameSite: http.SameSiteLaxMode,
	}
}

// noStore marks the response as uncacheable. Every AuthService response either
// carries a token, sets or clears a session cookie, or describes the signed-in
// user, so each handler calls this first: the header is then also present on
// error responses.
//
// The only way this fails is a context with no GRPC transport, in which case
// there is no response to cache, so the error is deliberately dropped.
func noStore(ctx context.Context) {
	_ = serverutil.SendNoStore(ctx)
}

func identityFromCookie(ctx context.Context) (Identity, error) {
	cookies := serverutil.CookiesFromIncomingContext(ctx)
	// Only the name for this deployment is read. On a secure deployment that is
	// the __Host- name: accepting the legacy "pf-id" as well would give back the
	// cookie-tossing hole the prefix closes.
	c, ok := cookies[IdentityCookieName(ctx)]
	if !ok {
		return Identity{}, errors.Mark(ErrNotFound, 0)
	}
	identity, err := ParseIdentityToken(ctx, c.Value)
	if err != nil {
		return Identity{}, err
	}
	return identity, nil
}
