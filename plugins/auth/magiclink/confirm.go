package magiclink

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/dpup/prefab"
	"github.com/dpup/prefab/errors"
	"github.com/dpup/prefab/logging"
	"github.com/dpup/prefab/plugins/auth"
	"github.com/dpup/prefab/serverutil"
	"google.golang.org/grpc/codes"
)

// ConfirmPath is where the emailed link points when the login request had no
// redirect_uri. A GET shows a page with a "Sign in" button and changes
// nothing; the POST that the button sends redeems the link.
//
// Links are single use, and a link that was redeemed by fetching it would be
// used up by the first thing to fetch it: a mail scanner, a link preview, a
// browser prefetch. Those issue GET requests and do not submit forms.
const ConfirmPath = "/api/auth/magiclink/confirm"

// maxConfirmBody bounds the form body of a confirmation. A token is a few
// hundred bytes.
const maxConfirmBody = 16 << 10

const (
	// confirmCookieName is the base name of the cookie that ties a
	// confirmation to the browser that was shown the page. See
	// confirmCookieNameFor for the name actually used.
	confirmCookieName = "pf-ml-confirm"

	// confirmField is the hidden form field that repeats the cookie's value.
	confirmField = "confirm"

	// confirmCookieMaxAge is how long the page stays good for. It only has to
	// cover reading the page and pressing the button: a confirmation that
	// arrives later gets the page again, with a new cookie.
	confirmCookieMaxAge = 10 * time.Minute

	// confirmNonceBytes is the size of the random value in the cookie.
	confirmNonceBytes = 32
)

// confirmStyle is the page's only styling. It is inline, and allowed by hash
// in the Content-Security-Policy, so the page loads nothing.
const confirmStyle = `body{font-family:system-ui,sans-serif;margin:0;background:#f5f5f5;color:#111}` +
	`main{max-width:26rem;margin:12vh auto;padding:2rem;background:#fff;border-radius:8px}` +
	`h1{font-size:1.25rem;margin-top:0}` +
	`button{font:inherit;padding:.6rem 1.4rem;border:0;border-radius:6px;background:#111;color:#fff;cursor:pointer}` +
	`.note{color:#555;font-size:.875rem}`

// confirmCSP allows the inline style above and a form post back to this
// origin, and nothing else: no script, no images, no framing.
var confirmCSP = func() string {
	sum := sha256.Sum256([]byte(confirmStyle))
	return "default-src 'none'; style-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'; " +
		"form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
}()

// The page has no script. html/template escapes everything that is
// interpolated, including the token and the email address from it.
var confirmPage = template.Must(template.New("magiclink_confirm").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>{{.Title}}</title>
<style>` + confirmStyle + `</style>
</head>
<body>
<main>
<h1>{{.Title}}</h1>
{{- if .Token}}
<p>Sign in as <b>{{.Email}}</b>?</p>
{{- if .Notice}}
<p class="note">{{.Notice}}</p>
{{- end}}
<form method="post" action="{{.Action}}">
<input type="hidden" name="token" value="{{.Token}}">
<input type="hidden" name="` + confirmField + `" value="{{.Nonce}}">
<button type="submit">Sign in</button>
</form>
<p class="note">This link works once. If you did not ask for it, close this page.</p>
{{- else}}
<p>{{.Message}}</p>
{{- end}}
</main>
</body>
</html>
`))

type confirmData struct {
	Title   string
	Email   string
	Token   string
	Nonce   string
	Action  string
	Notice  string
	Message string
}

const (
	msgInvalidLink = "This sign-in link is not valid or has expired. Request a new one."
	msgUsedLink    = "This sign-in link has already been used. Request a new one."
	msgCrossSite   = "This request did not come from the sign-in page. Open the link from your email again."
	msgFailed      = "You could not be signed in. Try again in a moment, or request a new link."
	msgPressAgain  = "This page had expired, or was not opened in this browser. Press the button to sign in."
)

// From prefab.OptionProvider.
func (p *MagicLinkPlugin) ServerOptions() []prefab.ServerOption {
	return []prefab.ServerOption{
		prefab.WithHTTPHandlerFunc(ConfirmPath, p.handleConfirm),
	}
}

// handleConfirm serves the confirmation page (GET) and redeems the link when
// the page's form is submitted (POST).
func (p *MagicLinkPlugin) handleConfirm(w http.ResponseWriter, r *http.Request) {
	// The URL of the page holds a credential and the POST response sets a
	// session cookie: never cache, never frame, never leak the URL in a
	// Referer header, and run nothing.
	serverutil.SetNoStore(w)
	h := w.Header()
	h.Set("Content-Security-Policy", confirmCSP)
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")

	switch r.Method {
	case http.MethodGet, http.MethodHead:
		p.showConfirmation(w, r)
	case http.MethodPost:
		p.confirm(w, r)
	default:
		h.Set("Allow", "GET, HEAD, POST")
		renderConfirmPage(w, r, http.StatusMethodNotAllowed, confirmData{Message: "Method not allowed."})
	}
}

// showConfirmation renders the page with the "Sign in" button. It only reads:
// fetching the page any number of times leaves the link usable.
func (p *MagicLinkPlugin) showConfirmation(w http.ResponseWriter, r *http.Request) {
	p.renderConfirmation(w, r, r.URL.Query().Get("token"), http.StatusOK, "")
}

// renderConfirmation renders the page with the "Sign in" button for token,
// and gives the browser the cookie that the button's POST must come back
// with. If the link is not valid, or is known to be spent, the page says so
// instead. Nothing is redeemed.
func (p *MagicLinkPlugin) renderConfirmation(w http.ResponseWriter, r *http.Request, token string, status int, notice string) {
	ctx := r.Context()
	identity, claims, err := p.parseTokenClaims(token)
	if err != nil {
		renderConfirmPage(w, r, http.StatusBadRequest, confirmData{Message: msgInvalidLink})
		return
	}
	// Say so now if the link is spent, rather than after the click. If the
	// blocklist cannot be read the form is shown; redeeming decides.
	if used, err := auth.IsBlocked(ctx, redeemedKeyPrefix+claims.ID); err == nil && used {
		renderConfirmPage(w, r, http.StatusBadRequest, confirmData{Message: msgUsedLink})
		return
	}
	nonce, err := newConfirmNonce()
	if err != nil {
		logging.Errorw(ctx, "magiclink: could not generate a confirmation nonce", "error", err)
		renderConfirmPage(w, r, http.StatusInternalServerError, confirmData{Message: msgFailed})
		return
	}
	setConfirmCookie(w, r, nonce, int(confirmCookieMaxAge.Seconds()))
	renderConfirmPage(w, r, status, confirmData{
		Email:  identity.Email,
		Token:  token,
		Nonce:  nonce,
		Action: ConfirmPath,
		Notice: notice,
	})
}

// confirm redeems the link: the same single-use redemption as the login
// endpoint, with the identity cookie set on this response.
//
// The request must have been sent by the confirmation page, in the browser
// the page was shown in. Otherwise a form on another site could submit an
// attacker's own link and sign the visitor in to the attacker's account
// (login CSRF) without the page ever being shown. Two things establish it:
//
//   - what the browser says about the request (sameOriginPost), where it says
//     anything, and
//   - in every case, the confirmation cookie. The page sets it and repeats its
//     value in the form. It is SameSite=Strict, so a cross-site request does
//     not carry it, and a page on another site can neither read the value nor
//     set the cookie, so it cannot make the two match.
func (p *MagicLinkPlugin) confirm(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	address := serverutil.AddressFromContext(ctx)

	if !sameOriginPost(r, address) {
		logging.Infow(ctx, "magiclink: rejected a confirmation that was not sent by the confirmation page",
			"secFetchSite", r.Header.Get("Sec-Fetch-Site"))
		renderConfirmPage(w, r, http.StatusForbidden, confirmData{Message: msgCrossSite})
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxConfirmBody)
	if err := r.ParseForm(); err != nil {
		renderConfirmPage(w, r, http.StatusBadRequest, confirmData{Message: msgInvalidLink})
		return
	}
	// The body only: a token in the query string of a POST is not what the
	// page sends.
	token := r.PostForm.Get("token")

	if !confirmCookieMatches(r, r.PostForm.Get(confirmField)) {
		// Not redeemed, so the link is still good. Show the page (again): a
		// visitor whose cookie expired presses the button once more, and a
		// visitor who was sent here by another site sees whose account the
		// link is for and has to choose to sign in.
		logging.Infow(ctx, "magiclink: confirmation without a matching confirmation cookie; showing the page again")
		p.renderConfirmation(w, r, token, http.StatusForbidden, msgPressAgain)
		return
	}

	idt, err := p.redeem(ctx, token)
	switch {
	case errors.Is(err, ErrLinkAlreadyUsed):
		renderConfirmPage(w, r, http.StatusBadRequest, confirmData{Message: msgUsedLink})
		return
	case err != nil && errors.Code(err) == codes.InvalidArgument:
		renderConfirmPage(w, r, http.StatusBadRequest, confirmData{Message: msgInvalidLink})
		return
	case err != nil:
		logging.Errorw(ctx, "magiclink: could not redeem link", "error", err)
		renderConfirmPage(w, r, errors.HTTPStatusCode(err), confirmData{Message: msgFailed})
		return
	}

	if err := auth.SetIdentityCookie(ctx, w, idt); err != nil {
		logging.Errorw(ctx, "magiclink: could not set the identity cookie", "error", err)
		renderConfirmPage(w, r, http.StatusInternalServerError, confirmData{Message: msgFailed})
		return
	}
	setConfirmCookie(w, r, "", -1)

	// 303: the browser follows with a GET, and a reload of the destination
	// does not post the (now spent) token again.
	http.Redirect(w, r, confirmDestination(address), http.StatusSeeOther)
}

// newConfirmNonce returns the random value for the confirmation cookie.
func newConfirmNonce() (string, error) {
	b := make([]byte, confirmNonceBytes)
	if _, err := rand.Read(b); err != nil {
		return "", errors.Wrap(err, 0)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// confirmCookieNameFor returns the name and path of the confirmation cookie
// for a request.
//
// When cookies are Secure the name carries the __Host- prefix (through
// serverutil.CookieName, like the identity cookie), which browsers only accept
// with Path=/. The prefix is worth more here than a narrow path: it is what
// stops a sibling subdomain, or a plain-http page on the same host, from
// planting a cookie whose value it knows. Without Secure (local development
// over http) no prefix is allowed, and the cookie is limited to the
// confirmation path instead.
func confirmCookieNameFor(r *http.Request) (name, path string) {
	ctx := r.Context()
	if serverutil.SecureCookies(ctx) {
		return serverutil.CookieName(ctx, confirmCookieName), "/"
	}
	return confirmCookieName, ConfirmPath
}

// setConfirmCookie sets the confirmation cookie, or deletes it when maxAge is
// negative.
func setConfirmCookie(w http.ResponseWriter, r *http.Request, value string, maxAge int) {
	name, path := confirmCookieNameFor(r)
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     path,
		MaxAge:   maxAge,
		Secure:   serverutil.SecureCookies(r.Context()),
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
}

// confirmCookieMatches reports whether the request carries the confirmation
// cookie and field is its value.
func confirmCookieMatches(r *http.Request, field string) bool {
	name, _ := confirmCookieNameFor(r)
	c, err := r.Cookie(name)
	if err != nil || c.Value == "" || field == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(c.Value), []byte(field)) == 1
}

// confirmDestination is where the browser goes after signing in: the path of
// the server address, on this origin. It is relative so that the redirect
// stays within the page's `form-action 'self'` policy whatever host the page
// was reached through.
func confirmDestination(address string) string {
	if u, err := url.Parse(address); err == nil && strings.HasPrefix(u.Path, "/") && !strings.HasPrefix(u.Path, "//") {
		return u.Path
	}
	return "/"
}

// sameOriginPost reports whether what the browser says about a POST is
// consistent with the confirmation page having sent it. It can only rule
// requests out: the confirmation cookie is checked as well, always.
//
// Browsers say where a request came from in Sec-Fetch-Site, which cannot be
// set by a page. Without it (older browsers, pages served over plain http
// from anything but localhost, non-browser clients) the Origin header is
// checked when it carries an origin. The page's own
// `Referrer-Policy: no-referrer` makes browsers send `Origin: null` with the
// form, and a page on another site can make its requests say `null` too, so
// a null or absent Origin says nothing either way.
func sameOriginPost(r *http.Request, address string) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" {
		return site == "same-origin"
	}
	origin := r.Header.Get("Origin")
	if origin == "" || origin == "null" {
		return true
	}
	return isOwnOrigin(origin, address, r.Host)
}

// isOwnOrigin reports whether origin, the value of an Origin header, is this
// server: the scheme of the configured address, and either the address's host
// or the host the request was sent to. The scheme always comes from the
// address, because a server behind a proxy cannot see it on the request, so
// https://host does not pass for http://host or the other way round.
func isOwnOrigin(origin, address, requestHost string) bool {
	o, err := url.Parse(origin)
	if err != nil || o.Host == "" || o.Path != "" || o.RawQuery != "" || o.User != nil {
		return false
	}
	a, err := url.Parse(address)
	if err != nil || a.Host == "" || !strings.EqualFold(o.Scheme, a.Scheme) {
		return false
	}
	host := originHost(o.Scheme, o.Host)
	return host == originHost(a.Scheme, a.Host) || host == originHost(a.Scheme, requestHost)
}

// originHost returns host in lower case and without the port when it is the
// scheme's default, which browsers leave out of an Origin header.
func originHost(scheme, host string) string {
	host = strings.ToLower(host)
	switch strings.ToLower(scheme) {
	case "http":
		host = strings.TrimSuffix(host, ":80")
	case "https":
		host = strings.TrimSuffix(host, ":443")
	}
	return host
}

func renderConfirmPage(w http.ResponseWriter, r *http.Request, status int, data confirmData) {
	data.Title = "Sign in"
	if name := prefab.Config.String("name"); name != "" {
		data.Title = "Sign in to " + name
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := confirmPage.Execute(w, data); err != nil {
		logging.Errorw(r.Context(), "magiclink: could not render the confirmation page", "error", err)
	}
}
