package magiclink

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dpup/prefab"
	"github.com/dpup/prefab/errors"
	"github.com/dpup/prefab/logging"
	"github.com/dpup/prefab/plugins/auth"
	"github.com/dpup/prefab/plugins/email"
	"github.com/dpup/prefab/plugins/templates"
	"github.com/dpup/prefab/serverutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// confirmRequest sends one request to the confirmation handler, on a context
// like the one the server gives plain HTTP handlers.
func confirmRequest(t *testing.T, p *MagicLinkPlugin, ctx context.Context, method, target, body string, headers map[string]string) *http.Response {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req := httptest.NewRequestWithContext(ctx, method, target, rd)
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	p.handleConfirm(rec, req)
	return rec.Result()
}

func pageBody(t *testing.T, resp *http.Response) string {
	t.Helper()
	b, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return string(b)
}

func confirmCtx(t *testing.T, bl auth.Blocklist) context.Context {
	t.Helper()
	return logging.With(serverutil.WithAddress(redeemCtx(t, bl), "http://localhost:8000"), logging.NewDevLogger())
}

var sameOrigin = map[string]string{"Sec-Fetch-Site": "same-origin"}

// form is the body of a confirmation without the value of the confirmation
// cookie: what a client that never loaded the page can send.
func form(token string) string { return url.Values{"token": {token}}.Encode() }

// formWith is the body the page's form sends.
func formWith(token, nonce string) string {
	return url.Values{"token": {token}, confirmField: {nonce}}.Encode()
}

var confirmFieldRE = regexp.MustCompile(`<input type="hidden" name="confirm" value="([^"]+)">`)

// confirmCookieOf returns the confirmation cookie a response sets, or nil.
func confirmCookieOf(resp *http.Response) *http.Cookie {
	for _, c := range resp.Cookies() {
		if strings.HasSuffix(c.Name, confirmCookieName) {
			return c
		}
	}
	return nil
}

// identityCookiesOf returns the identity cookies a response sets: whether it
// signed anybody in.
func identityCookiesOf(resp *http.Response) []*http.Cookie {
	var out []*http.Cookie
	for _, c := range resp.Cookies() {
		if strings.HasSuffix(c.Name, auth.IdentityTokenCookieName) {
			out = append(out, c)
		}
	}
	return out
}

// pageNonce returns the confirmation cookie a page response set and the value
// of the form field that goes with it.
func pageNonce(t *testing.T, resp *http.Response, body string) (cookie *http.Cookie, nonce string) {
	t.Helper()
	cookie = confirmCookieOf(resp)
	require.NotNil(t, cookie, "the page sets the confirmation cookie")
	m := confirmFieldRE.FindStringSubmatch(body)
	require.NotNil(t, m, "the page's form carries the confirmation field: %s", body)
	return cookie, m[1]
}

// openPage fetches the confirmation page for link the way a browser does.
func openPage(t *testing.T, p *MagicLinkPlugin, ctx context.Context, link string) (cookie *http.Cookie, nonce string) {
	t.Helper()
	resp := confirmRequest(t, p, ctx, http.MethodGet, ConfirmPath+"?token="+url.QueryEscape(link), "", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	return pageNonce(t, resp, pageBody(t, resp))
}

// withCookie returns headers plus a Cookie header for c.
func withCookie(headers map[string]string, c *http.Cookie) map[string]string {
	out := map[string]string{"Cookie": c.Name + "=" + c.Value}
	for k, v := range headers {
		out[k] = v
	}
	return out
}

// pressButton opens the page for link and submits its form, as a browser that
// sends the given headers does.
func pressButton(t *testing.T, p *MagicLinkPlugin, ctx context.Context, link string, headers map[string]string) *http.Response {
	t.Helper()
	cookie, nonce := openPage(t, p, ctx, link)
	return confirmRequest(t, p, ctx, http.MethodPost, ConfirmPath, formWith(link, nonce), withCookie(headers, cookie))
}

// assertPageHeaders checks the headers every response of the handler carries.
func assertPageHeaders(t *testing.T, resp *http.Response) {
	t.Helper()
	assert.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
	assert.Equal(t, "DENY", resp.Header.Get("X-Frame-Options"))
	assert.Equal(t, "no-referrer", resp.Header.Get("Referrer-Policy"))
	assert.Equal(t, "nosniff", resp.Header.Get("X-Content-Type-Options"))
	csp := resp.Header.Get("Content-Security-Policy")
	assert.Contains(t, csp, "default-src 'none'")
	assert.Contains(t, csp, "form-action 'self'")
	assert.Contains(t, csp, "frame-ancestors 'none'")
	assert.Contains(t, csp, "base-uri 'none'")
	assert.NotContains(t, csp, "unsafe")
	assert.NotContains(t, csp, "script-src", "no script is allowed: default-src 'none' covers it")
}

// Fetching the emailed link shows a page and redeems nothing, however often
// it is fetched. This is what a mail scanner or a link preview does.
func TestConfirm_getDoesNotRedeem(t *testing.T) {
	p := newLinkPlugin()
	bl := &recordingBlocklist{Blocklist: auth.NewMemoryBlocklist()}
	ctx := confirmCtx(t, bl)
	link, err := p.generateToken("user@example.com")
	require.NoError(t, err)

	for _, method := range []string{http.MethodGet, http.MethodGet, http.MethodHead, http.MethodGet} {
		resp := confirmRequest(t, p, ctx, method, ConfirmPath+"?token="+url.QueryEscape(link), "", nil)
		require.Equal(t, http.StatusOK, resp.StatusCode)
		assertPageHeaders(t, resp)
		assert.Empty(t, identityCookiesOf(resp), "nobody is signed in by a fetch")
		assert.Equal(t, "text/html; charset=utf-8", resp.Header.Get("Content-Type"))
		if method == http.MethodGet {
			body := pageBody(t, resp)
			assert.Contains(t, body, `<form method="post" action="`+ConfirmPath+`">`)
			assert.Contains(t, body, `name="token" value="`+link+`"`)
			assert.Contains(t, body, "user@example.com")
			assert.NotContains(t, strings.ToLower(body), "<script")
		}
	}
	assert.Empty(t, bl.expires, "nothing was recorded as used")

	// The link still works.
	resp := pressButton(t, p, ctx, link, sameOrigin)
	require.Equal(t, http.StatusSeeOther, resp.StatusCode)
}

// The page's inline style is the one the policy allows, and it is the only
// inline content.
func TestConfirm_contentSecurityPolicyMatchesThePage(t *testing.T) {
	p := newLinkPlugin()
	link, err := p.generateToken("user@example.com")
	require.NoError(t, err)
	resp := confirmRequest(t, p, confirmCtx(t, nil), http.MethodGet, ConfirmPath+"?token="+link, "", nil)
	body := pageBody(t, resp)

	styles := regexp.MustCompile(`(?s)<style>(.*?)</style>`).FindAllStringSubmatch(body, -1)
	require.Len(t, styles, 1)
	sum := sha256.Sum256([]byte(styles[0][1]))
	assert.Contains(t, resp.Header.Get("Content-Security-Policy"),
		"style-src 'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+"'")
	assert.NotContains(t, body, "style=", "no style attributes, which the policy would block")
	assert.NotRegexp(t, `(?i)\son[a-z]+=`, body, "no event handler attributes")
	assert.NotRegexp(t, `(?i)(src|href)=`, body, "the page loads and links to nothing")
}

// Submitting the form redeems the link, once, and signs the browser in.
func TestConfirm_postRedeemsOnce(t *testing.T) {
	p := newLinkPlugin()
	ctx := confirmCtx(t, auth.NewMemoryBlocklist())
	link, err := p.generateToken("user@example.com")
	require.NoError(t, err)

	resp := pressButton(t, p, ctx, link, sameOrigin)
	require.Equal(t, http.StatusSeeOther, resp.StatusCode)
	assert.Equal(t, "/", resp.Header.Get("Location"))
	assertPageHeaders(t, resp)
	require.Len(t, identityCookiesOf(resp), 1)
	c := identityCookiesOf(resp)[0]
	assert.Equal(t, auth.IdentityCookieName(ctx), c.Name)
	assert.Equal(t, "pf-id", c.Name)
	assert.True(t, c.HttpOnly)
	assert.Equal(t, http.SameSiteLaxMode, c.SameSite)
	assert.Equal(t, "/", c.Path)
	id, err := auth.ParseIdentityToken(ctx, c.Value)
	require.NoError(t, err)
	assert.Equal(t, "user@example.com", id.Email)
	assert.Equal(t, ProviderName, id.Provider)

	// The confirmation cookie has done its job and is removed.
	spent := confirmCookieOf(resp)
	require.NotNil(t, spent)
	assert.Negative(t, spent.MaxAge)
	assert.Empty(t, spent.Value)

	// A second submission (with or without a confirmation cookie), a reload
	// of the page, and the login endpoint all find the link spent.
	other, err := p.generateToken("user@example.com")
	require.NoError(t, err)
	cookie, nonce := openPage(t, p, ctx, other)
	for _, again := range []*http.Response{
		confirmRequest(t, p, ctx, http.MethodPost, ConfirmPath, form(link), sameOrigin),
		confirmRequest(t, p, ctx, http.MethodPost, ConfirmPath, formWith(link, nonce), withCookie(sameOrigin, cookie)),
	} {
		assert.Equal(t, http.StatusBadRequest, again.StatusCode)
		assert.Empty(t, again.Cookies())
		assert.Contains(t, pageBody(t, again), "already been used")
	}

	resp = confirmRequest(t, p, ctx, http.MethodGet, ConfirmPath+"?token="+link, "", nil)
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	body := pageBody(t, resp)
	assert.Contains(t, body, "already been used")
	assert.NotContains(t, body, "<form")

	_, err = p.handleToken(ctx, link, true, "")
	require.ErrorIs(t, err, ErrLinkAlreadyUsed)
}

// And the other way round: a link redeemed through the login endpoint cannot
// be confirmed.
func TestConfirm_linkRedeemedThroughLoginIsSpent(t *testing.T) {
	p := newLinkPlugin()
	ctx := confirmCtx(t, auth.NewMemoryBlocklist())
	link, err := p.generateToken("user@example.com")
	require.NoError(t, err)
	cookie, nonce := openPage(t, p, ctx, link)
	_, err = p.handleToken(ctx, link, true, "")
	require.NoError(t, err)

	resp := confirmRequest(t, p, ctx, http.MethodPost, ConfirmPath, formWith(link, nonce), withCookie(sameOrigin, cookie))
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	assert.Empty(t, resp.Cookies())
	assert.Contains(t, pageBody(t, resp), "already been used")
}

// On a deployment with Secure cookies the confirmation sets the __Host-
// cookie, like the login endpoint.
func TestConfirm_secureCookies(t *testing.T) {
	p := newLinkPlugin()
	ctx := serverutil.WithCookieMode(
		serverutil.WithAddress(confirmCtx(t, auth.NewMemoryBlocklist()), "https://app.example.com/portal"),
		serverutil.CookieModeSecure)
	link, err := p.generateToken("user@example.com")
	require.NoError(t, err)

	// The confirmation cookie has the __Host- prefix too, which requires
	// Path=/ and no Domain: nothing but this host, over https, can set it.
	cc, _ := openPage(t, p, ctx, link)
	assert.Equal(t, "__Host-pf-ml-confirm", cc.Name)
	assert.True(t, cc.Secure)
	assert.True(t, cc.HttpOnly)
	assert.Equal(t, http.SameSiteStrictMode, cc.SameSite)
	assert.Equal(t, "/", cc.Path)
	assert.Empty(t, cc.Domain)

	resp := pressButton(t, p, ctx, link, sameOrigin)
	require.Equal(t, http.StatusSeeOther, resp.StatusCode)
	assert.Equal(t, "/portal", resp.Header.Get("Location"), "the path of the server address, on this origin")
	require.Len(t, identityCookiesOf(resp), 1)
	c := identityCookiesOf(resp)[0]
	assert.Equal(t, "__Host-pf-id", c.Name)
	assert.True(t, c.Secure)
	assert.Empty(t, c.Domain)
	assert.Equal(t, "/", c.Path)
}

func TestConfirmDestination(t *testing.T) {
	for address, want := range map[string]string{
		"https://app.example.com":             "/",
		"https://app.example.com/":            "/",
		"https://app.example.com/portal":      "/portal",
		"https://app.example.com//evil.test":  "/",
		"":                                    "/",
		"://bad":                              "/",
		"https://app.example.com/a?x=1#frag":  "/a",
		"https://app.example.com/%2F%2Fevil":  "/",
		"https://app.example.com/\\evil.test": "/\\evil.test",
	} {
		got := confirmDestination(address)
		assert.Equal(t, want, got, address)
		assert.True(t, strings.HasPrefix(got, "/") && !strings.HasPrefix(got, "//"), address)
	}
}

// A form on another site cannot submit somebody's link for them: not by what
// the browser says about the request, and never without the confirmation
// cookie of the browser that was shown the page.
func TestConfirm_rejectsCrossSitePosts(t *testing.T) {
	p := newLinkPlugin()
	bl := &recordingBlocklist{Blocklist: auth.NewMemoryBlocklist()}
	ctx := confirmCtx(t, bl)
	link, err := p.generateToken("user@example.com")
	require.NoError(t, err)
	cookie, nonce := openPage(t, p, ctx, link)

	// Refused whatever else the request carries, including the cookie and
	// field of a page this browser was shown.
	rejected := []map[string]string{
		{"Sec-Fetch-Site": "cross-site"},
		{"Sec-Fetch-Site": "same-site"},
		{"Sec-Fetch-Site": "none"},
		// Sec-Fetch-Site wins over an Origin that looks right.
		{"Sec-Fetch-Site": "cross-site", "Origin": "http://localhost:8000"},
		{"Origin": "https://evil.example"},
		{"Origin": "https://localhost:8000.evil.example"},
		{"Origin": "not a url"},
		// The right host under the wrong scheme is another origin.
		{"Origin": "https://localhost:8000"},
		{"Origin": "https://example.com"},
		{"Origin": "http://localhost:8000/path"},
		{"Origin": "http://user@localhost:8000"},
		{"Origin": "http://localhost"},
		{"Origin": "http://localhost:8001"},
	}
	for _, headers := range rejected {
		for name, resp := range map[string]*http.Response{
			"without the cookie": confirmRequest(t, p, ctx, http.MethodPost, ConfirmPath, form(link), headers),
			"with the cookie":    confirmRequest(t, p, ctx, http.MethodPost, ConfirmPath, formWith(link, nonce), withCookie(headers, cookie)),
		} {
			assert.Equal(t, http.StatusForbidden, resp.StatusCode, "%v %s", headers, name)
			assert.Empty(t, resp.Cookies(), "%v %s", headers, name)
			assert.NotContains(t, pageBody(t, resp), "<form", "%v %s", headers, name)
			assertPageHeaders(t, resp)
		}
	}
	assert.Empty(t, bl.expires, "a rejected request does not use up the link")

	// Consistent with the page having sent it. None of these is enough
	// without the cookie; all of them are accepted with it.
	plausible := []map[string]string{
		{"Sec-Fetch-Site": "same-origin"},
		// What browsers send with the page's no-referrer policy.
		{"Sec-Fetch-Site": "same-origin", "Origin": "null"},
		// Browsers that do not send Sec-Fetch-Site (older Safari, any browser
		// on a plain-http origin that is not localhost), and non-browser
		// clients. A page on another site can produce both of these.
		{"Origin": "null"},
		{},
		// The server address.
		{"Origin": "http://localhost:8000"},
		{"Origin": "HTTP://LOCALHOST:8000"},
		// The host the request was sent to (httptest uses example.com), under
		// the scheme of the server address.
		{"Origin": "http://example.com"},
		{"Origin": "http://example.com:80"},
	}
	for _, headers := range plausible {
		link, err := p.generateToken("user@example.com")
		require.NoError(t, err)
		before := len(bl.expires)

		// A cross-site page has the link but not the cookie, and cannot learn
		// the value that goes in the form.
		otherCookie, otherNonce := openPage(t, p, ctx, link)
		for name, attempt := range map[string]struct {
			body    string
			headers map[string]string
		}{
			"no cookie, no field":         {form(link), headers},
			"field without the cookie":    {formWith(link, otherNonce), headers},
			"cookie without the field":    {form(link), withCookie(headers, otherCookie)},
			"cookie and a guessed field":  {formWith(link, "guess"), withCookie(headers, otherCookie)},
			"cookie and field of another": {formWith(link, nonce), withCookie(headers, otherCookie)},
			"empty cookie and field":      {formWith(link, ""), withCookie(headers, &http.Cookie{Name: otherCookie.Name})},
			"a prefix of the value":       {formWith(link, otherNonce[:10]), withCookie(headers, otherCookie)},
			"the cookie under a wrong name": {formWith(link, otherNonce),
				withCookie(headers, &http.Cookie{Name: "__Host-" + otherCookie.Name, Value: otherCookie.Value})},
		} {
			resp := confirmRequest(t, p, ctx, http.MethodPost, ConfirmPath, attempt.body, attempt.headers)
			assert.Equal(t, http.StatusForbidden, resp.StatusCode, "%v %s", headers, name)
			assert.Empty(t, identityCookiesOf(resp), "%v %s: nobody is signed in", headers, name)
			assert.Empty(t, resp.Header.Get("Location"), "%v %s", headers, name)
			assertPageHeaders(t, resp)

			// The visitor gets the page again, with a new cookie, and has to
			// press the button: the link is shown, not redeemed.
			body := pageBody(t, resp)
			assert.Contains(t, body, "Press the button to sign in", "%v %s", headers, name)
			assert.Contains(t, body, "user@example.com", "%v %s", headers, name)
			fresh, freshNonce := pageNonce(t, resp, body)
			assert.NotEqual(t, otherNonce, freshNonce, "%v %s", headers, name)
			assert.Equal(t, freshNonce, fresh.Value)
		}
		assert.Len(t, bl.expires, before, "%v: a refused confirmation does not use up the link", headers)

		// The link survived all of that, and the browser that was shown the
		// page can still redeem it.
		resp := pressButton(t, p, ctx, link, headers)
		assert.Equal(t, http.StatusSeeOther, resp.StatusCode, "%v", headers)
		assert.Len(t, identityCookiesOf(resp), 1, "%v", headers)
		assert.Len(t, bl.expires, before+1, "%v", headers)
	}
}

// The page that is shown again after a confirmation without the cookie works:
// a visitor whose cookie expired presses the button once more and is signed
// in.
func TestConfirm_pageShownAgainCanBeSubmitted(t *testing.T) {
	p := newLinkPlugin()
	ctx := confirmCtx(t, auth.NewMemoryBlocklist())
	link, err := p.generateToken("user@example.com")
	require.NoError(t, err)
	_, staleNonce := openPage(t, p, ctx, link)

	// The cookie is gone (it lasts ten minutes); the form still has its value.
	resp := confirmRequest(t, p, ctx, http.MethodPost, ConfirmPath, formWith(link, staleNonce), sameOrigin)
	require.Equal(t, http.StatusForbidden, resp.StatusCode)
	body := pageBody(t, resp)
	assert.Contains(t, body, `name="token" value="`+link+`"`)
	cookie, nonce := pageNonce(t, resp, body)

	resp = confirmRequest(t, p, ctx, http.MethodPost, ConfirmPath, formWith(link, nonce), withCookie(sameOrigin, cookie))
	require.Equal(t, http.StatusSeeOther, resp.StatusCode)
	require.Len(t, identityCookiesOf(resp), 1)
}

// The confirmation cookie on a plain-http development server: no prefix is
// possible without Secure, so it is limited to the confirmation path.
func TestConfirm_confirmationCookie(t *testing.T) {
	p := newLinkPlugin()
	ctx := confirmCtx(t, auth.NewMemoryBlocklist())
	link, err := p.generateToken("user@example.com")
	require.NoError(t, err)

	c, nonce := openPage(t, p, ctx, link)
	assert.Equal(t, "pf-ml-confirm", c.Name)
	assert.Equal(t, ConfirmPath, c.Path)
	assert.Empty(t, c.Domain)
	assert.False(t, c.Secure)
	assert.True(t, c.HttpOnly)
	assert.Equal(t, http.SameSiteStrictMode, c.SameSite)
	assert.Equal(t, int(confirmCookieMaxAge.Seconds()), c.MaxAge)
	assert.LessOrEqual(t, c.MaxAge, 900, "short-lived")
	assert.Equal(t, nonce, c.Value)
	raw, err := base64.RawURLEncoding.DecodeString(c.Value)
	require.NoError(t, err)
	assert.Len(t, raw, 32)

	// A new value for every page.
	_, second := openPage(t, p, ctx, link)
	assert.NotEqual(t, nonce, second)

	// Pages that show no form set no cookie.
	for _, target := range []string{ConfirmPath, ConfirmPath + "?token=garbage"} {
		resp := confirmRequest(t, p, ctx, http.MethodGet, target, "", nil)
		assert.Empty(t, resp.Cookies(), target)
	}
}

func TestIsOwnOrigin(t *testing.T) {
	for _, tt := range []struct {
		origin, address, host string
		want                  bool
	}{
		{"https://app.example.com", "https://app.example.com", "app.example.com", true},
		{"https://app.example.com", "https://app.example.com/portal", "internal:8000", true},
		{"https://app.example.com", "https://app.example.com:443", "internal:8000", true},
		{"https://app.example.com:443", "https://app.example.com", "internal:8000", true},
		{"https://APP.example.com", "https://app.example.com", "", true},
		// Reached by a host other than the configured one, same scheme.
		{"https://alias.example.com", "https://app.example.com", "alias.example.com", true},
		{"http://127.0.0.1:8000", "http://localhost:8000", "127.0.0.1:8000", true},

		{"http://app.example.com", "https://app.example.com", "app.example.com", false},
		{"https://app.example.com", "http://app.example.com", "app.example.com", false},
		{"https://127.0.0.1:8000", "http://127.0.0.1:8000", "127.0.0.1:8000", false},
		{"https://app.example.com:8443", "https://app.example.com", "app.example.com", false},
		{"https://evil.example", "https://app.example.com", "app.example.com", false},
		{"https://app.example.com.evil.example", "https://app.example.com", "app.example.com", false},
		{"https://app.example.com/", "https://app.example.com", "app.example.com", false},
		{"https://app.example.com", "", "app.example.com", false},
		{"https://app.example.com", "not a url", "app.example.com", false},
		{"null", "https://app.example.com", "app.example.com", false},
		{"", "https://app.example.com", "app.example.com", false},
		{"app.example.com", "https://app.example.com", "app.example.com", false},
	} {
		assert.Equal(t, tt.want, isOwnOrigin(tt.origin, tt.address, tt.host), "%q %q %q", tt.origin, tt.address, tt.host)
	}
}

func TestConfirm_invalidRequests(t *testing.T) {
	p := newLinkPlugin()
	bl := &recordingBlocklist{Blocklist: auth.NewMemoryBlocklist()}
	ctx := confirmCtx(t, bl)
	link, err := p.generateToken("user@example.com")
	require.NoError(t, err)
	other := withOptionKeys(Plugin(WithSigningKey([]byte("1f3a5c7e9b2d4f6081a3c5e7f9b1d3052c4e6a8f0b2d4c6e")), WithExpiration(time.Minute)))
	forged, err := other.generateToken("victim@example.com")
	require.NoError(t, err)
	expired, err := withOptionKeys(Plugin(WithSigningKey(testStrongKey), WithExpiration(-time.Minute))).generateToken("user@example.com")
	require.NoError(t, err)

	tests := []struct {
		name, method, target, body string
		status                     int
		contains                   string
	}{
		{"page without a token", http.MethodGet, ConfirmPath, "", http.StatusBadRequest, "not valid or has expired"},
		{"page with garbage", http.MethodGet, ConfirmPath + "?token=garbage", "", http.StatusBadRequest, "not valid or has expired"},
		{"page with a forged link", http.MethodGet, ConfirmPath + "?token=" + forged, "", http.StatusBadRequest, "not valid or has expired"},
		{"page with an expired link", http.MethodGet, ConfirmPath + "?token=" + expired, "", http.StatusBadRequest, "not valid or has expired"},
		{"post without a token", http.MethodPost, ConfirmPath, "", http.StatusBadRequest, "not valid or has expired"},
		{"post of a forged link", http.MethodPost, ConfirmPath, form(forged), http.StatusBadRequest, "not valid or has expired"},
		{"post of an expired link", http.MethodPost, ConfirmPath, form(expired), http.StatusBadRequest, "not valid or has expired"},
		// The form sends the token in the body. One in the query string of a
		// POST is ignored, so a crafted URL is not enough.
		{"post with the token in the query", http.MethodPost, ConfirmPath + "?token=" + link, "", http.StatusBadRequest, "not valid or has expired"},
		{"oversized body", http.MethodPost, ConfirmPath, "token=" + strings.Repeat("a", maxConfirmBody+1), http.StatusBadRequest, "not valid or has expired"},
		{"put", http.MethodPut, ConfirmPath + "?token=" + link, "", http.StatusMethodNotAllowed, "Method not allowed"},
		{"delete", http.MethodDelete, ConfirmPath + "?token=" + link, "", http.StatusMethodNotAllowed, "Method not allowed"},
	}
	// The same with and without the confirmation cookie of a page this
	// browser was shown (for another, valid link).
	cookie, nonce := openPage(t, p, ctx, link)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			withConfirmation := tt.body + "&" + url.Values{confirmField: {nonce}}.Encode()
			for name, resp := range map[string]*http.Response{
				"without the cookie": confirmRequest(t, p, ctx, tt.method, tt.target, tt.body, sameOrigin),
				"with the cookie":    confirmRequest(t, p, ctx, tt.method, tt.target, withConfirmation, withCookie(sameOrigin, cookie)),
			} {
				assert.Equal(t, tt.status, resp.StatusCode, name)
				assertPageHeaders(t, resp)
				assert.Empty(t, resp.Cookies(), name)
				body := pageBody(t, resp)
				assert.Contains(t, body, tt.contains, name)
				assert.NotContains(t, body, "<form", name)
				if tt.status == http.StatusMethodNotAllowed {
					assert.Equal(t, "GET, HEAD, POST", resp.Header.Get("Allow"), name)
				}
			}
		})
	}
	assert.Empty(t, bl.expires, "none of these used up a link")
}

// Whatever is in the token is escaped on the page.
func TestConfirm_escapesTheEmailAddress(t *testing.T) {
	p := newLinkPlugin()
	link, err := p.generateToken(`"><script>alert(1)</script>@example.com`)
	require.NoError(t, err)
	resp := confirmRequest(t, p, confirmCtx(t, nil), http.MethodGet, ConfirmPath+"?token="+link, "", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	body := pageBody(t, resp)
	assert.NotContains(t, body, "<script>")
	assert.Contains(t, body, "&lt;script&gt;")
}

// When the redemption cannot be recorded nobody is signed in, and the page
// says to try again.
func TestConfirm_failsClosedWhenRedemptionCannotBeRecorded(t *testing.T) {
	p := newLinkPlugin()
	ctx := confirmCtx(t, failingBlocklist{err: errors.New("blocklist unavailable")})
	link, err := p.generateToken("user@example.com")
	require.NoError(t, err)

	resp := pressButton(t, p, ctx, link, sameOrigin)
	assert.Equal(t, http.StatusInternalServerError, resp.StatusCode)
	assert.Empty(t, resp.Cookies())
	assert.Empty(t, resp.Header.Get("Location"))
	body := pageBody(t, resp)
	assert.Contains(t, body, "could not be signed in")
	assert.NotContains(t, body, "blocklist unavailable", "internal errors are logged, not shown")
}

// The login endpoint refuses to redeem a link that arrives in a GET, and the
// link is not used up by the attempt.
func TestHandleLogin_doesNotRedeemOnGET(t *testing.T) {
	p := newLinkPlugin()
	bl := &recordingBlocklist{Blocklist: auth.NewMemoryBlocklist()}
	base := redeemCtx(t, bl)
	link, err := p.generateToken("user@example.com")
	require.NoError(t, err)
	req := &auth.LoginRequest{Provider: ProviderName, Creds: map[string]string{"token": link}, IssueToken: true}

	withMethod := func(m string) context.Context {
		return metadata.NewIncomingContext(base, metadata.Pairs(serverutil.MetadataHTTPPrefix+"method", m))
	}
	withMethods := func(m ...string) context.Context {
		md := metadata.MD{}
		md.Append(serverutil.MetadataHTTPPrefix+"method", m...)
		return metadata.NewIncomingContext(base, md)
	}
	for name, ctx := range map[string]context.Context{
		"GET":  withMethod(http.MethodGet),
		"HEAD": withMethod(http.MethodHead),
		"PUT":  withMethod(http.MethodPut),
		// More than one value cannot come from the Gateway; it is not read as
		// "no method".
		"ambiguous":        withMethods(http.MethodPost, http.MethodGet),
		"duplicated POST":  withMethods(http.MethodPost, http.MethodPost),
		"empty method":     withMethod(""),
		"lower-case post?": withMethod("post"),
	} {
		resp, err := p.handleLogin(ctx, req)
		require.ErrorIs(t, err, ErrRedeemWithGET, name)
		assert.Nil(t, resp)
		assert.Equal(t, codes.InvalidArgument, status.Code(err))
		assert.Contains(t, err.Error(), "POST")
	}
	assert.Empty(t, bl.expires, "the link is still unused")

	// A POST through the gateway redeems it.
	resp, err := p.handleLogin(withMethod(http.MethodPost), req)
	require.NoError(t, err)
	assert.NotEmpty(t, resp.Token)

	// So does a GRPC call, which has no HTTP method.
	link, err = p.generateToken("user@example.com")
	require.NoError(t, err)
	req.Creds["token"] = link
	resp, err = p.handleLogin(base, req)
	require.NoError(t, err)
	assert.NotEmpty(t, resp.Token)
}

func TestMagicLinkPlugin_registersTheConfirmationPage(t *testing.T) {
	var p prefab.Plugin = newLinkPlugin()
	provider, ok := p.(prefab.OptionProvider)
	require.True(t, ok)
	assert.Len(t, provider.ServerOptions(), 1)
}

// linkSender records the messages the email plugin is asked to send. Unlike
// captureSender it can be used from a running server.
type linkSender struct {
	mu   sync.Mutex
	msgs []*email.Message
}

func (c *linkSender) Send(_ context.Context, msg *email.Message) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.msgs = append(c.msgs, msg)
	return nil
}

// lastLink returns the link in the most recent message, and who it went to.
func (c *linkSender) lastLink(t *testing.T) (link string, to []string) {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	require.NotEmpty(t, c.msgs, "no mail was sent")
	msg := c.msgs[len(c.msgs)-1]
	m := regexp.MustCompile(`href="([^"]+)"`).FindStringSubmatch(msg.HTML)
	require.NotNil(t, m, msg.HTML)
	return html.UnescapeString(m[1]), msg.To
}

// The whole flow against a real server with the real plugins: request a link,
// read it out of the email, have a "mail scanner" fetch it, fail to redeem it
// with a GET, then confirm it like a browser.
func TestMagicLink_confirmationFlowOverHTTP(t *testing.T) {
	bareConfig(t)
	setConfigForTest(t, "auth.signingKey", nil)
	setConfigForTest(t, "templates.dirs", []string{"../../templates/default"})
	setConfigForTest(t, "email.from", "noreply@example.com")
	setConfigForTest(t, "email.smtp.host", "smtp.invalid")
	setConfigForTest(t, "email.smtp.port", 587)
	setConfigForTest(t, "email.smtp.username", "user")
	setConfigForTest(t, "email.smtp.password", "pass")

	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := l.Addr().(*net.TCPAddr).Port
	require.NoError(t, l.Close())
	address := fmt.Sprintf("http://127.0.0.1:%d", port)
	setConfigForTest(t, "address", address)

	sender := &linkSender{}
	s := prefab.New(
		prefab.WithHost("127.0.0.1"),
		prefab.WithPort(port),
		prefab.WithPlugin(auth.Plugin(
			auth.WithSigningKey("5e7a9c1b3d2f4068b1d3f5a7c9e0b2d4f6a8c0e2b4d6f8a1"),
			auth.WithExpiration(time.Hour),
		)),
		prefab.WithPlugin(email.Plugin(email.WithSender(sender))),
		prefab.WithPlugin(templates.Plugin()),
		prefab.WithPlugin(newLinkPlugin()),
	)
	go func() { _ = s.Start() }()
	t.Cleanup(func() { _ = s.Shutdown() })

	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	require.Eventually(t, func() bool {
		resp, err := client.Get(address + "/api/auth/me")
		if err != nil {
			return false
		}
		resp.Body.Close()
		return true
	}, 5*time.Second, 20*time.Millisecond)

	do := func(method, target, contentType, body string, headers map[string]string) (*http.Response, string) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), method, target, strings.NewReader(body))
		require.NoError(t, err)
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		return resp, string(b)
	}

	// 1. Ask for a link.
	resp, body := do(http.MethodPost, address+"/api/auth/login", "application/json",
		`{"provider":"magiclink","creds":{"email":"user@example.com"}}`, map[string]string{"X-CSRF-Protection": "1"})
	require.Equal(t, http.StatusOK, resp.StatusCode, body)

	// 2. The emailed link is the confirmation page, not the login endpoint.
	link, to := sender.lastLink(t)
	assert.Equal(t, []string{"user@example.com"}, to)
	require.True(t, strings.HasPrefix(link, address+ConfirmPath+"?token="), link)
	u, err := url.Parse(link)
	require.NoError(t, err)
	token := u.Query().Get("token")
	require.NotEmpty(t, token)

	// 3. Something fetches the link, repeatedly. Nobody is signed in.
	for range 3 {
		resp, body = do(http.MethodGet, link, "", "", nil)
		require.Equal(t, http.StatusOK, resp.StatusCode, body)
		assertPageHeaders(t, resp)
		assert.Empty(t, identityCookiesOf(resp))
		assert.Contains(t, body, `<form method="post"`)
	}

	// 4. The pre-0.7 way of redeeming, a GET to the login endpoint, is refused
	// and does not use the link up.
	for _, extra := range []string{"", "&issue_token=true"} {
		resp, body = do(http.MethodGet,
			address+"/api/auth/login?provider=magiclink&creds[token]="+url.QueryEscape(token)+extra, "", "", nil)
		assert.Equal(t, http.StatusBadRequest, resp.StatusCode, body)
		assert.Contains(t, body, "cannot be redeemed with a GET request")
		assert.Empty(t, resp.Cookies())
	}

	// 5. A page on another site submits the link, in each of the ways a
	// request can look to the server. It has the link but not the cookie of a
	// browser that was shown the page, and nobody is signed in. (Before the
	// cookie existed, the rows without Sec-Fetch-Site were accepted when the
	// Origin was absent or "null", which a cross-site page can arrange.)
	open := func() (cookie *http.Cookie, nonce string) {
		t.Helper()
		page, html := do(http.MethodGet, link, "", "", nil)
		require.Equal(t, http.StatusOK, page.StatusCode, html)
		return pageNonce(t, page, html)
	}
	ownCookie, ownNonce := open()
	crossSite := []struct {
		headers  map[string]string
		accepted bool // with the cookie and field of the page
	}{
		{map[string]string{}, true},
		{map[string]string{"Origin": "null"}, true},
		{map[string]string{"Sec-Fetch-Site": "same-origin"}, true},
		{map[string]string{"Origin": address}, true},
		{map[string]string{"Origin": "https://evil.example"}, false},
		{map[string]string{"Sec-Fetch-Site": "cross-site"}, false},
		{map[string]string{"Sec-Fetch-Site": "same-site"}, false},
		{map[string]string{"Sec-Fetch-Site": "none"}, false},
		// This server's host under another scheme.
		{map[string]string{"Origin": fmt.Sprintf("https://127.0.0.1:%d", port)}, false},
	}
	for _, row := range crossSite {
		for _, contentType := range []string{"application/x-www-form-urlencoded", "text/plain", "multipart/form-data; boundary=x"} {
			resp, body = do(http.MethodPost, address+ConfirmPath, contentType, form(token), row.headers)
			assert.Contains(t, []int{http.StatusForbidden, http.StatusBadRequest}, resp.StatusCode, "%v %s: %s", row.headers, contentType, body)
			assert.Empty(t, identityCookiesOf(resp), "%v %s", row.headers, contentType)
			assert.Empty(t, resp.Header.Get("Location"), "%v %s", row.headers, contentType)
		}
		// The token in the query string, where a cross-site link could put it.
		resp, body = do(http.MethodPost, address+ConfirmPath+"?token="+url.QueryEscape(token), "application/x-www-form-urlencoded", "", row.headers)
		assert.Contains(t, []int{http.StatusForbidden, http.StatusBadRequest}, resp.StatusCode, "%v: %s", row.headers, body)
		assert.Empty(t, identityCookiesOf(resp), "%v", row.headers)

		// With the cookie, the rows that say "cross-site" are still refused.
		if !row.accepted {
			resp, body = do(http.MethodPost, address+ConfirmPath, "application/x-www-form-urlencoded",
				formWith(token, ownNonce), withCookie(row.headers, ownCookie))
			assert.Equal(t, http.StatusForbidden, resp.StatusCode, "%v: %s", row.headers, body)
			assert.Empty(t, identityCookiesOf(resp), "%v", row.headers)
		}
	}

	// The link survived every refused attempt: the page still offers it.
	resp, body = do(http.MethodGet, link, "", "", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, body)
	assert.Contains(t, body, `<form method="post"`)

	// With the cookie and field of the page, each of the other rows is
	// accepted. Each needs a link of its own.
	for _, row := range crossSite {
		if !row.accepted {
			continue
		}
		resp, body = do(http.MethodPost, address+"/api/auth/login", "application/json",
			`{"provider":"magiclink","creds":{"email":"row@example.com"}}`, map[string]string{"X-CSRF-Protection": "1"})
		require.Equal(t, http.StatusOK, resp.StatusCode, body)
		rowLink, _ := sender.lastLink(t)
		ru, err := url.Parse(rowLink)
		require.NoError(t, err)
		resp, body = do(http.MethodGet, rowLink, "", "", nil)
		require.Equal(t, http.StatusOK, resp.StatusCode, body)
		rowCookie, rowNonce := pageNonce(t, resp, body)

		resp, body = do(http.MethodPost, address+ConfirmPath, "application/x-www-form-urlencoded",
			form(ru.Query().Get("token")), row.headers)
		assert.Equal(t, http.StatusForbidden, resp.StatusCode, "%v without the cookie: %s", row.headers, body)
		assert.Empty(t, identityCookiesOf(resp), "%v without the cookie", row.headers)

		resp, body = do(http.MethodPost, address+ConfirmPath, "application/x-www-form-urlencoded",
			formWith(ru.Query().Get("token"), rowNonce), withCookie(row.headers, rowCookie))
		assert.Equal(t, http.StatusSeeOther, resp.StatusCode, "%v with the cookie: %s", row.headers, body)
		assert.Len(t, identityCookiesOf(resp), 1, "%v with the cookie", row.headers)
	}

	// 6. The user presses the button on the page they were shown.
	resp, body = do(http.MethodPost, address+ConfirmPath, "application/x-www-form-urlencoded", formWith(token, ownNonce),
		withCookie(map[string]string{"Sec-Fetch-Site": "same-origin", "Origin": "null"}, ownCookie))
	require.Equal(t, http.StatusSeeOther, resp.StatusCode, body)
	assert.Equal(t, "/", resp.Header.Get("Location"))
	assertPageHeaders(t, resp)
	require.Len(t, identityCookiesOf(resp), 1)
	cookie := identityCookiesOf(resp)[0]
	assert.Equal(t, "pf-id", cookie.Name)

	resp, body = do(http.MethodGet, address+"/api/auth/me", "", "", map[string]string{"Cookie": cookie.Name + "=" + cookie.Value})
	require.Equal(t, http.StatusOK, resp.StatusCode, body)
	assert.Contains(t, body, "user@example.com")

	// 7. The link is spent, for the page and for the login endpoint.
	resp, body = do(http.MethodPost, address+ConfirmPath, "application/x-www-form-urlencoded", form(token), sameOrigin)
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	assert.Contains(t, body, "already been used")
	resp, body = do(http.MethodPost, address+"/api/auth/login", "application/json",
		`{"provider":"magiclink","creds":{"token":"`+token+`"},"issue_token":true}`, map[string]string{"X-CSRF-Protection": "1"})
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	assert.Contains(t, body, "already been used")

	// 8. The redirect_uri flow: the frontend receives the token and exchanges
	// it with a POST.
	resp, body = do(http.MethodPost, address+"/api/auth/login", "application/json",
		`{"provider":"magiclink","creds":{"email":"other@example.com"},"redirect_uri":"/welcome"}`, map[string]string{"X-CSRF-Protection": "1"})
	require.Equal(t, http.StatusOK, resp.StatusCode, body)
	link, _ = sender.lastLink(t)
	u, err = url.Parse(link)
	require.NoError(t, err)
	assert.Equal(t, "/welcome", u.Path)
	resp, body = do(http.MethodPost, address+"/api/auth/login", "application/json",
		`{"provider":"magiclink","creds":{"token":"`+u.Query().Get("token")+`"},"issue_token":true}`, map[string]string{"X-CSRF-Protection": "1"})
	require.Equal(t, http.StatusOK, resp.StatusCode, body)
	var issued struct {
		Token string `json:"token"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &issued))
	assert.NotEmpty(t, issued.Token)
}
