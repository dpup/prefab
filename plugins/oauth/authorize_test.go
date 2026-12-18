package oauth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dpup/prefab"
	"github.com/dpup/prefab/errors"
	"github.com/dpup/prefab/internal/config"
	"github.com/dpup/prefab/logging"
	"github.com/dpup/prefab/plugins/auth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

const otherRedirectURI = "https://app.example.com/alt-callback"

// authorizeQuery returns a complete, valid authorization request.
func authorizeQuery(clientID string) url.Values {
	return url.Values{
		"client_id":             {clientID},
		"response_type":         {"code"},
		"redirect_uri":          {testRedirectURI},
		"scope":                 {"read"},
		"state":                 {"st4te"},
		"code_challenge":        {testChallenge},
		"code_challenge_method": {"S256"},
	}
}

func authorizeGET(p *OAuthPlugin, subject string, q url.Values, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, authorizePath+"?"+q.Encode(), nil).WithContext(testCtx(subject))
	for _, c := range cookies {
		req.AddCookie(c)
	}
	w := httptest.NewRecorder()
	p.authorizeHandler().ServeHTTP(w, req)
	return w
}

func authorizePOST(p *OAuthPlugin, subject, rawQuery string, body url.Values, cookies []*http.Cookie) *httptest.ResponseRecorder {
	target := authorizePath
	if rawQuery != "" {
		target += "?" + rawQuery
	}
	req := httptest.NewRequest(http.MethodPost, target, strings.NewReader(body.Encode())).WithContext(testCtx(subject))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range cookies {
		req.AddCookie(c)
	}
	w := httptest.NewRecorder()
	p.authorizeHandler().ServeHTTP(w, req)
	return w
}

var hiddenInput = regexp.MustCompile(`<input type="hidden" name="([^"]*)" value="([^"]*)">`)

// consentForm extracts the hidden fields of the built-in consent page, the
// way a browser would submit them.
func consentForm(t *testing.T, page *httptest.ResponseRecorder) url.Values {
	t.Helper()
	fields := url.Values{}
	for _, m := range hiddenInput.FindAllStringSubmatch(page.Body.String(), -1) {
		fields.Set(html.UnescapeString(m[1]), html.UnescapeString(m[2]))
	}
	require.NotEmpty(t, fields.Get(consentTokenField), "no consent form in response: %s", page.Body.String())
	return fields
}

func submitConsent(p *OAuthPlugin, subject string, fields url.Values, decision string, cookies []*http.Cookie) *httptest.ResponseRecorder {
	body := url.Values{}
	for k, v := range fields {
		body[k] = v
	}
	if decision != "" {
		body.Set(ConsentDecisionField, decision)
	}
	return authorizePOST(p, subject, "", body, cookies)
}

// submitConsentLogged is submitConsent with the request's log lines captured.
func submitConsentLogged(p *OAuthPlugin, logger logging.Logger, subject string, fields url.Values, decision string, cookies []*http.Cookie) *httptest.ResponseRecorder {
	body := url.Values{}
	for k, v := range fields {
		body[k] = v
	}
	body.Set(ConsentDecisionField, decision)
	req := httptest.NewRequest(http.MethodPost, authorizePath, strings.NewReader(body.Encode())).
		WithContext(logging.With(testCtx(subject), logger))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range cookies {
		req.AddCookie(c)
	}
	w := httptest.NewRecorder()
	p.authorizeHandler().ServeHTTP(w, req)
	return w
}

// redirectQuery returns the query of the response's Location.
func redirectQuery(t *testing.T, w *httptest.ResponseRecorder) url.Values {
	t.Helper()
	loc, err := url.Parse(w.Header().Get("Location"))
	require.NoError(t, err)
	return loc.Query()
}

// authorizeTestPlugin has a third-party confidential client, a third-party
// public client, a first-party client, and a second third-party client that
// shares a redirect URI with the first.
func authorizeTestPlugin(store TokenStore, mod func(*Builder)) *OAuthPlugin {
	if store == nil {
		store = NewMemoryTokenStore()
	}
	b := NewBuilder().
		WithClient(Client{
			ID: "web", Secret: "web-secret", Name: "Web App",
			RedirectURIs: []string{testRedirectURI, otherRedirectURI},
			Scopes:       []string{"read", "write"},
		}).
		WithClient(Client{ID: "other", Secret: "other-secret", Scopes: []string{"read", "write"}, RedirectURIs: []string{testRedirectURI}}).
		WithClient(Client{ID: "spa", Public: true, Scopes: []string{"read", "write"}, RedirectURIs: []string{testRedirectURI}}).
		WithClient(Client{ID: "first-party", Secret: "fp-secret", Trusted: true, Scopes: []string{"read", "write"}, RedirectURIs: []string{testRedirectURI}}).
		WithIssuer("https://auth.example.com").
		WithConsentSigningKey(testConsentKey).
		WithEnforcePKCE(true). // the default once prefab.New has loaded config defaults
		WithTokenStore(store)
	if mod != nil {
		mod(b)
	}
	return b.Build()
}

// assertNoCode fails if the response would deliver an authorization code or
// if the store was asked to create one.
func assertNoCode(t *testing.T, w *httptest.ResponseRecorder, store *recordingStore) {
	t.Helper()
	assert.NotContains(t, w.Header().Get("Location"), "code=")
	assert.Empty(t, store.values(), "an authorization code was written to the store")
}

func assertConsentPage(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Empty(t, w.Header().Get("Location"))
	assert.Contains(t, w.Body.String(), `name="consent_decision" value="approve"`)
}

// TestAuthorize_SignedInIsNotConsent is the regression test for the finding:
// a signed-in user's browser hitting /oauth/authorize for a third-party
// client must not yield a code.
func TestAuthorize_SignedInIsNotConsent(t *testing.T) {
	for _, clientID := range []string{"web", "other", "spa"} {
		t.Run(clientID, func(t *testing.T) {
			store := newRecordingStore()
			p := authorizeTestPlugin(store, nil)

			w := authorizeGET(p, "victim", authorizeQuery(clientID))
			assertConsentPage(t, w)
			assertNoCode(t, w, store)

			// The same request as a cross-site auto-submitted POST.
			w = authorizePOST(p, "victim", "", authorizeQuery(clientID), nil)
			assertConsentPage(t, w)
			assertNoCode(t, w, store)
		})
	}
}

func TestAuthorize_ConsentPage(t *testing.T) {
	p := authorizeTestPlugin(nil, nil)
	q := authorizeQuery("web")
	q.Set("scope", "read write")
	w := authorizeGET(p, "user-1", q)
	assertConsentPage(t, w)
	body := w.Body.String()

	t.Run("shows what is being approved", func(t *testing.T) {
		assert.Contains(t, body, "Web App")
		assert.Contains(t, body, "<code>web</code>")
		assert.Contains(t, body, "<code>read</code>")
		assert.Contains(t, body, "<code>write</code>")
		assert.Contains(t, body, "<code>"+testRedirectURI+"</code>")
		assert.Contains(t, body, "<code>user-1</code>")
		assert.NotContains(t, body, "web-secret")
		assert.NotContains(t, body, HashClientSecret("web-secret"))
	})

	t.Run("cannot be framed, cached or scripted", func(t *testing.T) {
		h := w.Header()
		assert.Equal(t, "DENY", h.Get("X-Frame-Options"))
		csp := h.Get("Content-Security-Policy")
		assert.Contains(t, csp, "frame-ancestors 'none'")
		assert.Contains(t, csp, "default-src 'none'")
		assert.NotContains(t, csp, "unsafe-inline")
		assert.Equal(t, "no-store", h.Get("Cache-Control"))
		assert.Equal(t, "no-referrer", h.Get("Referrer-Policy"))
		assert.Equal(t, "text/html; charset=utf-8", h.Get("Content-Type"))
		assert.NotContains(t, strings.ToLower(body), "<script")
		assert.NotRegexp(t, `(?i)\son[a-z]+\s*=`, body, "no inline event handlers")
		assert.NotContains(t, strings.ToLower(body), "javascript:")
	})

	t.Run("the hashed stylesheet matches the policy", func(t *testing.T) {
		m := regexp.MustCompile(`(?s)<style>(.*?)</style>`).FindStringSubmatch(body)
		require.Len(t, m, 2)
		sum := sha256.Sum256([]byte(m[1]))
		assert.Contains(t, w.Header().Get("Content-Security-Policy"),
			"style-src 'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+"'")
	})

	t.Run("form posts back to the authorize endpoint", func(t *testing.T) {
		assert.Contains(t, body, `<form method="post" action="/oauth/authorize">`)
		fields := consentForm(t, w)
		for name, want := range q {
			assert.Equal(t, want[0], fields.Get(name), name)
		}
	})

	t.Run("cookie is scoped and not script-readable", func(t *testing.T) {
		cookies := w.Result().Cookies()
		require.Len(t, cookies, 1)
		c := cookies[0]
		assert.Equal(t, consentCookieName, c.Name)
		assert.True(t, c.HttpOnly)
		assert.True(t, c.Secure, "issuer is https")
		assert.Equal(t, http.SameSiteLaxMode, c.SameSite)
		assert.Equal(t, authorizePath, c.Path)
		assert.NotContains(t, body, c.Value, "the cookie nonce must not appear in the page")
	})
}

func TestAuthorize_ConsentPageEscapesClientAndRequestData(t *testing.T) {
	const evil = `"><script>alert(1)</script><img src=x onerror=alert(2)>'&`
	p := authorizeTestPlugin(nil, nil)
	require.NoError(t, p.AddClient(Client{
		ID: "evil", Secret: "s", Name: "</title><script>alert('name')</script>", AllowAnyScope: true,
		RedirectURIs: []string{"https://evil.example/cb?x=\"><script>alert('uri')</script>"},
	}))

	q := authorizeQuery("evil")
	q.Set("redirect_uri", "https://evil.example/cb?x=\"><script>alert('uri')</script>")
	// A scope cannot contain a space, a double quote or a backslash; every
	// other printable character can reach the page through a client that is
	// allowed any scope.
	const evilScope = `<script>alert(1)</script><img/src=x/onerror=alert(2)>'&`
	q.Set("scope", evilScope)
	q.Set("state", evil)
	w := authorizeGET(p, `user"><script>alert('user')</script>`, q)
	assertConsentPage(t, w)
	body := w.Body.String()

	assert.NotContains(t, strings.ToLower(body), "<script")
	assert.NotContains(t, body, "<img")
	assert.NotContains(t, body, `"><`)

	// Escaping is lossless: the browser submits back exactly what was sent.
	fields := consentForm(t, w)
	assert.Equal(t, evil, fields.Get("state"))
	assert.Equal(t, evilScope, fields.Get("scope"))

	res := submitConsent(p, `user"><script>alert('user')</script>`, fields, ConsentApprove, w.Result().Cookies())
	require.Equal(t, http.StatusSeeOther, res.Code, res.Body.String())
	loc, err := url.Parse(res.Header().Get("Location"))
	require.NoError(t, err)
	assert.Equal(t, "evil.example", loc.Host)
	assert.Equal(t, evil, loc.Query().Get("state"), "state must round-trip unchanged")
	assert.NotEmpty(t, loc.Query().Get("code"))
}

func TestAuthorize_ApproveAndDeny(t *testing.T) {
	t.Run("approve issues a code bound to the request", func(t *testing.T) {
		store := newRecordingStore()
		p := authorizeTestPlugin(store, nil)
		page := authorizeGET(p, "user-1", authorizeQuery("web"))
		w := submitConsent(p, "user-1", consentForm(t, page), ConsentApprove, page.Result().Cookies())

		require.Equal(t, http.StatusSeeOther, w.Code)
		loc, err := url.Parse(w.Header().Get("Location"))
		require.NoError(t, err)
		assert.Equal(t, testRedirectURI, loc.Scheme+"://"+loc.Host+loc.Path)
		assert.Equal(t, "st4te", loc.Query().Get("state"))
		code := loc.Query().Get("code")
		require.NotEmpty(t, code)

		info, err := store.TokenStore.GetByCode(context.Background(), TokenDigest(code))
		require.NoError(t, err)
		assert.Equal(t, "web", info.ClientID)
		assert.Equal(t, "user-1", info.UserID)
		assert.Equal(t, "read", info.Scope)
		assert.Equal(t, testRedirectURI, info.RedirectURI)
		assert.Equal(t, testChallenge, info.CodeChallenge)
		assert.Equal(t, "S256", info.CodeChallengeMethod)

		// The consent cookie is consumed.
		cookies := w.Result().Cookies()
		require.Len(t, cookies, 1)
		assert.Equal(t, consentCookieName, cookies[0].Name)
		assert.Negative(t, cookies[0].MaxAge)
	})

	t.Run("deny reports access_denied and issues nothing", func(t *testing.T) {
		store := newRecordingStore()
		p := authorizeTestPlugin(store, nil)
		page := authorizeGET(p, "user-1", authorizeQuery("web"))
		w := submitConsent(p, "user-1", consentForm(t, page), ConsentDeny, page.Result().Cookies())

		require.Equal(t, http.StatusSeeOther, w.Code)
		loc, err := url.Parse(w.Header().Get("Location"))
		require.NoError(t, err)
		assert.Equal(t, "app.example.com", loc.Host)
		assert.Equal(t, "access_denied", loc.Query().Get("error"))
		assert.Equal(t, "st4te", loc.Query().Get("state"))
		assertNoCode(t, w, store)
	})

	// The server clears the cookie on use, but whoever replays the request
	// still has it. These resubmit the form together with the original cookie.
	t.Run("an approval cannot be submitted twice", func(t *testing.T) {
		store := newRecordingStore()
		p := authorizeTestPlugin(store, nil)
		page := authorizeGET(p, "user-1", authorizeQuery("web"))
		fields, cookies := consentForm(t, page), page.Result().Cookies()
		require.NotEmpty(t, cookies)
		w := submitConsent(p, "user-1", fields, ConsentApprove, cookies)
		require.Equal(t, http.StatusSeeOther, w.Code)
		require.Contains(t, w.Header().Get("Location"), "code=")
		issued := len(store.values())

		for range 3 {
			w = submitConsent(p, "user-1", fields, ConsentApprove, cookies)
			assertConsentPage(t, w)
			assert.Empty(t, w.Header().Get("Location"))
		}
		assert.Len(t, store.values(), issued, "no further code may be created from the same form")

		// The page shown instead carries a fresh form, which works.
		w = submitConsent(p, "user-1", consentForm(t, w), ConsentApprove, cookies)
		require.Equal(t, http.StatusSeeOther, w.Code)
	})

	t.Run("a denial cannot be turned into an approval with the same form", func(t *testing.T) {
		store := newRecordingStore()
		p := authorizeTestPlugin(store, nil)
		page := authorizeGET(p, "user-1", authorizeQuery("web"))
		fields, cookies := consentForm(t, page), page.Result().Cookies()
		w := submitConsent(p, "user-1", fields, ConsentDeny, cookies)
		require.Contains(t, w.Header().Get("Location"), "error=access_denied")

		w = submitConsent(p, "user-1", fields, ConsentApprove, cookies)
		assertConsentPage(t, w)
		assertNoCode(t, w, store)
		w = submitConsent(p, "user-1", fields, ConsentDeny, cookies)
		assertConsentPage(t, w)
	})

	t.Run("a submission that is not accepted does not use the form up", func(t *testing.T) {
		p := authorizeTestPlugin(nil, nil)
		page := authorizeGET(p, "user-1", authorizeQuery("web"))
		fields, cookies := consentForm(t, page), page.Result().Cookies()
		assertConsentPage(t, submitConsent(p, "user-1", fields, "maybe", cookies))
		assertConsentPage(t, submitConsent(p, "user-1", fields, ConsentApprove, nil))
		assertConsentPage(t, submitConsent(p, "someone-else", fields, ConsentApprove, cookies))
		w := submitConsent(p, "user-1", fields, ConsentApprove, cookies)
		require.Equal(t, http.StatusSeeOther, w.Code)
	})

	t.Run("the used-form set is bounded per user and refuses only that user", func(t *testing.T) {
		p := authorizeTestPlugin(nil, nil)
		logger := &captureLogger{Logger: logging.NewDevLogger()}
		clock := time.Now()
		p.consentUsed.now = func() time.Time { return clock }
		decide := func(user, decision string) *httptest.ResponseRecorder {
			page := authorizeGET(p, user, authorizeQuery("web"))
			return submitConsentLogged(p, logger, user, consentForm(t, page), decision, page.Result().Cookies())
		}

		// The victim opens a consent page before the flood.
		victimPage := authorizeGET(p, "victim", authorizeQuery("web"))

		// One signed-in user makes decisions as fast as it can: denials
		// count like approvals.
		for i := range consentUsedPerUser {
			decision := ConsentApprove
			if i%2 == 1 {
				decision = ConsentDeny
			}
			require.Equal(t, http.StatusSeeOther, decide("flooder", decision).Code, "decision %d", i)
		}
		assert.Equal(t, consentUsedPerUser, p.consentUsed.outstanding())

		// Over the limit: refused with a retry-later answer, not a consent
		// page, no code, and a log line of its own.
		page := authorizeGET(p, "flooder", authorizeQuery("web"))
		fields, cookies := consentForm(t, page), page.Result().Cookies()
		logger.warnings = nil
		w := submitConsentLogged(p, logger, "flooder", fields, ConsentApprove, cookies)
		assert.Equal(t, http.StatusTooManyRequests, w.Code)
		assert.Equal(t, strconv.Itoa(consentRetryAfter), w.Header().Get("Retry-After"))
		assert.Empty(t, w.Header().Get("Location"))
		assert.Equal(t, "no-store", w.Header().Get("Cache-Control"))
		assert.Empty(t, w.Result().Cookies(), "the consent cookie must survive so the form can be retried")
		require.Len(t, logger.warnings, 1)
		assert.Contains(t, logger.warnings[0], "too many recent consent decisions")
		assert.Contains(t, logger.warnings[0], "flooder")
		assert.NotContains(t, logger.warnings[0], "more than once")
		assert.Equal(t, consentUsedPerUser, p.consentUsed.outstanding(), "a refused decision adds nothing")

		// Everybody else is unaffected: the page opened earlier, and new ones.
		w = submitConsent(p, "victim", consentForm(t, victimPage), ConsentApprove, victimPage.Result().Cookies())
		require.Equal(t, http.StatusSeeOther, w.Code, "another user's decision was blocked")
		assert.NotEmpty(t, redirectQuery(t, w).Get("code"))
		require.Equal(t, http.StatusSeeOther, decide("someone-else", ConsentDeny).Code)

		// A replay is still told apart from a full set.
		logger.warnings = nil
		assertConsentPage(t, submitConsentLogged(p, logger, "victim", consentForm(t, victimPage), ConsentApprove, victimPage.Result().Cookies()))
		require.NotEmpty(t, logger.warnings)
		assert.Contains(t, logger.warnings[0], "more than once")
		assert.NotContains(t, logger.warnings[0], "too many")

		// The refused form was not used up. Once the flooder's earlier
		// decisions have aged out (the forms themselves expired sooner),
		// the same user can decide again, and the entries are gone.
		clock = clock.Add(consentTTL + 2*time.Minute + time.Second)
		require.Equal(t, http.StatusSeeOther, decide("flooder", ConsentApprove).Code)
		assert.Equal(t, 1, p.consentUsed.outstanding())
		assert.Len(t, p.consentUsed.owned, 1)
		assert.Len(t, p.consentUsed.queue[p.consentUsed.head:], 1)
	})

	t.Run("a refused decision can be resubmitted with the same form", func(t *testing.T) {
		p := authorizeTestPlugin(nil, nil)
		clock := time.Now()
		p.consentUsed.now = func() time.Time { return clock }
		for range consentUsedPerUser {
			page := authorizeGET(p, "user-1", authorizeQuery("web"))
			require.Equal(t, http.StatusSeeOther, submitConsent(p, "user-1", consentForm(t, page), ConsentDeny, page.Result().Cookies()).Code)
			clock = clock.Add(time.Second)
		}
		page := authorizeGET(p, "user-1", authorizeQuery("web"))
		fields, cookies := consentForm(t, page), page.Result().Cookies()
		require.Equal(t, http.StatusTooManyRequests, submitConsent(p, "user-1", fields, ConsentApprove, cookies).Code)
		// Only the guard's clock moves: the form itself has not expired.
		clock = clock.Add(consentTTL + 2*time.Minute)
		w := submitConsent(p, "user-1", fields, ConsentApprove, cookies)
		require.Equal(t, http.StatusSeeOther, w.Code)
		assert.NotEmpty(t, redirectQuery(t, w).Get("code"))
	})
}

// A claim must not cost more as the set grows: expiry pops a time-ordered
// queue instead of scanning every entry under the lock.
func TestOnceGuard(t *testing.T) {
	clock := time.Unix(1_700_000_000, 0)
	g := newOnceGuard(time.Minute, 3)
	g.now = func() time.Time { return clock }

	assert.Equal(t, claimed, g.claim("a", "k1"))
	assert.Equal(t, claimTaken, g.claim("a", "k1"))
	assert.Equal(t, claimTaken, g.claim("b", "k1"), "a key is single use whoever presents it")
	assert.Equal(t, claimed, g.claim("a", "k2"))
	clock = clock.Add(30 * time.Second)
	assert.Equal(t, claimed, g.claim("a", "k3"))
	assert.Equal(t, claimOwnerFull, g.claim("a", "k4"))
	assert.Equal(t, claimTaken, g.claim("a", "k1"), "a used key is reported as used even when the owner is full")
	assert.Equal(t, claimed, g.claim("b", "k4"), "another owner is not affected")

	// k1 and k2 expire; k3 does not.
	clock = clock.Add(31 * time.Second)
	assert.Equal(t, claimed, g.claim("a", "k5"))
	assert.Equal(t, claimed, g.claim("a", "k1"), "an expired key is forgotten")
	assert.Equal(t, claimOwnerFull, g.claim("a", "k6"))
	assert.Equal(t, claimTaken, g.claim("a", "k3"))

	// Everything expires; nothing is left behind.
	clock = clock.Add(time.Hour)
	assert.Equal(t, claimed, g.claim("c", "k7"))
	assert.Equal(t, 1, g.outstanding())
	assert.Equal(t, map[string]int{"c": 1}, g.owned)
	assert.Len(t, g.queue, 1)
	assert.Zero(t, g.head)

	// Without a cap (authorization codes) owners are not tracked.
	u := newOnceGuard(time.Minute, 0)
	for i := range 1000 {
		require.Equal(t, claimed, u.claim("", strconv.Itoa(i)))
	}
	assert.Equal(t, claimTaken, u.claim("", "7"))
	assert.Empty(t, u.owned)

	// Many entries, many claims: quick, because no claim scans the set.
	// (The scan this replaces took over a millisecond per claim at 100,000
	// entries, all under one lock.)
	big := newOnceGuard(time.Hour, 50)
	start := time.Now()
	for i := range 200_000 {
		require.Equal(t, claimed, big.claim("user-"+strconv.Itoa(i/50), strconv.Itoa(i)))
	}
	assert.Less(t, time.Since(start), 2*time.Second)
	assert.Equal(t, 200_000, big.outstanding())
}

// TestAuthorize_ConsentForgery covers the ways an approval might be faked or
// reused. Every case must end with the consent page and no code.
func TestAuthorize_ConsentForgery(t *testing.T) {
	type attempt struct {
		store *recordingStore
		p     *OAuthPlugin
		// What the victim's browser legitimately holds for the "web" request.
		fields  url.Values
		cookies []*http.Cookie
	}
	setup := func(t *testing.T) attempt {
		store := newRecordingStore()
		p := authorizeTestPlugin(store, nil)
		page := authorizeGET(p, "victim", authorizeQuery("web"))
		return attempt{store, p, consentForm(t, page), page.Result().Cookies()}
	}
	withDecision := func(fields url.Values) url.Values {
		out := url.Values{}
		for k, v := range fields {
			out[k] = v
		}
		out.Set(ConsentDecisionField, ConsentApprove)
		return out
	}

	t.Run("GET carrying a valid approval", func(t *testing.T) {
		a := setup(t)
		w := authorizeGET(a.p, "victim", withDecision(a.fields), a.cookies...)
		assertConsentPage(t, w)
		assertNoCode(t, w, a.store)
	})

	t.Run("POST with the approval in the query string", func(t *testing.T) {
		a := setup(t)
		w := authorizePOST(a.p, "victim", withDecision(a.fields).Encode(), url.Values{}, a.cookies)
		assertConsentPage(t, w)
		assertNoCode(t, w, a.store)
	})

	t.Run("POST with the token in the query and the decision in the body", func(t *testing.T) {
		a := setup(t)
		w := authorizePOST(a.p, "victim", a.fields.Encode(), url.Values{ConsentDecisionField: {ConsentApprove}}, a.cookies)
		assertConsentPage(t, w)
		assertNoCode(t, w, a.store)
	})

	t.Run("no token", func(t *testing.T) {
		a := setup(t)
		a.fields.Del(consentTokenField)
		w := submitConsent(a.p, "victim", a.fields, ConsentApprove, a.cookies)
		assertConsentPage(t, w)
		assertNoCode(t, w, a.store)
	})

	t.Run("no cookie (cross-site POST)", func(t *testing.T) {
		a := setup(t)
		w := submitConsent(a.p, "victim", a.fields, ConsentApprove, nil)
		assertConsentPage(t, w)
		assertNoCode(t, w, a.store)
	})

	t.Run("garbage and unsigned cookies", func(t *testing.T) {
		for _, v := range []string{"x", "_", "00_00", prefab.GenerateCSRFToken([]byte("some other key"))} {
			a := setup(t)
			w := submitConsent(a.p, "victim", a.fields, ConsentApprove, []*http.Cookie{{Name: consentCookieName, Value: v}})
			assertConsentPage(t, w)
			assertNoCode(t, w, a.store)
		}
	})

	t.Run("attacker's own token and cookie replayed in the victim's session", func(t *testing.T) {
		a := setup(t)
		page := authorizeGET(a.p, "attacker", authorizeQuery("web"))
		w := submitConsent(a.p, "victim", consentForm(t, page), ConsentApprove, page.Result().Cookies())
		assertConsentPage(t, w)
		assertNoCode(t, w, a.store)
	})

	t.Run("attacker's token with the victim's cookie", func(t *testing.T) {
		a := setup(t)
		page := authorizeGET(a.p, "attacker", authorizeQuery("web"))
		w := submitConsent(a.p, "victim", consentForm(t, page), ConsentApprove, a.cookies)
		assertConsentPage(t, w)
		assertNoCode(t, w, a.store)
	})

	t.Run("victim's token with a different valid cookie (same user, other browser)", func(t *testing.T) {
		a := setup(t)
		page := authorizeGET(a.p, "victim", authorizeQuery("web"))
		w := submitConsent(a.p, "victim", a.fields, ConsentApprove, page.Result().Cookies())
		assertConsentPage(t, w)
		assertNoCode(t, w, a.store)
	})

	t.Run("approval replayed for a different request", func(t *testing.T) {
		challenge2 := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
		changes := map[string]url.Values{
			"another client":        {"client_id": {"other"}},
			"a trusted client":      {"client_id": {"first-party"}},
			"another redirect URI":  {"redirect_uri": {otherRedirectURI}},
			"wider scope":           {"scope": {"read write"}},
			"different scope":       {"scope": {"write"}},
			"no scope":              {"scope": {""}},
			"different state":       {"state": {"attacker-state"}},
			"no state":              {"state": {""}},
			"different challenge":   {"code_challenge": {challenge2}},
			"no challenge":          {"code_challenge": {""}, "code_challenge_method": {""}},
			"scope moved to state":  {"scope": {""}, "state": {"readst4te"}},
			"state moved to scope":  {"scope": {"readst4te"}, "state": {""}},
			"challenge into state":  {"state": {"st4te" + testChallenge}, "code_challenge": {""}, "code_challenge_method": {""}},
			"split client/redirect": {"client_id": {"webhttps"}, "redirect_uri": {"://app.example.com/callback"}},
		}
		for name, change := range changes {
			t.Run(name, func(t *testing.T) {
				a := setup(t)
				for k, v := range change {
					if v[0] == "" {
						a.fields.Del(k)
					} else {
						a.fields[k] = v
					}
				}
				w := submitConsent(a.p, "victim", a.fields, ConsentApprove, a.cookies)
				// "a trusted client" needs no consent and gets its own code;
				// everything else must not turn the approval into a code.
				if name == "a trusted client" {
					return
				}
				assert.NotContains(t, w.Header().Get("Location"), "code=")
				assert.Empty(t, a.store.values())
			})
		}
	})

	t.Run("expired and far-future tokens", func(t *testing.T) {
		a := setup(t)
		key := a.p.consentSigningKey()
		nonce := a.cookies[0].Value
		params, ok := parseAuthorizeParams(authorizeQuery("web"))
		require.True(t, ok)

		fresh := consentToken(key, "form-1", nonce, "victim", params, time.Now().Add(time.Minute))
		assert.True(t, verifyConsentToken(key, fresh, nonce, "victim", params, time.Now()), "control")

		for name, exp := range map[string]time.Time{
			"expired":    time.Now().Add(-time.Second),
			"far future": time.Now().Add(24 * time.Hour),
		} {
			a.fields.Set(consentTokenField, consentToken(key, "form-1", nonce, "victim", params, exp))
			w := submitConsent(a.p, "victim", a.fields, ConsentApprove, a.cookies)
			assertConsentPage(t, w)
			assertNoCode(t, w, a.store)
			_ = name
		}
	})

	t.Run("tampered and malformed tokens", func(t *testing.T) {
		a := setup(t)
		good := a.fields.Get(consentTokenField)
		parts := strings.Split(good, ".")
		require.Len(t, parts, 3)
		exp, id, mac := parts[0], parts[1], parts[2]
		for _, tok := range []string{
			"", ".", "..", exp, exp + ".", exp + "." + id, exp + "." + mac, "." + id + "." + mac, mac,
			"9999999999." + id + "." + mac, exp + "." + id + "." + mac + "A", exp + ".." + mac,
			exp + "." + id + "x." + mac, exp + "." + id + "." + strings.ToUpper(mac), "x." + id + "." + mac,
			good + "." + good, exp + "." + id + "." + mac + ".",
		} {
			a.fields.Set(consentTokenField, tok)
			w := submitConsent(a.p, "victim", a.fields, ConsentApprove, a.cookies)
			assert.NotContains(t, w.Header().Get("Location"), "code=", "token %q", tok)
			assert.Empty(t, a.store.values(), "token %q", tok)
		}
	})

	t.Run("unknown or repeated decision", func(t *testing.T) {
		for _, decision := range [][]string{{"yes"}, {"APPROVE"}, {"approve "}, {"deny", "approve"}, {"approve", "approve"}} {
			a := setup(t)
			body := withDecision(a.fields)
			body[ConsentDecisionField] = decision
			w := authorizePOST(a.p, "victim", "", body, a.cookies)
			assertConsentPage(t, w)
			assertNoCode(t, w, a.store)
		}
	})

	t.Run("token from an instance with a different key", func(t *testing.T) {
		a := setup(t)
		p2 := authorizeTestPlugin(nil, func(b *Builder) { b.WithConsentSigningKey([]byte("another instance's consent key 1234")) })
		page := authorizeGET(p2, "victim", authorizeQuery("web"))
		w := submitConsent(a.p, "victim", consentForm(t, page), ConsentApprove, page.Result().Cookies())
		assertConsentPage(t, w)
		assertNoCode(t, w, a.store)
	})

	t.Run("signed out between prompt and decision", func(t *testing.T) {
		a := setup(t)
		w := submitConsent(a.p, "", a.fields, ConsentApprove, a.cookies)
		assert.Contains(t, w.Header().Get("Location"), "error=access_denied")
		assertNoCode(t, w, a.store)
	})
}

func TestAuthorize_ConsentSigningKey(t *testing.T) {
	shared := func(b *Builder) { b.WithConsentSigningKey([]byte("a shared consent signing key 123")) }
	p1 := authorizeTestPlugin(nil, shared)
	p2 := authorizeTestPlugin(nil, shared)

	page := authorizeGET(p1, "user-1", authorizeQuery("web"))
	w := submitConsent(p2, "user-1", consentForm(t, page), ConsentApprove, page.Result().Cookies())
	require.Equal(t, http.StatusSeeOther, w.Code, "instances sharing a key accept each other's consent forms")
	assert.Contains(t, w.Header().Get("Location"), "code=")

	t.Run("is not the CSRF key itself", func(t *testing.T) {
		base := []byte("a shared consent signing key 123")
		assert.NotEqual(t, base, p1.consentSigningKey())
		// A general prefab CSRF token signed with the base key is not a
		// valid consent nonce.
		c := []*http.Cookie{{Name: consentCookieName, Value: prefab.GenerateCSRFToken(base)}}
		req := httptest.NewRequest(http.MethodGet, authorizePath, nil)
		req.AddCookie(c[0])
		_, ok := p1.consentNonce(req)
		assert.False(t, ok)
	})

	t.Run("an empty key from the option fails startup", func(t *testing.T) {
		for _, empty := range [][]byte{nil, {}} {
			p := authorizeTestPlugin(nil, func(b *Builder) { b.WithConsentSigningKey(empty) })
			err := initPlugin(p)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "WithConsentSigningKey")
		}
	})

	t.Run("without a key nothing is asked and nothing is issued", func(t *testing.T) {
		store := newRecordingStore()
		p := NewBuilder().
			WithClient(Client{ID: "web", Secret: "web-secret", Scopes: []string{"read", "write"}, RedirectURIs: []string{testRedirectURI}}).
			WithIssuer("https://auth.example.com").WithEnforcePKCE(true).WithTokenStore(store).
			Build() // Init, which resolves the key, has not run.
		w := authorizeGET(p, "user-1", authorizeQuery("web"))
		assert.Contains(t, w.Header().Get("Location"), "error=server_error")
		assert.NotContains(t, w.Body.String(), consentTokenField)
		assertNoCode(t, w, store)
	})
}

// unsetConfig removes a config key for the test, so that Config.Exists is
// false, and restores whatever was there.
func unsetConfig(t *testing.T, key string) {
	t.Helper()
	existed, orig := prefab.Config.Exists(key), prefab.Config.String(key)
	prefab.Config.Delete(key)
	t.Cleanup(func() {
		prefab.Config.Delete(key)
		if existed {
			require.NoError(t, prefab.Config.Set(key, orig))
		}
	})
}

func setConfigUntilCleanup(t *testing.T, key, value string) {
	t.Helper()
	unsetConfig(t, key)
	require.NoError(t, prefab.Config.Set(key, value))
}

// TestInit_ConsentSigningKey covers where Init takes the consent key from.
// That the server's effective CSRF key is used, including one set with
// prefab.WithCSRFSigningKey, needs a server: see TestE2E_ConsentKey.
func TestInit_ConsentSigningKey(t *testing.T) {
	build := func(mod func(*Builder)) *OAuthPlugin {
		b := NewBuilder().WithIssuer("https://auth.example.com")
		if mod != nil {
			mod(b)
		}
		return b.Build()
	}

	t.Run("the option wins over the config key", func(t *testing.T) {
		setConfigUntilCleanup(t, "oauth.consentSigningKey", "consent key from the configuration 123")
		p := build(func(b *Builder) { b.WithConsentSigningKey([]byte("consent key from the option 0123456789")) })
		require.NoError(t, initPlugin(p))
		assert.Equal(t, deriveConsentKey([]byte("consent key from the option 0123456789")), p.consentSigningKey())
	})

	t.Run("the config key is used and derived from", func(t *testing.T) {
		setConfigUntilCleanup(t, "oauth.consentSigningKey", "consent key from the configuration 123")
		p := build(nil)
		require.NoError(t, initPlugin(p))
		assert.Equal(t, deriveConsentKey([]byte("consent key from the configuration 123")), p.consentSigningKey())
		assert.NotEqual(t, []byte("consent key from the configuration 123"), p.consentSigningKey())
	})

	t.Run("a config key that is set but blank fails startup", func(t *testing.T) {
		for _, blank := range []string{"", "   "} {
			setConfigUntilCleanup(t, "oauth.consentSigningKey", blank)
			err := initPlugin(build(nil))
			require.Error(t, err, "%q", blank)
			assert.Contains(t, err.Error(), "oauth.consentSigningKey")
		}
	})

	t.Run("a config key that is short or a placeholder fails startup", func(t *testing.T) {
		for _, weak := range []string{"too-short", "changeme-changeme-changeme-changeme"} {
			unsetConfig(t, consentSigningKeyConfig)
			require.NoError(t, prefab.Config.Set(consentSigningKeyConfig, weak))
			err := initPlugin(build(nil))
			require.Error(t, err, "%q", weak)
			assert.Contains(t, err.Error(), "oauth.consentSigningKey")
			assert.Contains(t, err.Error(), "PF__OAUTH__CONSENT_SIGNING_KEY")
			assert.NotContains(t, err.Error(), weak)
		}
	})

	t.Run("with no source at all startup fails and the error names every source", func(t *testing.T) {
		unsetConfig(t, "oauth.consentSigningKey")
		setConfig(t, "server.ephemeralSigningKeys", "false")
		// initPlugin passes a context without a server, so there is no CSRF key.
		// What the clients are makes no difference: the key is always required.
		for name, mod := range map[string]func(*Builder){
			"no clients": nil,
			"a client that is asked": func(b *Builder) {
				b.WithClient(Client{ID: "third", Secret: "s", RedirectURIs: []string{testRedirectURI}})
			},
			"only a trusted client": func(b *Builder) {
				b.WithClient(Client{ID: "first", Secret: "s", Trusted: true, RedirectURIs: []string{testRedirectURI}})
			},
			"only client-credentials use":  func(b *Builder) { b.WithClient(Client{ID: "machine", Secret: "s", Scopes: []string{"read"}}) },
			"a custom consent page is set": func(b *Builder) { b.WithConsentPage(func(http.ResponseWriter, *http.Request, ConsentRequest) {}) },
		} {
			p := build(mod)
			err := initPlugin(p)
			require.Error(t, err, name)
			assert.Equal(t, codes.FailedPrecondition, errors.Code(err), name)
			assert.Empty(t, p.consentSigningKey(), "%s: no key may be left in place", name)
			for _, want := range []string{
				"OAuth consent signing key is not set",
				"oauth.consentSigningKey", "PF__OAUTH__CONSENT_SIGNING_KEY", "oauth.WithConsentSigningKey",
				"server.csrfSigningKey", "PF__SERVER__CSRF_SIGNING_KEY", "prefab.WithCSRFSigningKey",
				"prefab.WithEphemeralSigningKeys()", "server.ephemeralSigningKeys",
			} {
				assert.Contains(t, err.Error(), want, name)
			}
		}
	})

	t.Run("with the development opt-in a random key is used on a loopback address", func(t *testing.T) {
		unsetConfig(t, "oauth.consentSigningKey")
		setConfig(t, "server.ephemeralSigningKeys", "true")
		setConfig(t, "address", "http://localhost:8000")
		p1, p2 := build(nil), build(nil)
		require.NoError(t, initPlugin(p1))
		require.NoError(t, initPlugin(p2))
		assert.Len(t, p1.consentSigningKey(), 32)
		assert.NotEqual(t, p1.consentSigningKey(), p2.consentSigningKey(), "random per plugin, never a fixed key")
	})

	t.Run("the development opt-in is refused on an address that is not loopback", func(t *testing.T) {
		unsetConfig(t, "oauth.consentSigningKey")
		setConfig(t, "server.ephemeralSigningKeys", "true")
		setConfig(t, "address", "https://auth.example.com")
		p := build(nil)
		err := initPlugin(p)
		require.Error(t, err)
		assert.Empty(t, p.consentSigningKey())
		for _, want := range []string{
			"not a loopback address", "oauth.consentSigningKey", "oauth.WithConsentSigningKey",
			"server.csrfSigningKey", "prefab.WithCSRFSigningKey",
		} {
			assert.Contains(t, err.Error(), want)
		}
	})

	t.Run("a supplied key is enough without the opt-in, on any address", func(t *testing.T) {
		unsetConfig(t, "oauth.consentSigningKey")
		setConfig(t, "server.ephemeralSigningKeys", "false")
		setConfig(t, "address", "https://auth.example.com")
		p := build(func(b *Builder) { b.WithConsentSigningKey(testConsentKey) })
		require.NoError(t, initPlugin(p))
		assert.Equal(t, deriveConsentKey(testConsentKey), p.consentSigningKey())

		// unsetConfig above removes the key again when the test ends.
		require.NoError(t, prefab.Config.Set(consentSigningKeyConfig, "consent key from the configuration 123"))
		p = build(nil)
		require.NoError(t, initPlugin(p))
		assert.Equal(t, deriveConsentKey([]byte("consent key from the configuration 123")), p.consentSigningKey())
	})
}

func TestAuthorize_TrustedClientSkipsConsent(t *testing.T) {
	p := authorizeTestPlugin(nil, nil)
	w := authorizeGET(p, "user-1", authorizeQuery("first-party"))
	require.Equal(t, http.StatusFound, w.Code, w.Body.String())
	loc, err := url.Parse(w.Header().Get("Location"))
	require.NoError(t, err)
	assert.NotEmpty(t, loc.Query().Get("code"))
	assert.Equal(t, "st4te", loc.Query().Get("state"))
	assert.Equal(t, "no-store", w.Header().Get("Cache-Control"))

	t.Run("but still requires a signed-in user", func(t *testing.T) {
		w := authorizeGET(p, "", authorizeQuery("first-party"))
		require.Equal(t, http.StatusFound, w.Code)
		assert.Contains(t, w.Header().Get("Location"), "error=access_denied")
		assert.NotContains(t, w.Header().Get("Location"), "code=")
	})

	t.Run("a store that does not persist the flag yields untrusted clients", func(t *testing.T) {
		var c Client
		assert.False(t, c.Trusted, "the zero value must be the safe one")
	})
}

func TestAuthorize_CustomConsentPage(t *testing.T) {
	var got ConsentRequest
	var headers http.Header
	p := authorizeTestPlugin(nil, func(b *Builder) {
		b.WithConsentPage(func(w http.ResponseWriter, _ *http.Request, c ConsentRequest) {
			got = c
			headers = w.Header().Clone()
			w.WriteHeader(http.StatusTeapot)
		})
	})
	q := authorizeQuery("web")
	q.Set("scope", "read write")
	w := authorizeGET(p, "user-1", q)

	require.Equal(t, http.StatusTeapot, w.Code)
	assert.Equal(t, "web", got.Client.ID)
	assert.Equal(t, "Web App", got.Client.Name)
	assert.Empty(t, got.Client.Secret, "the client secret must not be handed to the page")
	assert.Equal(t, "user-1", got.UserID)
	assert.Equal(t, []string{"read", "write"}, got.Scopes)
	assert.Equal(t, testRedirectURI, got.RedirectURI)
	assert.Equal(t, authorizePath, got.FormAction)
	assert.Equal(t, "DENY", headers.Get("X-Frame-Options"))
	assert.Contains(t, headers.Get("Content-Security-Policy"), "frame-ancestors 'none'")
	assert.Equal(t, "no-store", headers.Get("Cache-Control"))

	// Submitting the fields the page was given, plus a decision, approves.
	fields := url.Values{}
	for k, v := range got.FormFields {
		fields.Set(k, v)
	}
	res := submitConsent(p, "user-1", fields, ConsentApprove, w.Result().Cookies())
	require.Equal(t, http.StatusSeeOther, res.Code, res.Body.String())
	assert.Contains(t, res.Header().Get("Location"), "code=")
}

func TestAuthorize_UserAuthorizationHandler(t *testing.T) {
	t.Run("can redirect to login; nothing else is written", func(t *testing.T) {
		store := newRecordingStore()
		p := authorizeTestPlugin(store, func(b *Builder) {
			b.WithUserAuthorizationHandler(func(w http.ResponseWriter, r *http.Request) (string, error) {
				http.Redirect(w, r, "/login", http.StatusFound)
				return "", nil
			})
		})
		w := authorizeGET(p, "", authorizeQuery("web"))
		assert.Equal(t, http.StatusFound, w.Code)
		assert.Equal(t, "/login", w.Header().Get("Location"))
		assertNoCode(t, w, store)
	})

	t.Run("resolving a user does not bypass consent", func(t *testing.T) {
		store := newRecordingStore()
		p := authorizeTestPlugin(store, func(b *Builder) {
			b.WithUserAuthorizationHandler(func(http.ResponseWriter, *http.Request) (string, error) {
				return "handler-user", nil
			})
		})
		w := authorizeGET(p, "", authorizeQuery("web"))
		assertConsentPage(t, w)
		assertNoCode(t, w, store)
		assert.Contains(t, w.Body.String(), "handler-user")

		res := submitConsent(p, "", consentForm(t, w), ConsentApprove, w.Result().Cookies())
		require.Equal(t, http.StatusSeeOther, res.Code)
		assert.Contains(t, res.Header().Get("Location"), "code=")
	})

	t.Run("is not consulted before the client and redirect URI are validated", func(t *testing.T) {
		called := false
		p := authorizeTestPlugin(nil, func(b *Builder) {
			b.WithUserAuthorizationHandler(func(http.ResponseWriter, *http.Request) (string, error) {
				called = true
				return "u", nil
			})
		})
		q := authorizeQuery("web")
		q.Set("redirect_uri", "https://evil.example/cb")
		w := authorizeGET(p, "", q)
		assert.Equal(t, http.StatusBadRequest, w.Code)
		assert.False(t, called)
	})
}

// TestAuthorize_NeverRedirectsToUnregisteredURI covers the open redirect
// found while verifying the consent finding: go-oauth2 redirected errors to
// whatever redirect_uri the request carried, before validating it.
func TestAuthorize_NeverRedirectsToUnregisteredURI(t *testing.T) {
	p := authorizeTestPlugin(nil, nil)
	require.NoError(t, p.AddClient(Client{
		ID: "query-client", Secret: "s", Scopes: []string{"read"}, RedirectURIs: []string{"https://app.example.com/cb?tenant=1"},
	}))

	cases := map[string]url.Values{
		"unknown client":             {"client_id": {"nope"}, "redirect_uri": {"https://evil.example/cb"}},
		"no client":                  {"client_id": {""}, "redirect_uri": {"https://evil.example/cb"}},
		"unregistered host":          {"redirect_uri": {"https://evil.example/cb"}},
		"missing redirect_uri":       {"redirect_uri": {""}},
		"prefix of registered":       {"redirect_uri": {"https://app.example.com/call"}},
		"registered as prefix":       {"redirect_uri": {testRedirectURI + "/extra"}},
		"registered plus query":      {"redirect_uri": {testRedirectURI + "?next=https://evil.example"}},
		"registered plus fragment":   {"redirect_uri": {testRedirectURI + "#x"}},
		"trailing slash":             {"redirect_uri": {testRedirectURI + "/"}},
		"host suffix":                {"redirect_uri": {"https://app.example.com.evil.example/callback"}},
		"host prefix":                {"redirect_uri": {"https://evilapp.example.com/callback"}},
		"userinfo trick":             {"redirect_uri": {"https://app.example.com@evil.example/callback"}},
		"different case host":        {"redirect_uri": {"https://APP.example.com/callback"}},
		"different case path":        {"redirect_uri": {"https://app.example.com/Callback"}},
		"http downgrade":             {"redirect_uri": {"http://app.example.com/callback"}},
		"explicit default port":      {"redirect_uri": {"https://app.example.com:443/callback"}},
		"dot segments":               {"redirect_uri": {"https://app.example.com/x/../callback"}},
		"percent-encoded":            {"redirect_uri": {"https://app.example.com/%63allback"}},
		"backslash":                  {"redirect_uri": {`https://app.example.com\@evil.example/callback`}},
		"newline-joined list":        {"redirect_uri": {testRedirectURI + "\n" + otherRedirectURI}},
		"leading space":              {"redirect_uri": {" " + testRedirectURI}},
		"scheme-relative":            {"redirect_uri": {"//evil.example/cb"}},
		"another client's URI":       {"client_id": {"query-client"}, "redirect_uri": {testRedirectURI}},
		"registered query, reorderd": {"client_id": {"query-client"}, "redirect_uri": {"https://app.example.com/cb?tenant=1&x=1"}},
	}
	for name, change := range cases {
		for _, subject := range []string{"", "user-1"} {
			t.Run(name+"/signed-in="+subject, func(t *testing.T) {
				q := authorizeQuery("web")
				for k, v := range change {
					q[k] = v
				}
				// Also with otherwise-invalid parameters, which must not
				// cause an error redirect either.
				for _, extra := range []url.Values{{}, {"response_type": {"token"}}, {"scope": {"nope"}}, {"code_challenge": {"short"}}} {
					for k, v := range extra {
						q[k] = v
					}
					w := authorizeGET(p, subject, q)
					assert.Equal(t, http.StatusBadRequest, w.Code)
					assert.Empty(t, w.Header().Get("Location"))
					assert.Equal(t, "application/json", w.Header().Get("Content-Type"))
					assert.NotContains(t, w.Body.String(), "evil.example", "the URI must not be reflected")
				}
			})
		}
	}

	t.Run("exact match including query is accepted", func(t *testing.T) {
		q := authorizeQuery("query-client")
		q.Set("redirect_uri", "https://app.example.com/cb?tenant=1")
		w := authorizeGET(p, "", q)
		require.Equal(t, http.StatusFound, w.Code)
		loc, err := url.Parse(w.Header().Get("Location"))
		require.NoError(t, err)
		assert.Equal(t, "1", loc.Query().Get("tenant"), "the registered query is preserved")
		assert.Equal(t, "access_denied", loc.Query().Get("error"))
	})

	t.Run("a store with a malformed registered URI cannot be matched", func(t *testing.T) {
		bad := &Client{ID: "c", RedirectURIs: []string{"https://app.example.com/cb\nhttps://evil.example", "/relative"}}
		assert.False(t, isRegisteredRedirectURI(bad, "https://app.example.com/cb\nhttps://evil.example"))
		assert.False(t, isRegisteredRedirectURI(bad, "/relative"))
		assert.False(t, isRegisteredRedirectURI(bad, ""))
	})
}

func TestAuthorize_ErrorsGoToTheRegisteredURIWithState(t *testing.T) {
	p := authorizeTestPlugin(nil, nil)
	cases := []struct {
		name, client, subject string
		change                url.Values
		wantError             string
	}{
		{"implicit response type", "web", "user-1", url.Values{"response_type": {"token"}}, "unsupported_response_type"},
		{"missing response type", "web", "user-1", url.Values{"response_type": {""}}, "unsupported_response_type"},
		{"scope outside the allowlist", "web", "user-1", url.Values{"scope": {"read admin"}}, "invalid_scope"},
		{"not signed in", "web", "", nil, "access_denied"},
		{"public client without PKCE", "spa", "user-1", url.Values{"code_challenge": {""}, "code_challenge_method": {""}}, "invalid_request"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			q := authorizeQuery(c.client)
			for k, v := range c.change {
				q[k] = v
			}
			w := authorizeGET(p, c.subject, q)
			require.Equal(t, http.StatusFound, w.Code, w.Body.String())
			loc, err := url.Parse(w.Header().Get("Location"))
			require.NoError(t, err)
			assert.Equal(t, testRedirectURI, loc.Scheme+"://"+loc.Host+loc.Path)
			assert.Equal(t, c.wantError, loc.Query().Get("error"))
			assert.Equal(t, "st4te", loc.Query().Get("state"))
			assert.Empty(t, loc.Query().Get("code"))
		})
	}
}

func TestAuthorize_RequestShape(t *testing.T) {
	p := authorizeTestPlugin(nil, nil)

	t.Run("repeated parameters are rejected", func(t *testing.T) {
		for _, name := range authorizeParamNames {
			q := authorizeQuery("first-party")
			q.Add(name, q.Get(name))
			w := authorizeGET(p, "user-1", q)
			assert.Equal(t, http.StatusBadRequest, w.Code, name)
			assert.Empty(t, w.Header().Get("Location"), name)
		}
	})

	t.Run("a parameter split across query and body is rejected", func(t *testing.T) {
		body := authorizeQuery("first-party")
		w := authorizePOST(p, "user-1", "redirect_uri="+url.QueryEscape(otherRedirectURI), body, nil)
		assert.Equal(t, http.StatusBadRequest, w.Code)
	})

	t.Run("other methods are rejected", func(t *testing.T) {
		for _, m := range []string{http.MethodPut, http.MethodDelete, http.MethodHead, http.MethodOptions} {
			req := httptest.NewRequest(m, authorizePath+"?"+authorizeQuery("first-party").Encode(), nil).WithContext(testCtx("user-1"))
			w := httptest.NewRecorder()
			p.authorizeHandler().ServeHTTP(w, req)
			assert.Equal(t, http.StatusMethodNotAllowed, w.Code, m)
			assert.Empty(t, w.Header().Get("Location"), m)
		}
	})

	t.Run("an unparseable query is rejected", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, authorizePath+"?"+authorizeQuery("first-party").Encode()+"&x=%ZZ", nil).WithContext(testCtx("user-1"))
		w := httptest.NewRecorder()
		p.authorizeHandler().ServeHTTP(w, req)
		assert.Equal(t, http.StatusBadRequest, w.Code)
	})
}

func TestAuthorize_PKCE(t *testing.T) {
	errorOf := func(w *httptest.ResponseRecorder) string {
		loc, _ := url.Parse(w.Header().Get("Location"))
		return loc.Query().Get("error")
	}
	issued := func(w *httptest.ResponseRecorder) bool {
		return strings.Contains(w.Header().Get("Location"), "code=")
	}
	// A public first-party client lets these tests reach issuance without
	// the consent round trip.
	withPublicTrusted := func(enforce *bool) *OAuthPlugin {
		return authorizeTestPlugin(nil, func(b *Builder) {
			b.WithClient(Client{ID: "spa-fp", Public: true, Trusted: true, Scopes: []string{"read", "write"}, RedirectURIs: []string{testRedirectURI}})
			if enforce != nil {
				b.WithEnforcePKCE(*enforce)
			}
		})
	}
	off := false

	t.Run("enforced by default", func(t *testing.T) {
		// prefab.New loads registered defaults; do the same here.
		config.EnsureDefaultsLoaded(prefab.Config)
		assert.True(t, NewBuilder().Build().shouldEnforcePKCE())
		assert.False(t, NewBuilder().Build().shouldLookupLegacyRawTokens())
	})

	t.Run("enforced", func(t *testing.T) {
		p := withPublicTrusted(nil)
		cases := []struct {
			name, client string
			change       url.Values
			ok           bool
		}{
			{"public, S256", "spa-fp", nil, true},
			{"public, no challenge", "spa-fp", url.Values{"code_challenge": {""}, "code_challenge_method": {""}}, false},
			{"public, method only", "spa-fp", url.Values{"code_challenge": {""}}, false},
			{"public, plain", "spa-fp", url.Values{"code_challenge_method": {"plain"}}, false},
			{"public, method omitted (plain)", "spa-fp", url.Values{"code_challenge_method": {""}}, false},
			{"public, lower-case method", "spa-fp", url.Values{"code_challenge_method": {"s256"}}, false},
			{"public, unknown method", "spa-fp", url.Values{"code_challenge_method": {"S512"}}, false},
			{"public, short challenge", "spa-fp", url.Values{"code_challenge": {"abc123"}}, false},
			{"public, long challenge", "spa-fp", url.Values{"code_challenge": {strings.Repeat("a", 129)}}, false},
			{"public, challenge with bad characters", "spa-fp", url.Values{"code_challenge": {strings.Repeat("a", 42) + "="}}, false},
			{"confidential, no challenge", "first-party", url.Values{"code_challenge": {""}, "code_challenge_method": {""}}, true},
			{"confidential, S256", "first-party", nil, true},
			{"confidential, plain", "first-party", url.Values{"code_challenge_method": {"plain"}}, false},
			{"confidential, method omitted (plain)", "first-party", url.Values{"code_challenge_method": {""}}, false},
			{"confidential, method only", "first-party", url.Values{"code_challenge": {""}}, false},
		}
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				q := authorizeQuery(c.client)
				for k, v := range c.change {
					q[k] = v
				}
				w := authorizeGET(p, "user-1", q)
				require.Equal(t, http.StatusFound, w.Code, w.Body.String())
				assert.Equal(t, c.ok, issued(w))
				if !c.ok {
					assert.Equal(t, "invalid_request", errorOf(w))
				}
			})
		}
	})

	t.Run("not enforced", func(t *testing.T) {
		p := withPublicTrusted(&off)
		for name, change := range map[string]url.Values{
			"public, no challenge":   {"code_challenge": {""}, "code_challenge_method": {""}},
			"public, plain":          {"code_challenge_method": {"plain"}},
			"public, method omitted": {"code_challenge_method": {""}},
			"public, S256":           nil,
		} {
			q := authorizeQuery("spa-fp")
			for k, v := range change {
				q[k] = v
			}
			assert.True(t, issued(authorizeGET(p, "user-1", q)), name)
		}
		// Malformed input is rejected regardless.
		q := authorizeQuery("spa-fp")
		q.Set("code_challenge", "short")
		assert.False(t, issued(authorizeGET(p, "user-1", q)))
		q = authorizeQuery("spa-fp")
		q.Set("code_challenge_method", "S512")
		assert.False(t, issued(authorizeGET(p, "user-1", q)))
	})
}

// codeFor obtains a code for the trusted client "fp2", optionally without PKCE.
func codeFor(t *testing.T, p *OAuthPlugin, pkce bool) string {
	t.Helper()
	q := authorizeQuery("fp2")
	if !pkce {
		q.Del("code_challenge")
		q.Del("code_challenge_method")
	}
	w := authorizeGET(p, "user-1", q)
	require.Equal(t, http.StatusFound, w.Code, w.Body.String())
	loc, err := url.Parse(w.Header().Get("Location"))
	require.NoError(t, err)
	code := loc.Query().Get("code")
	require.NotEmpty(t, code, loc.String())
	return code
}

// TestToken_CodeIsBoundAndSingleUse checks the token endpoint's half of the
// authorization code contract.
func TestToken_CodeIsBoundAndSingleUse(t *testing.T) {
	newPlugin := func(store TokenStore) *OAuthPlugin {
		return authorizeTestPlugin(store, func(b *Builder) {
			b.WithClient(Client{
				ID: "fp2", Secret: "fp2-secret", Trusted: true, Scopes: []string{"read"},
				RedirectURIs: []string{testRedirectURI, otherRedirectURI},
			})
			b.WithClient(Client{ID: "spa-fp", Public: true, Trusted: true, Scopes: []string{"read", "write"}, RedirectURIs: []string{testRedirectURI}})
		})
	}
	redeem := func(p *OAuthPlugin, clientID, secret string, form url.Values) (*httptest.ResponseRecorder, map[string]any) {
		form.Set("grant_type", "authorization_code")
		if secret == "" {
			form.Set("client_id", clientID)
			return postForm(t, p.tokenHandler(), "/oauth/token", form, "", "")
		}
		return postForm(t, p.tokenHandler(), "/oauth/token", form, clientID, secret)
	}
	good := func(code string) url.Values {
		return url.Values{"code": {code}, "redirect_uri": {testRedirectURI}, "code_verifier": {testVerifier}}
	}

	t.Run("control: the right client, URI and verifier redeem the code", func(t *testing.T) {
		p := newPlugin(nil)
		w, body := redeem(p, "fp2", "fp2-secret", good(codeFor(t, p, true)))
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.NotEmpty(t, body["access_token"])
	})

	rejected := []struct {
		name           string
		client, secret string
		change         url.Values
	}{
		{"another client", "first-party", "fp-secret", nil},
		{"a public client", "spa-fp", "", nil},
		{"wrong client secret", "fp2", "nope", nil},
		{"no client secret", "fp2", "", nil},
		{"another registered redirect URI", "fp2", "fp2-secret", url.Values{"redirect_uri": {otherRedirectURI}}},
		{"unregistered redirect URI", "fp2", "fp2-secret", url.Values{"redirect_uri": {"https://evil.example/cb"}}},
		{"no redirect URI", "fp2", "fp2-secret", url.Values{"redirect_uri": {""}}},
		{"no verifier", "fp2", "fp2-secret", url.Values{"code_verifier": {""}}},
		{"wrong verifier", "fp2", "fp2-secret", url.Values{"code_verifier": {strings.Repeat("a", 43)}}},
		{"challenge presented as verifier", "fp2", "fp2-secret", url.Values{"code_verifier": {testChallenge}}},
	}
	for _, c := range rejected {
		t.Run("rejected: "+c.name, func(t *testing.T) {
			p := newPlugin(nil)
			form := good(codeFor(t, p, true))
			for k, v := range c.change {
				form[k] = v
			}
			w, body := redeem(p, c.client, c.secret, form)
			assert.NotEqual(t, http.StatusOK, w.Code, w.Body.String())
			assert.Nil(t, body["access_token"])
		})
	}

	t.Run("a verifier is refused for a code issued without a challenge", func(t *testing.T) {
		p := newPlugin(nil)
		w, _ := redeem(p, "fp2", "fp2-secret", good(codeFor(t, p, false)))
		assert.NotEqual(t, http.StatusOK, w.Code)
	})

	t.Run("a code works once", func(t *testing.T) {
		p := newPlugin(nil)
		code := codeFor(t, p, true)
		w, _ := redeem(p, "fp2", "fp2-secret", good(code))
		require.Equal(t, http.StatusOK, w.Code)
		w, body := redeem(p, "fp2", "fp2-secret", good(code))
		assert.NotEqual(t, http.StatusOK, w.Code)
		assert.Equal(t, "invalid_grant", body["error"], "a replayed code is the client's error, not a server error")
		assert.Nil(t, body["access_token"])
	})

	t.Run("an expired code is refused", func(t *testing.T) {
		store := NewMemoryTokenStore()
		p := newPlugin(store)
		require.NoError(t, store.Create(context.Background(), TokenInfo{
			ClientID: "fp2", UserID: "user-1", RedirectURI: testRedirectURI,
			Code: TokenDigest("old-code"), CodeCreateAt: time.Now().Add(-time.Hour), CodeExpiresIn: 10 * time.Minute,
		}))
		w, _ := redeem(p, "fp2", "fp2-secret", url.Values{"code": {"old-code"}, "redirect_uri": {testRedirectURI}})
		assert.NotEqual(t, http.StatusOK, w.Code)
	})

	// go-oauth2 reads the code and then removes it. Hold two redemptions at
	// the read so both have seen the code before either removes it.
	t.Run("concurrent redemptions yield one token", func(t *testing.T) {
		store := &barrierStore{TokenStore: NewMemoryTokenStore(), parties: 2}
		store.cond = sync.NewCond(&store.mu)
		p := newPlugin(store)
		code := codeFor(t, p, true)

		var wg sync.WaitGroup
		codes := make([]int, 2)
		for i := range codes {
			wg.Add(1)
			go func() {
				defer wg.Done()
				w, _ := redeem(p, "fp2", "fp2-secret", good(code))
				codes[i] = w.Code
			}()
		}
		wg.Wait()

		ok := 0
		for _, c := range codes {
			if c == http.StatusOK {
				ok++
			}
		}
		assert.Equal(t, 1, ok, "statuses: %v", codes)
	})
}

// barrierStore blocks GetByCode until `parties` callers have arrived, then
// releases them together (or after a timeout, so a regression fails rather
// than hangs).
type barrierStore struct {
	TokenStore
	mu      sync.Mutex
	cond    *sync.Cond
	parties int
	waiting int
	open    bool
}

func (s *barrierStore) GetByCode(ctx context.Context, code string) (TokenInfo, error) {
	info, err := s.TokenStore.GetByCode(ctx, code)
	s.mu.Lock()
	s.waiting++
	if s.waiting >= s.parties {
		s.open = true
		s.cond.Broadcast()
	}
	timer := time.AfterFunc(2*time.Second, func() {
		s.mu.Lock()
		s.open = true
		s.cond.Broadcast()
		s.mu.Unlock()
	})
	for !s.open {
		s.cond.Wait()
	}
	timer.Stop()
	s.mu.Unlock()
	return info, err
}

func TestResolveIssuer(t *testing.T) {
	t.Run("precedence", func(t *testing.T) {
		got, err := resolveIssuer("https://builder.example", "https://config.example", "https://address.example")
		require.NoError(t, err)
		assert.Equal(t, "https://builder.example", got)

		got, err = resolveIssuer("", "https://config.example", "https://address.example")
		require.NoError(t, err)
		assert.Equal(t, "https://config.example", got)

		got, err = resolveIssuer("", " ", "http://localhost:8000")
		require.NoError(t, err)
		assert.Equal(t, "http://localhost:8000", got)
	})

	t.Run("normalises to a lower-case origin", func(t *testing.T) {
		for in, want := range map[string]string{
			"https://auth.example.com/":      "https://auth.example.com",
			"HTTPS://auth.example.com":       "https://auth.example.com",
			"Https://Auth.Example.COM/":      "https://auth.example.com",
			"HTTP://LOCALHOST:8000":          "http://localhost:8000",
			"https://auth.example.com:8443/": "https://auth.example.com:8443",
			"https://[2001:DB8::1]:8443":     "https://[2001:db8::1]:8443",
			"http://[::1]":                   "http://[::1]",
			"http://127.0.0.1:8000":          "http://127.0.0.1:8000",
			"http://auth_server:8000":        "http://auth_server:8000",
			"  https://auth.example.com  ":   "https://auth.example.com",
		} {
			got, err := resolveIssuer(in, "", "")
			require.NoError(t, err, "%q", in)
			assert.Equal(t, want, got, "%q", in)
		}
	})

	t.Run("rejects a path, with a message that says why", func(t *testing.T) {
		for _, bad := range []string{
			"https://example.com/tenant", "https://example.com/tenant/", "https://example.com/a/../b",
			"https://example.com/.", "https://example.com/..", "https://example.com/%2e%2e",
			"https://example.com//", "https://example.com/a%20b", "https://example.com/;x",
		} {
			_, err := resolveIssuer(bad, "", "")
			require.Error(t, err, "%q", bad)
			assert.Contains(t, err.Error(), "must not have a path", "%q", bad)
			assert.Contains(t, err.Error(), "oauth.issuer", "%q", bad)
		}
	})

	t.Run("rejects spaces, control characters and odd hosts", func(t *testing.T) {
		for _, bad := range []string{
			"https://auth.example.com/a b", "https://auth.exa mple.com", "https://auth.exam\tple.com",
			"https://auth.example.com\x00", "https://auth.example.com:", "https://auth.example.com:80a",
			"https://auth.example.com:80:80", "https://auth%2eexample.com", "https://[::1%25eth0]",
			"https://[::1]x", "https://exa*mple.com", "https://example.com,evil.example",
		} {
			_, err := resolveIssuer(bad, "", "")
			require.Error(t, err, "%q", bad)
		}
	})

	t.Run("rejects anything that is not an absolute http(s) URL", func(t *testing.T) {
		for _, bad := range []string{
			"auth.example.com", "localhost:8000", "//auth.example.com", "/oauth", "ftp://auth.example.com",
			"javascript:alert(1)", "https://", "https:///path", "https://:8443", "https:auth.example.com",
			"https://auth.example.com?x=1", "https://auth.example.com?", "https://auth.example.com#frag",
			"https://user:pw@auth.example.com", "https://auth.example.com\n.evil.example", "http://[::1",
		} {
			_, err := resolveIssuer(bad, "", "https://fallback.example")
			require.Error(t, err, "%q", bad)
			assert.Contains(t, err.Error(), "oauth.issuer", "the error should say which key to set")
		}
	})

	t.Run("a bad higher-precedence value is not skipped", func(t *testing.T) {
		_, err := resolveIssuer("", "not a url", "https://address.example")
		require.Error(t, err)
	})

	t.Run("nothing configured", func(t *testing.T) {
		_, err := resolveIssuer("", "", "")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "oauth.issuer")
	})
}

func initPlugin(p *OAuthPlugin) error {
	r := &prefab.Registry{}
	r.Register(auth.Plugin())
	return p.Init(context.Background(), r)
}

func setConfig(t *testing.T, key, value string) {
	t.Helper()
	orig := prefab.Config.String(key)
	require.NoError(t, prefab.Config.Set(key, value))
	t.Cleanup(func() { require.NoError(t, prefab.Config.Set(key, orig)) })
}

func TestInit_Issuer(t *testing.T) {
	t.Run("falls back to the configured address", func(t *testing.T) {
		setConfig(t, "oauth.issuer", "")
		setConfig(t, "address", "https://svc.example.com/")
		p := NewBuilder().WithConsentSigningKey(testConsentKey).Build()
		require.NoError(t, initPlugin(p))
		assert.Equal(t, "https://svc.example.com", p.issuer)
	})

	t.Run("oauth.issuer wins over address", func(t *testing.T) {
		setConfig(t, "oauth.issuer", "https://auth.example.com")
		setConfig(t, "address", "https://svc.example.com")
		p := NewBuilder().WithConsentSigningKey(testConsentKey).Build()
		require.NoError(t, initPlugin(p))
		assert.Equal(t, "https://auth.example.com", p.issuer)
	})

	t.Run("startup fails when neither yields an absolute URL", func(t *testing.T) {
		setConfig(t, "oauth.issuer", "")
		for _, address := range []string{"", "svc.example.com", "localhost:8000"} {
			setConfig(t, "address", address)
			err := initPlugin(NewBuilder().Build())
			require.Error(t, err, "address=%q", address)
		}
	})

	t.Run("startup fails on a malformed oauth.issuer even with a good address", func(t *testing.T) {
		setConfig(t, "oauth.issuer", "auth.example.com")
		setConfig(t, "address", "https://svc.example.com")
		require.Error(t, initPlugin(NewBuilder().Build()))
	})

	t.Run("startup fails on a malformed WithIssuer", func(t *testing.T) {
		require.Error(t, initPlugin(NewBuilder().WithIssuer("auth.example.com").Build()))
	})
}

// TestIssuer_IgnoresRequestHeaders: nothing a client sends may change a URL
// the server emits.
func TestIssuer_IgnoresRequestHeaders(t *testing.T) {
	setConfig(t, "oauth.issuer", "")
	setConfig(t, "address", "https://svc.example.com")

	for name, p := range map[string]*OAuthPlugin{
		"WithIssuer":       authorizeTestPlugin(nil, nil),
		"address fallback": NewBuilder().WithClient(Client{ID: "web", Secret: "web-secret"}).WithConsentSigningKey(testConsentKey).Build(),
	} {
		t.Run(name, func(t *testing.T) {
			require.NoError(t, initPlugin(p))
			want := p.issuer
			require.NotEmpty(t, want)

			forge := func(r *http.Request) {
				r.Host = "evil.example"
				r.Header.Set("X-Forwarded-Host", "evil.example")
				r.Header.Set("X-Forwarded-Proto", "http")
				r.Header.Set("X-Forwarded-Scheme", "http")
				r.Header.Set("X-Forwarded-Port", "8080")
				r.Header.Set("X-Forwarded-Prefix", "/evil")
				r.Header.Set("X-Original-Host", "evil.example")
				r.Header.Set("X-Host", "evil.example")
				r.Header.Set("Forwarded", "host=evil.example;proto=http")
				r.Header.Set("Origin", "https://evil.example")
				r.Header.Set("Referer", "https://evil.example/")
			}

			// Metadata document.
			req := httptest.NewRequest(http.MethodGet, "http://evil.example/.well-known/oauth-authorization-server", nil)
			forge(req)
			w := httptest.NewRecorder()
			p.metadataHandler().ServeHTTP(w, req)
			require.Equal(t, http.StatusOK, w.Code)
			assert.NotContains(t, w.Body.String(), "evil")
			var meta map[string]any
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &meta))
			assert.Equal(t, want, meta["issuer"])
			urls := 0
			for k, v := range meta {
				if s, ok := v.(string); ok && (strings.HasSuffix(k, "_endpoint") || k == "issuer") {
					urls++
					assert.True(t, s == want || strings.HasPrefix(s, want+"/oauth/"), "%s = %s", k, s)
				}
			}
			assert.Equal(t, 5, urls, "issuer plus four endpoints")

			// The same document without forged headers is identical.
			plain := httptest.NewRecorder()
			p.metadataHandler().ServeHTTP(plain, httptest.NewRequest(http.MethodGet, "/.well-known/oauth-authorization-server", nil))
			assert.JSONEq(t, plain.Body.String(), w.Body.String())

			// Introspection "iss".
			require.NoError(t, rawKeyed(p).Create(context.Background(), TokenInfo{
				ClientID: "web", Access: "tok-" + name, AccessCreateAt: time.Now(), AccessExpiresIn: time.Hour,
			}))
			req = httptest.NewRequest(http.MethodPost, "http://evil.example/oauth/introspect",
				strings.NewReader(url.Values{"token": {"tok-" + name}}.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.SetBasicAuth("web", "web-secret")
			forge(req)
			w = httptest.NewRecorder()
			p.introspectHandler().ServeHTTP(w, req.WithContext(testCtx("")))
			var body map[string]any
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
			assert.Equal(t, true, body["active"])
			assert.Equal(t, want, body["iss"])
			assert.NotContains(t, w.Body.String(), "evil")
		})
	}

	t.Run("consent form action and cookie do not follow the Host header", func(t *testing.T) {
		p := authorizeTestPlugin(nil, nil)
		req := httptest.NewRequest(http.MethodGet, "http://evil.example"+authorizePath+"?"+authorizeQuery("web").Encode(), nil).WithContext(testCtx("user-1"))
		req.Header.Set("X-Forwarded-Host", "evil.example")
		req.Header.Set("X-Forwarded-Proto", "http")
		w := httptest.NewRecorder()
		p.authorizeHandler().ServeHTTP(w, req)
		assertConsentPage(t, w)
		assert.NotContains(t, w.Body.String(), "evil.example")
		assert.Contains(t, w.Body.String(), `action="/oauth/authorize"`)
		assert.True(t, w.Result().Cookies()[0].Secure, "Secure follows the configured issuer, not X-Forwarded-Proto")
	})

	t.Run("cookie Secure follows the issuer's scheme however it was written", func(t *testing.T) {
		for issuer, secure := range map[string]bool{
			"HTTPS://auth.example.com": true, "https://auth.example.com": true,
			"http://localhost:8000": false, "HTTP://localhost:8000": false,
		} {
			for _, init := range []bool{true, false} {
				p := authorizeTestPlugin(nil, func(b *Builder) { b.WithIssuer(issuer) })
				if init {
					require.NoError(t, initPlugin(p))
				}
				page := authorizeGET(p, "user-1", authorizeQuery("web"))
				cookies := page.Result().Cookies()
				require.Len(t, cookies, 1)
				assert.Equal(t, secure, cookies[0].Secure, "issuer %q, Init run: %v", issuer, init)
				assert.Equal(t, authorizePath, cookies[0].Path)
			}
		}
	})

	t.Run("without an issuer the metadata endpoint refuses rather than guesses", func(t *testing.T) {
		p := NewBuilder().Build() // Init has not run.
		req := httptest.NewRequest(http.MethodGet, "/.well-known/oauth-authorization-server", nil)
		req.Host = "evil.example"
		req.Header.Set("X-Forwarded-Host", "evil.example")
		w := httptest.NewRecorder()
		p.metadataHandler().ServeHTTP(w, req)
		assert.Equal(t, http.StatusInternalServerError, w.Code)
		assert.NotContains(t, w.Body.String(), "evil")
	})
}
