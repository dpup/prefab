package oauth

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/dpup/prefab"
	"github.com/dpup/prefab/logging"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// scopeTestPlugin has four confidential clients, each with the secret
// "<id>-secret":
//
//   - web: third-party (consent is asked), Scopes read and write.
//   - listed: first-party, Scopes read and write.
//   - none: first-party, no Scopes and no opt-in.
//   - any: first-party, AllowAnyScope.
func scopeTestPlugin(mod func(*Builder)) *OAuthPlugin {
	uris := []string{testRedirectURI}
	b := NewBuilder().
		WithClient(Client{ID: "web", Secret: "web-secret", Name: "Web App", RedirectURIs: uris, Scopes: []string{"read", "write"}}).
		WithClient(Client{ID: "listed", Secret: "listed-secret", Trusted: true, RedirectURIs: uris, Scopes: []string{"read", "write"}}).
		WithClient(Client{ID: "none", Secret: "none-secret", Trusted: true, RedirectURIs: uris}).
		WithClient(Client{ID: "any", Secret: "any-secret", Trusted: true, RedirectURIs: uris, AllowAnyScope: true}).
		WithIssuer("https://auth.example.com").
		WithConsentSigningKey(testConsentKey).
		WithEnforcePKCE(true)
	if mod != nil {
		mod(b)
	}
	return b.Build()
}

// clientCredentialsGrant runs the client_credentials grant. A nil scope sends
// no scope parameter.
func clientCredentialsGrant(t *testing.T, p *OAuthPlugin, clientID string, scope *string) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	form := url.Values{"grant_type": {"client_credentials"}}
	if scope != nil {
		form.Set("scope", *scope)
	}
	return postForm(t, p.tokenHandler(), "/oauth/token", form, clientID, clientID+"-secret")
}

// authorizeAs sends an authorization request for a first-party client as a
// signed-in user and returns the code, or the error, delivered to the client.
func authorizeAs(t *testing.T, p *OAuthPlugin, clientID string, scope *string) (code, errCode string) {
	t.Helper()
	q := authorizeQuery(clientID)
	q.Del("scope")
	if scope != nil {
		q.Set("scope", *scope)
	}
	w := authorizeGET(p, "user-1", q)
	require.Equal(t, http.StatusFound, w.Code, w.Body.String())
	loc, err := url.Parse(w.Header().Get("Location"))
	require.NoError(t, err)
	return loc.Query().Get("code"), loc.Query().Get("error")
}

func exchangeCodeFor(t *testing.T, p *OAuthPlugin, clientID, code string) map[string]any {
	t.Helper()
	w, body := postForm(t, p.tokenHandler(), "/oauth/token", url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {testRedirectURI},
		"code_verifier": {testVerifier},
	}, clientID, clientID+"-secret")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	return body
}

// codeGrant runs the whole authorization code flow for a first-party client
// and returns the token response.
func codeGrant(t *testing.T, p *OAuthPlugin, clientID string, scope *string) map[string]any {
	t.Helper()
	code, errCode := authorizeAs(t, p, clientID, scope)
	require.Empty(t, errCode)
	require.NotEmpty(t, code)
	return exchangeCodeFor(t, p, clientID, code)
}

// refreshGrant runs the refresh_token grant. A nil scope sends no scope.
func refreshGrant(t *testing.T, p *OAuthPlugin, clientID, refresh string, scope *string) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}}
	if scope != nil {
		form.Set("scope", *scope)
	}
	return postForm(t, p.tokenHandler(), "/oauth/token", form, clientID, clientID+"-secret")
}

// tokenScopes returns the scopes an access token carries on a request, as
// HasScope and RequireScope see them.
func tokenScopes(p *OAuthPlugin, access string) []string {
	return OAuthScopesFromContext(p.injectOAuthContext(bearerCtx(testCtx(""), access)))
}

// levelLogger records warnings and info lines separately.
type levelLogger struct {
	logging.Logger
	warn, info []string
}

func (l *levelLogger) Warnw(msg string, kv ...interface{}) {
	l.warn = append(l.warn, msg+" "+fmt.Sprintln(kv...))
}

func (l *levelLogger) Infow(msg string, kv ...interface{}) {
	l.info = append(l.info, msg+" "+fmt.Sprintln(kv...))
}

// refreshGrantLogged is refreshGrant with the request's log lines captured.
func refreshGrantLogged(t *testing.T, p *OAuthPlugin, logger logging.Logger, clientID, refresh string, scope *string) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}}
	if scope != nil {
		form.Set("scope", *scope)
	}
	req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode())).
		WithContext(logging.With(testCtx(""), logger))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(clientID, clientID+"-secret")
	w := httptest.NewRecorder()
	p.tokenHandler().ServeHTTP(w, req)
	var body map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &body)
	return w, body
}

func str(s string) *string { return &s }

func asString(v any) string {
	s, _ := v.(string)
	return s
}

// assertScope checks one grant from every angle: the token response, the
// introspection response and the request context all report exactly want.
func assertScope(t *testing.T, p *OAuthPlugin, clientID string, body map[string]any, want string) {
	t.Helper()
	access := asString(body["access_token"])
	require.NotEmpty(t, access, "no access token: %v", body)

	in := introspect(t, p, clientID, clientID+"-secret", access)
	require.Equal(t, true, in["active"])
	if want == "" {
		assert.NotContains(t, body, "scope", "token response")
		assert.NotContains(t, in, "scope", "introspection")
		assert.Empty(t, tokenScopes(p, access))
		return
	}
	assert.Equal(t, want, body["scope"], "token response")
	assert.Equal(t, want, in["scope"], "introspection")
	assert.Equal(t, strings.Split(want, " "), tokenScopes(p, access))
}

func assertInvalidScope(t *testing.T, w *httptest.ResponseRecorder, body map[string]any) {
	t.Helper()
	assert.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
	assert.Equal(t, "invalid_scope", body["error"], w.Body.String())
	assert.NotContains(t, body, "access_token")
}

// setClientScopes changes what a registered client may be granted.
func setClientScopes(t *testing.T, p *OAuthPlugin, clientID string, scopes []string, allowAny bool) {
	t.Helper()
	ctx := context.Background()
	c, err := p.GetClientStore().GetClient(ctx, clientID)
	require.NoError(t, err)
	changed := *c
	changed.Scopes = scopes
	changed.AllowAnyScope = allowAny
	require.NoError(t, p.GetClientStore().UpdateClient(ctx, &changed))
}

// TestScope_EmptyAllowlistFailsClosed is the regression test for the finding:
// a client registered without Scopes could be granted any scope it named.
func TestScope_EmptyAllowlistFailsClosed(t *testing.T) {
	p := scopeTestPlugin(nil)

	for _, scope := range []string{"admin", "read", "read write", "*", "anything"} {
		t.Run("client credentials refused: "+scope, func(t *testing.T) {
			w, body := clientCredentialsGrant(t, p, "none", str(scope))
			assertInvalidScope(t, w, body)
		})
		t.Run("authorization code refused: "+scope, func(t *testing.T) {
			code, errCode := authorizeAs(t, p, "none", str(scope))
			assert.Empty(t, code)
			assert.Equal(t, "invalid_scope", errCode)
		})
	}

	t.Run("client credentials without a scope yields a token with none", func(t *testing.T) {
		for _, scope := range []*string{nil, str(""), str("   ")} {
			w, body := clientCredentialsGrant(t, p, "none", scope)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			assertScope(t, p, "none", body, "")

			ctx := p.injectOAuthContext(bearerCtx(testCtx(""), asString(body["access_token"])))
			require.True(t, IsOAuthRequest(ctx))
			assert.False(t, HasScope(ctx, "admin"))
			require.ErrorIs(t, RequireScope(ctx, "admin"), ErrMissingScope)
			require.ErrorIs(t, RequireAnyScope(ctx, "admin", "read"), ErrMissingScope)
		}
	})

	t.Run("authorization code without a scope yields a token with none", func(t *testing.T) {
		body := codeGrant(t, p, "none", nil)
		assertScope(t, p, "none", body, "")

		// And it stays that way through a refresh, which cannot add one.
		w, refreshed := refreshGrant(t, p, "none", asString(body["refresh_token"]), nil)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assertScope(t, p, "none", refreshed, "")

		w, refused := refreshGrant(t, p, "none", asString(refreshed["refresh_token"]), str("admin"))
		assertInvalidScope(t, w, refused)
	})

	t.Run("a client added at runtime is treated the same", func(t *testing.T) {
		require.NoError(t, p.AddClient(Client{ID: "dyn", Secret: "dyn-secret"}))
		w, body := clientCredentialsGrant(t, p, "dyn", str("admin"))
		assertInvalidScope(t, w, body)
	})
}

func TestScope_AllowAnyScopeIsExplicit(t *testing.T) {
	p := scopeTestPlugin(nil)

	t.Run("client credentials", func(t *testing.T) {
		w, body := clientCredentialsGrant(t, p, "any", str("admin billing:write"))
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assertScope(t, p, "any", body, "admin billing:write")
	})

	t.Run("authorization code", func(t *testing.T) {
		assertScope(t, p, "any", codeGrant(t, p, "any", str("admin")), "admin")
	})

	t.Run("no scope requested still means no scope", func(t *testing.T) {
		w, body := clientCredentialsGrant(t, p, "any", nil)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assertScope(t, p, "any", body, "")
	})

	t.Run("malformed scopes are refused even so", func(t *testing.T) {
		for _, scope := range []string{"read\twrite", "read\nwrite", "a\"b", `a\b`, "caf\u00e9", "read\u00a0write", "a\x00b", "a\x7fb"} {
			w, body := clientCredentialsGrant(t, p, "any", str(scope))
			assertInvalidScope(t, w, body)
			code, errCode := authorizeAs(t, p, "any", str(scope))
			assert.Empty(t, code, "%q", scope)
			assert.Equal(t, "invalid_scope", errCode, "%q", scope)
		}
	})

	t.Run("a comma does not separate scopes", func(t *testing.T) {
		w, body := clientCredentialsGrant(t, p, "any", str("read,admin"))
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		ctx := p.injectOAuthContext(bearerCtx(testCtx(""), asString(body["access_token"])))
		assert.Equal(t, []string{"read,admin"}, OAuthScopesFromContext(ctx))
		assert.False(t, HasScope(ctx, "read"))
		assert.False(t, HasScope(ctx, "admin"))
	})

	t.Run("a store that does not persist the field gives the safe default", func(t *testing.T) {
		// The field's zero value: what any ClientStore written before the
		// field existed returns.
		require.NoError(t, p.AddClient(Client{ID: "legacy", Secret: "legacy-secret"}))
		c, err := p.GetClientStore().GetClient(context.Background(), "legacy")
		require.NoError(t, err)
		assert.False(t, c.AllowAnyScope)
	})

	t.Run("Scopes win if a store returns both", func(t *testing.T) {
		store := newMemoryClientStore()
		store.clients["both"] = &Client{
			ID: "both", Secret: HashClientSecret("both-secret"), Scopes: []string{"read"}, AllowAnyScope: true,
		}
		q := NewBuilder().WithClientStore(store).WithIssuer("https://auth.example.com").Build()
		w, body := clientCredentialsGrant(t, q, "both", str("admin"))
		assertInvalidScope(t, w, body)
		w, _ = clientCredentialsGrant(t, q, "both", str("read"))
		assert.Equal(t, http.StatusOK, w.Code)
	})

	t.Run("startup warns about static clients that opt in", func(t *testing.T) {
		var buf bytes.Buffer
		orig := log.Writer()
		t.Cleanup(func() { log.SetOutput(orig) })
		log.SetOutput(&buf)

		require.NoError(t, initPlugin(scopeTestPlugin(nil)))
		out := buf.String()
		assert.Contains(t, out, `OAuth client "any" has AllowAnyScope set`)
		assert.NotContains(t, out, `OAuth client "none"`)
		assert.NotContains(t, out, `OAuth client "listed"`)
	})
}

// TestScope_Syntax drives the same table through client credentials and the
// authorization endpoint for a client allowed read and write.
func TestScope_Syntax(t *testing.T) {
	p := scopeTestPlugin(nil)
	cases := []struct {
		name, scope string
		want        string // granted scope; "-" means invalid_scope
	}{
		{"one scope", "read", "read"},
		{"two scopes", "read write", "read write"},
		{"order is kept", "write read", "write read"},
		{"duplicates collapse", "read read write read", "read write"},
		{"extra spaces are ignored", "  read   write ", "read write"},
		{"only spaces is no scope", "   ", ""},
		{"empty is no scope", "", ""},
		{"capitalised", "Read", "-"},
		{"upper case", "READ", "-"},
		{"mixed with a valid scope", "read Write", "-"},
		{"comma separated", "read,write", "-"},
		{"comma and space", "read, write", "-"},
		{"tab separated", "read\twrite", "-"},
		{"newline separated", "read\nwrite", "-"},
		{"carriage return", "read\r\nwrite", "-"},
		{"non-breaking space", "read\u00a0write", "-"},
		{"plus sign", "read+write", "-"},
		{"semicolon", "read;write", "-"},
		{"trailing NUL", "read\x00", "-"},
		{"quoted", `"read"`, "-"},
		{"unknown scope", "admin", "-"},
		{"unknown scope alongside allowed ones", "read write admin", "-"},
		{"unknown scope first", "admin read", "-"},
		{"wildcard", "*", "-"},
		{"prefix of an allowed scope", "rea", "-"},
		{"allowed scope with a suffix", "read:all", "-"},
		{"trailing space inside encoding", "read%20write", "-"},
	}
	for _, tc := range cases {
		t.Run("client credentials/"+tc.name, func(t *testing.T) {
			w, body := clientCredentialsGrant(t, p, "listed", str(tc.scope))
			if tc.want == "-" {
				assertInvalidScope(t, w, body)
				return
			}
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			assertScope(t, p, "listed", body, tc.want)
		})
		t.Run("authorization code/"+tc.name, func(t *testing.T) {
			code, errCode := authorizeAs(t, p, "listed", str(tc.scope))
			if tc.want == "-" {
				assert.Empty(t, code)
				assert.Equal(t, "invalid_scope", errCode)
				return
			}
			require.Empty(t, errCode)
			assertScope(t, p, "listed", exchangeCodeFor(t, p, "listed", code), tc.want)
		})
	}

	t.Run("a repeated scope parameter is refused at the token endpoint", func(t *testing.T) {
		send := func(target, body string) (*httptest.ResponseRecorder, map[string]any) {
			req := httptest.NewRequest(http.MethodPost, target, strings.NewReader(body)).WithContext(testCtx(""))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.SetBasicAuth("listed", "listed-secret")
			w := httptest.NewRecorder()
			p.tokenHandler().ServeHTTP(w, req)
			var out map[string]any
			_ = json.Unmarshal(w.Body.Bytes(), &out)
			return w, out
		}
		for name, r := range map[string][2]string{
			"twice in the body":       {"/oauth/token", "grant_type=client_credentials&scope=read&scope=write"},
			"body and query":          {"/oauth/token?scope=read", "grant_type=client_credentials&scope=write"},
			"twice in the query":      {"/oauth/token?scope=read&scope=write", "grant_type=client_credentials"},
			"same value twice":        {"/oauth/token", "grant_type=client_credentials&scope=read&scope=read"},
			"empty then a real value": {"/oauth/token", "grant_type=client_credentials&scope=&scope=read"},
		} {
			w, body := send(r[0], r[1])
			assert.Equal(t, http.StatusBadRequest, w.Code, name)
			assert.Equal(t, "invalid_request", body["error"], name)
			assert.NotContains(t, body, "access_token", name)
		}
		// Control.
		w, body := send("/oauth/token", "grant_type=client_credentials&scope=read")
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.Equal(t, "read", body["scope"])
	})
}

// TestScope_ConsentShowsWhatIsGranted: the scope on the consent page, the
// scope the approval is bound to and the scope of the token are one value.
func TestScope_ConsentShowsWhatIsGranted(t *testing.T) {
	p := scopeTestPlugin(nil)
	q := authorizeQuery("web")
	q.Set("scope", " write  read write ")
	page := authorizeGET(p, "user-1", q)
	assertConsentPage(t, page)

	fields := consentForm(t, page)
	assert.Equal(t, "write read", fields.Get("scope"), "the form carries the normalised scope")
	assert.Equal(t, 1, strings.Count(page.Body.String(), "<li><code>write</code></li>"))
	assert.Equal(t, 1, strings.Count(page.Body.String(), "<li><code>read</code></li>"))
	assert.Equal(t, 2, strings.Count(page.Body.String(), "<li>"), "nothing else is listed")

	t.Run("an approval does not carry over to a different scope", func(t *testing.T) {
		for _, scope := range []string{"read", "write", "read write", "write read admin", ""} {
			changed := url.Values{}
			for k, v := range fields {
				changed[k] = v
			}
			changed.Set("scope", scope)
			w := submitConsent(p, "user-1", changed, ConsentApprove, page.Result().Cookies())
			assert.NotContains(t, w.Header().Get("Location"), "code=", "scope %q", scope)
		}
	})

	t.Run("approving grants exactly what was shown", func(t *testing.T) {
		w := submitConsent(p, "user-1", fields, ConsentApprove, page.Result().Cookies())
		require.Equal(t, http.StatusSeeOther, w.Code, w.Body.String())
		loc, err := url.Parse(w.Header().Get("Location"))
		require.NoError(t, err)
		code := loc.Query().Get("code")
		require.NotEmpty(t, code)
		assertScope(t, p, "web", exchangeCodeFor(t, p, "web", code), "write read")
	})

	t.Run("a scope the client may not have never reaches the consent page", func(t *testing.T) {
		q := authorizeQuery("web")
		q.Set("scope", "read admin")
		w := authorizeGET(p, "user-1", q)
		require.Equal(t, http.StatusFound, w.Code)
		assert.Contains(t, w.Header().Get("Location"), "error=invalid_scope")
	})

	t.Run("the scope is checked again when the form is submitted", func(t *testing.T) {
		q := authorizeQuery("web")
		q.Set("scope", "read write")
		page := authorizeGET(p, "user-1", q)
		assertConsentPage(t, page)

		// The client loses write between the page and the approval.
		setClientScopes(t, p, "web", []string{"read"}, false)
		t.Cleanup(func() { setClientScopes(t, p, "web", []string{"read", "write"}, false) })

		w := submitConsent(p, "user-1", consentForm(t, page), ConsentApprove, page.Result().Cookies())
		assert.NotContains(t, w.Header().Get("Location"), "code=")
		assert.Contains(t, w.Header().Get("Location"), "error=invalid_scope")
	})
}

func TestScope_Refresh(t *testing.T) {
	grant := func(t *testing.T, p *OAuthPlugin, clientID, scope string) string {
		t.Helper()
		body := codeGrant(t, p, clientID, str(scope))
		require.NotEmpty(t, body["refresh_token"])
		return asString(body["refresh_token"])
	}

	t.Run("keeps the grant's scope when none is requested", func(t *testing.T) {
		p := scopeTestPlugin(nil)
		for _, scope := range []*string{nil, str(""), str("  ")} {
			w, body := refreshGrant(t, p, "listed", grant(t, p, "listed", "read write"), scope)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			assertScope(t, p, "listed", body, "read write")
		}
	})

	t.Run("cannot widen the grant", func(t *testing.T) {
		p := scopeTestPlugin(nil)
		for _, clientID := range []string{"listed", "any"} {
			refresh := grant(t, p, clientID, "read")
			// write is within what both clients may be granted, but it is
			// not in this grant.
			for _, scope := range []string{"write", "read write", "admin", "read admin", "Read", "READ", "read,write", "read\twrite", "*"} {
				w, body := refreshGrant(t, p, clientID, refresh, str(scope))
				assertInvalidScope(t, w, body)
			}
			// The refused attempts did not use the token up or change it.
			w, body := refreshGrant(t, p, clientID, refresh, nil)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			assertScope(t, p, clientID, body, "read")
		}
	})

	t.Run("can narrow the grant, and the narrowing sticks", func(t *testing.T) {
		p := scopeTestPlugin(nil)
		w, body := refreshGrant(t, p, "listed", grant(t, p, "listed", "read write"), str(" read  read "))
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assertScope(t, p, "listed", body, "read")

		w, refused := refreshGrant(t, p, "listed", asString(body["refresh_token"]), str("read write"))
		assertInvalidScope(t, w, refused)

		w, body = refreshGrant(t, p, "listed", asString(body["refresh_token"]), nil)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assertScope(t, p, "listed", body, "read")
	})

	t.Run("a grant with no scope cannot gain one", func(t *testing.T) {
		p := scopeTestPlugin(nil)
		body := codeGrant(t, p, "listed", nil)
		w, refused := refreshGrant(t, p, "listed", asString(body["refresh_token"]), str("read"))
		assertInvalidScope(t, w, refused)
		w, body = refreshGrant(t, p, "listed", asString(body["refresh_token"]), nil)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assertScope(t, p, "listed", body, "")
	})

	storedScope := func(t *testing.T, p *OAuthPlugin, refresh string) string {
		t.Helper()
		info, err := p.GetTokenStore().GetByRefresh(context.Background(), TokenDigest(refresh))
		require.NoError(t, err)
		return info.Scope
	}

	t.Run("downscopes a grant whose client's scopes were narrowed since", func(t *testing.T) {
		p := scopeTestPlugin(nil)
		refresh := grant(t, p, "listed", "read write")
		setClientScopes(t, p, "listed", []string{"read"}, false)

		// Naming a scope the client lost is refused, and uses nothing up.
		for _, scope := range []string{"read write", "write", "write read"} {
			w, body := refreshGrant(t, p, "listed", refresh, str(scope))
			assertInvalidScope(t, w, body)
		}

		// Naming none gets what is left: the grant's scope cut down to what
		// the client may have now. Not the grant's old scope, and not a
		// refusal.
		for _, scope := range []*string{nil, str(""), str("  ")} {
			w, body := refreshGrant(t, p, "listed", refresh, scope)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			assertScope(t, p, "listed", body, "read")
			refresh = asString(body["refresh_token"])
			require.NotEmpty(t, refresh)
			assert.Equal(t, "read", storedScope(t, p, refresh), "the downscoped scope is what the new grant stores")
		}

		// The client is allowed write again. The grant does not get it back:
		// the user authorized read and write to a client that then lost
		// write, and only a new authorization restores it.
		setClientScopes(t, p, "listed", []string{"read", "write"}, false)
		w, body := refreshGrant(t, p, "listed", refresh, str("read write"))
		assertInvalidScope(t, w, body)
		w, body = refreshGrant(t, p, "listed", refresh, str("write"))
		assertInvalidScope(t, w, body)
		w, body = refreshGrant(t, p, "listed", refresh, nil)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assertScope(t, p, "listed", body, "read")
	})

	t.Run("a requested scope is cut from the downscoped grant, not the old one", func(t *testing.T) {
		p := scopeTestPlugin(nil)
		setClientScopes(t, p, "listed", []string{"read", "write", "extra"}, false)
		refresh := grant(t, p, "listed", "read write extra")
		setClientScopes(t, p, "listed", []string{"read", "extra"}, false)
		w, body := refreshGrant(t, p, "listed", refresh, str("extra"))
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assertScope(t, p, "listed", body, "extra")
		assert.Equal(t, "extra", storedScope(t, p, asString(body["refresh_token"])))
	})

	t.Run("refuses when none of the grant's scopes is left", func(t *testing.T) {
		p := scopeTestPlugin(nil)
		refresh := grant(t, p, "listed", "read")
		setClientScopes(t, p, "listed", []string{"write"}, false)
		// In particular a request that names no scope must not fall through
		// to go-oauth2's "no scope requested means keep the grant's scope",
		// nor be answered with a token that has no scope.
		for _, scope := range []*string{nil, str(""), str(" "), str("read"), str("write")} {
			w, body := refreshGrant(t, p, "listed", refresh, scope)
			assertInvalidScope(t, w, body)
		}
		setClientScopes(t, p, "listed", nil, false)
		for _, scope := range []*string{nil, str(""), str("read")} {
			w, body := refreshGrant(t, p, "listed", refresh, scope)
			assertInvalidScope(t, w, body)
		}
		// A refusal changes nothing: the grant is intact once the
		// registration is fixed.
		assert.Equal(t, "read", storedScope(t, p, refresh))
		setClientScopes(t, p, "listed", []string{"read"}, false)
		w, body := refreshGrant(t, p, "listed", refresh, nil)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assertScope(t, p, "listed", body, "read")
	})

	t.Run("downscopes a client that lost AllowAnyScope", func(t *testing.T) {
		p := scopeTestPlugin(nil)
		refresh := grant(t, p, "any", "admin read")
		setClientScopes(t, p, "any", []string{"read"}, false)

		w, body := refreshGrant(t, p, "any", refresh, str("admin"))
		assertInvalidScope(t, w, body)
		w, body = refreshGrant(t, p, "any", refresh, str("admin read"))
		assertInvalidScope(t, w, body)
		w, body = refreshGrant(t, p, "any", refresh, nil)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assertScope(t, p, "any", body, "read")
	})

	t.Run("a grant made before the upgrade by a client without Scopes", func(t *testing.T) {
		// Simulate it: the grant is made while the client may have any
		// scope, which is what an empty Scopes list used to mean.
		p := scopeTestPlugin(nil)
		setClientScopes(t, p, "none", nil, true)
		refresh := grant(t, p, "none", "admin")
		setClientScopes(t, p, "none", nil, false)

		// Nothing in the grant can be granted to the client: refused, with
		// a log line that names the client and says what to do.
		logger := &levelLogger{Logger: logging.NewDevLogger()}
		for _, scope := range []*string{nil, str("admin")} {
			w, body := refreshGrantLogged(t, p, logger, "none", refresh, scope)
			assertInvalidScope(t, w, body)
		}
		require.Len(t, logger.warn, 1, "one warning per client, however often it retries")
		assert.Contains(t, logger.warn[0], "refresh refused")
		assert.Contains(t, logger.warn[0], "client_id none")
		assert.Contains(t, logger.warn[0], "registered with no Scopes and without AllowAnyScope")
		assert.Contains(t, logger.warn[0], "Client.AllowAnyScope")
		require.Len(t, logger.info, 1, "later refusals are still logged, at info")
		assert.Contains(t, logger.info[0], "client_id none")
		assert.NotContains(t, strings.Join(append(logger.warn, logger.info...), " "), refresh)

		// The least-effort migration: one field on the client.
		setClientScopes(t, p, "none", nil, true)
		w, body := refreshGrant(t, p, "none", refresh, nil)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assertScope(t, p, "none", body, "admin")
	})

	t.Run("a downscoped refresh is logged with the client and what was dropped", func(t *testing.T) {
		p := scopeTestPlugin(nil)
		logger := &levelLogger{Logger: logging.NewDevLogger()}
		for range 2 {
			setClientScopes(t, p, "listed", []string{"read", "write"}, false)
			refresh := grant(t, p, "listed", "read write")
			setClientScopes(t, p, "listed", []string{"read"}, false)
			w, _ := refreshGrantLogged(t, p, logger, "listed", refresh, nil)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		}
		require.Len(t, logger.warn, 1)
		assert.Contains(t, logger.warn[0], "refresh downscoped")
		assert.Contains(t, logger.warn[0], "client_id listed")
		assert.Contains(t, logger.warn[0], "dropped write")
		require.Len(t, logger.info, 1)

		// An ordinary refresh, and a client narrowing its own grant, log nothing.
		quiet := &levelLogger{Logger: logging.NewDevLogger()}
		setClientScopes(t, p, "listed", []string{"read", "write"}, false)
		refresh := grant(t, p, "listed", "read write")
		w, body := refreshGrantLogged(t, p, quiet, "listed", refresh, str("read"))
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		w, _ = refreshGrantLogged(t, p, quiet, "listed", asString(body["refresh_token"]), nil)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.Empty(t, quiet.warn)
		assert.Empty(t, quiet.info)
	})

	t.Run("grants stored by 0.6.x with other separators can be refreshed", func(t *testing.T) {
		// 0.6.x stored the scope parameter as it arrived and split it with
		// strings.Fields. The strict parser applies to requests, not to
		// what is already stored.
		p := scopeTestPlugin(nil)
		n := 0
		legacy := func(clientID, scope string) string {
			n++
			refresh := "legacy-refresh-" + string(rune('a'+n))
			require.NoError(t, p.GetTokenStore().Create(context.Background(), TokenInfo{
				ClientID: clientID, UserID: "user-1", Scope: scope,
				Access: TokenDigest("legacy-access-" + refresh), AccessCreateAt: time.Now(), AccessExpiresIn: time.Hour,
				Refresh: TokenDigest(refresh), RefreshCreateAt: time.Now(), RefreshExpiresIn: time.Hour,
			}))
			return refresh
		}
		for _, stored := range []string{"read\twrite", "read\nwrite", "read\r\nwrite", " read \t write\n", "read  write read"} {
			w, body := refreshGrant(t, p, "listed", legacy("listed", stored), nil)
			require.Equal(t, http.StatusOK, w.Code, "%q: %s", stored, w.Body.String())
			assertScope(t, p, "listed", body, "read write")
			assert.Equal(t, "read write", storedScope(t, p, asString(body["refresh_token"])), "rewritten in normal form")

			w, body = refreshGrant(t, p, "listed", legacy("listed", stored), str("write"))
			require.Equal(t, http.StatusOK, w.Code, "%q: %s", stored, w.Body.String())
			assertScope(t, p, "listed", body, "write")

			// The request is still parsed strictly.
			w, body = refreshGrant(t, p, "listed", legacy("listed", stored), str("read\twrite"))
			assertInvalidScope(t, w, body)
		}

		// Stored items that are not scopes under the strict rules are
		// dropped, the rest of the grant survives.
		w, body := refreshGrant(t, p, "any", legacy("any", "read caf\u00e9 a\"b write"), nil)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assertScope(t, p, "any", body, "read write")

		// "read+write" was one scope with that name, which the client is not
		// registered for; a grant holding only unusable items is refused.
		for clientID, stored := range map[string]string{"listed": "read+write", "any": "caf\u00e9", "none": "read"} {
			w, body = refreshGrant(t, p, clientID, legacy(clientID, stored), nil)
			assertInvalidScope(t, w, body)
		}

		// A stored scope of any size costs time in proportion to its length.
		huge := legacy("any", strings.Repeat("read\twrite\n", 200_000))
		start := time.Now()
		w, body = refreshGrant(t, p, "any", huge, nil)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.Equal(t, "read write", body["scope"])
		assert.Less(t, time.Since(start), time.Second)
	})

	t.Run("a repeated scope parameter is refused", func(t *testing.T) {
		p := scopeTestPlugin(nil)
		refresh := grant(t, p, "listed", "read")
		req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(
			"grant_type=refresh_token&scope=read&scope=write&refresh_token="+url.QueryEscape(refresh))).WithContext(testCtx(""))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth("listed", "listed-secret")
		w := httptest.NewRecorder()
		p.tokenHandler().ServeHTTP(w, req)
		assert.Equal(t, http.StatusBadRequest, w.Code)
		assert.NotContains(t, w.Body.String(), "access_token")
	})
}

func TestScope_DefinedScopes(t *testing.T) {
	defined := func(b *Builder) { b.WithDefinedScopes("read", "write").WithDefinedScopes("admin", "read") }

	t.Run("a scope outside the set is never granted", func(t *testing.T) {
		p := scopeTestPlugin(defined)
		// A client added at runtime is not checked at registration, so its
		// misspelt scope is stopped when it is requested.
		require.NoError(t, p.AddClient(Client{ID: "typo", Secret: "typo-secret", Scopes: []string{"amdin", "read"}}))

		for clientID, scope := range map[string]string{"any": "billing", "typo": "amdin"} {
			w, body := clientCredentialsGrant(t, p, clientID, str(scope))
			assertInvalidScope(t, w, body)
			w, body = clientCredentialsGrant(t, p, clientID, str("read "+scope))
			assertInvalidScope(t, w, body)
		}
		code, errCode := authorizeAs(t, p, "any", str("billing"))
		assert.Empty(t, code)
		assert.Equal(t, "invalid_scope", errCode)
	})

	t.Run("defined scopes are still subject to the client's own list", func(t *testing.T) {
		p := scopeTestPlugin(defined)
		w, body := clientCredentialsGrant(t, p, "listed", str("admin"))
		assertInvalidScope(t, w, body)
		w, body = clientCredentialsGrant(t, p, "none", str("read"))
		assertInvalidScope(t, w, body)

		w, body = clientCredentialsGrant(t, p, "any", str("admin read"))
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assertScope(t, p, "any", body, "admin read")
	})

	t.Run("a scope removed from the set is dropped on refresh", func(t *testing.T) {
		// Two servers over the same stores, as after a deploy that drops a
		// scope.
		clients, tokens := newMemoryClientStore(), NewMemoryTokenStore()
		build := func(scopes ...string) *OAuthPlugin {
			return NewBuilder().WithClientStore(clients).WithTokenStore(tokens).
				WithClient(Client{ID: "any", Secret: "any-secret", Trusted: true, AllowAnyScope: true, RedirectURIs: []string{testRedirectURI}}).
				WithIssuer("https://auth.example.com").WithDefinedScopes(scopes...).Build()
		}
		body := codeGrant(t, build("read", "admin"), "any", str("read admin"))
		after := build("read")
		w, refused := refreshGrant(t, after, "any", asString(body["refresh_token"]), str("read admin"))
		assertInvalidScope(t, w, refused)
		w, refused = refreshGrant(t, after, "any", asString(body["refresh_token"]), str("admin"))
		assertInvalidScope(t, w, refused)
		w, ok := refreshGrant(t, after, "any", asString(body["refresh_token"]), nil)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assertScope(t, after, "any", ok, "read")
	})

	t.Run("startup fails for a static client with an undefined scope", func(t *testing.T) {
		misspelt := Client{ID: "typo", Secret: "s", Scopes: []string{"read", "amdin"}}
		assert.PanicsWithValue(t,
			`oauth: static client "typo" lists scope "amdin", which is not one of the scopes passed to WithDefinedScopes (read write)`,
			func() { NewBuilder().WithDefinedScopes("read", "write").WithClient(misspelt).Build() })
		// Whatever the order of the builder calls.
		assert.Panics(t, func() { NewBuilder().WithClient(misspelt).WithDefinedScopes("read", "write").Build() })
		assert.NotPanics(t, func() { NewBuilder().WithClient(misspelt).WithDefinedScopes("read", "amdin").Build() })
		// Not using the option leaves clients unchecked.
		assert.NotPanics(t, func() { NewBuilder().WithClient(misspelt).Build() })
	})

	t.Run("an empty set means no scope can be granted", func(t *testing.T) {
		p := NewBuilder().WithClient(Client{ID: "any", Secret: "any-secret", AllowAnyScope: true}).
			WithIssuer("https://auth.example.com").WithDefinedScopes().Build()
		w, body := clientCredentialsGrant(t, p, "any", str("read"))
		assertInvalidScope(t, w, body)
		w, _ = clientCredentialsGrant(t, p, "any", nil)
		assert.Equal(t, http.StatusOK, w.Code)
	})

	t.Run("rejects values that are not a scope", func(t *testing.T) {
		for _, s := range []string{"", "read write", "a\tb", `a"b`} {
			assert.Panics(t, func() { NewBuilder().WithDefinedScopes(s) }, "%q", s)
		}
	})

	t.Run("metadata advertises the set", func(t *testing.T) {
		metadata := func(p *OAuthPlugin) map[string]any {
			w := httptest.NewRecorder()
			p.metadataHandler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/.well-known/oauth-authorization-server", nil))
			var out map[string]any
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &out))
			return out
		}
		assert.Equal(t, []any{"read", "write", "admin"}, metadata(scopeTestPlugin(defined))["scopes_supported"])
		assert.NotContains(t, metadata(scopeTestPlugin(nil)), "scopes_supported")
	})
}

func TestClientValidate_Scopes(t *testing.T) {
	valid := [][]string{nil, {}, {"read"}, {"read", "write"}, {"billing:write", "https://example.com/scope", "a.b-c_d", "*"}}
	for _, scopes := range valid {
		require.NoError(t, (&Client{ID: "c", Secret: "s", Scopes: scopes}).Validate(), "%q", scopes)
	}

	invalid := [][]string{
		{"read write"}, // the likely mistake: one entry holding a scope string
		{"read", ""},
		{" read"},
		{"read\t"},
		{"read\n"},
		{`re"ad`},
		{`re\ad`},
		{"caf\u00e9"},
		{"read\x00"},
	}
	for _, scopes := range invalid {
		c := Client{ID: "c", Secret: "s", Scopes: scopes}
		err := c.Validate()
		require.ErrorIs(t, err, ErrInvalidScope, "%q", scopes)
		assert.Panics(t, func() { NewBuilder().WithClient(c) }, "%q", scopes)
		require.Error(t, NewBuilder().Build().AddClient(c), "%q", scopes)
	}

	t.Run("Scopes and AllowAnyScope are mutually exclusive", func(t *testing.T) {
		c := Client{ID: "c", Secret: "s", Scopes: []string{"read"}, AllowAnyScope: true}
		require.ErrorIs(t, c.Validate(), ErrInvalidScope)
		assert.Panics(t, func() { NewBuilder().WithClient(c) })
		require.NoError(t, (&Client{ID: "c", Secret: "s", AllowAnyScope: true}).Validate())
	})
}

func TestParseScope(t *testing.T) {
	for in, want := range map[string][]string{
		"":             nil,
		" ":            nil,
		"a":            {"a"},
		"a b":          {"a", "b"},
		" a  b ":       {"a", "b"},
		"b a b a":      {"b", "a"},
		"a,b":          {"a,b"},
		"!#$%&'()*+,-": {"!#$%&'()*+,-"},
		"[]^_`{|}~":    {"[]^_`{|}~"},
	} {
		got, err := parseScope(in)
		require.NoError(t, err, "%q", in)
		assert.Equal(t, want, got, "%q", in)
	}
	for _, in := range []string{"a\tb", "a\nb", "a\rb", "a\x0bb", "a\x0cb", "a\u00a0b", "a\u2003b", "a\"b", `a\b`, "\x00", "a\x7f", "\u00e9", "a \xff"} {
		_, err := parseScope(in)
		require.ErrorIs(t, err, ErrInvalidScope, "%q", in)
	}
}

// TestScopeChecks covers what the authorization helpers do with empty and
// missing scope sets, case and scope strings.
func TestScopeChecks(t *testing.T) {
	bare := context.Background()
	oauthCtx := func(scopes []string) context.Context {
		return WithOAuthScopes(WithOAuthClientID(bare, "client"), scopes)
	}
	contexts := map[string]context.Context{
		"no OAuth token":             bare,
		"cookie session with scopes": WithOAuthScopes(bare, []string{"read"}), // no client ID: not an OAuth request
		"token with nil scopes":      oauthCtx(nil),
		"token with no scopes":       oauthCtx([]string{}),
		"token with an empty scope":  oauthCtx([]string{""}),
		"token with another scope":   oauthCtx([]string{"write"}),
		"token with other case":      oauthCtx([]string{"Read", "READ"}),
		"token with a longer scope":  oauthCtx([]string{"read:all", "readx", "xread"}),
		"token with a scope string":  oauthCtx([]string{"read write"}),
	}
	for name, ctx := range contexts {
		t.Run(name, func(t *testing.T) {
			require.Error(t, RequireScope(ctx, "read"))
			require.Error(t, RequireAnyScope(ctx, "read", "admin"))
			require.Error(t, RequireScope(ctx, ""))
			require.Error(t, RequireAnyScope(ctx))
			require.Error(t, RequireAnyScope(ctx, ""))
			assert.False(t, HasScope(ctx, ""))
			assert.False(t, HasAnyScope(ctx))
			assert.False(t, HasAnyScope(ctx, ""))
			assert.False(t, HasAllScopes(ctx))
			assert.False(t, HasAllScopes(ctx, ""))
			if name != "cookie session with scopes" {
				assert.False(t, HasScope(ctx, "read"))
				assert.False(t, HasAllScopes(ctx, "read"))
			}
		})
	}

	t.Run("a token with the scope", func(t *testing.T) {
		ctx := oauthCtx([]string{"read", "write", "read"})
		require.NoError(t, RequireScope(ctx, "read"))
		require.NoError(t, RequireAnyScope(ctx, "admin", "write"))
		assert.True(t, HasAllScopes(ctx, "read", "write"))
		assert.False(t, HasAllScopes(ctx, "read", "admin"))

		// One name per argument: a scope string is not split.
		assert.False(t, HasScope(ctx, "read write"))
		require.ErrorIs(t, RequireScope(ctx, "read write"), ErrMissingScope)
		require.ErrorIs(t, RequireScope(ctx, "Read"), ErrMissingScope)
		require.ErrorIs(t, RequireScope(ctx, " read"), ErrMissingScope)
		require.ErrorIs(t, RequireScope(ctx, ""), ErrMissingScope)
		require.ErrorIs(t, RequireAnyScope(ctx), ErrMissingScope)
	})

	t.Run("without an OAuth token the error says so", func(t *testing.T) {
		require.ErrorIs(t, RequireScope(bare, "read"), ErrOAuthRequired)
		require.ErrorIs(t, RequireAnyScope(bare, "read"), ErrOAuthRequired)
	})
}

// TestPKCE_ConfigFailsClosed: oauth.enforcePkce is on unless it is plainly
// false. Read with Config.Bool, a missing key and a value such as "yes" both
// came out as false and switched enforcement off.
func TestPKCE_ConfigFailsClosed(t *testing.T) {
	set := func(t *testing.T, value any) {
		t.Helper()
		had, orig := prefab.Config.Exists(enforcePKCEConfig), prefab.Config.Get(enforcePKCEConfig)
		t.Cleanup(func() {
			prefab.Config.Delete(enforcePKCEConfig)
			if had {
				require.NoError(t, prefab.Config.Set(enforcePKCEConfig, orig))
			}
		})
		prefab.Config.Delete(enforcePKCEConfig)
		if value != nil {
			require.NoError(t, prefab.Config.Set(enforcePKCEConfig, value))
		}
	}
	// A public first-party client sending no code_challenge: refused exactly
	// when PKCE is enforced.
	newPlugin := func() *OAuthPlugin {
		return NewBuilder().
			WithClient(Client{ID: "spa", Public: true, Trusted: true, RedirectURIs: []string{testRedirectURI}}).
			WithIssuer("https://auth.example.com").Build()
	}
	issuedWithoutPKCE := func(p *OAuthPlugin) bool {
		q := authorizeQuery("spa")
		q.Del("scope")
		q.Del("code_challenge")
		q.Del("code_challenge_method")
		return strings.Contains(authorizeGET(p, "user-1", q).Header().Get("Location"), "code=")
	}

	t.Run("a missing key enforces", func(t *testing.T) {
		set(t, nil)
		p := newPlugin()
		assert.True(t, p.shouldEnforcePKCE())
		assert.False(t, issuedWithoutPKCE(p))
		require.NoError(t, initPlugin(p))
	})

	for _, value := range []any{"enabled", "disabled", "enforce", "", " ", "tru", "fals", "y", "n", "2", 2, -1, 1.5, "0.0",
		[]string{"true"}, []string{"false"}, "false false", "no thanks", "off;", "nil", "null", "none"} {
		t.Run("not a boolean enforces and stops startup", func(t *testing.T) {
			set(t, value)
			p := newPlugin()
			assert.True(t, p.shouldEnforcePKCE(), "%#v", value)
			assert.False(t, issuedWithoutPKCE(p), "%#v", value)
			err := initPlugin(p)
			require.Error(t, err, "%#v", value)
			assert.Contains(t, err.Error(), "oauth.enforcePkce must be a boolean", "the error names the key")
		})
	}

	for _, value := range []any{true, "true", "TRUE", " true ", "True", "1", 1, "t", "T", "yes", "YES", "Yes", " yes\n", "on", "ON", "On"} {
		t.Run("true enforces", func(t *testing.T) {
			set(t, value)
			p := newPlugin()
			assert.True(t, p.shouldEnforcePKCE(), "%#v", value)
			assert.False(t, issuedWithoutPKCE(p), "%#v", value)
			require.NoError(t, initPlugin(p), "%#v", value)
		})
	}

	for _, value := range []any{false, "false", "FALSE", "False", " false ", "0", 0, "f", "F", "no", "NO", "No", "off", "OFF", "Off", "\toff "} {
		t.Run("a value that says off turns it off", func(t *testing.T) {
			set(t, value)
			p := newPlugin()
			assert.False(t, p.shouldEnforcePKCE(), "%#v", value)
			assert.True(t, issuedWithoutPKCE(p), "%#v", value)
			require.NoError(t, initPlugin(p), "%#v", value)
		})
	}

	t.Run("the builder option wins, and a bad config value is then only a warning", func(t *testing.T) {
		for _, bad := range []string{"enabled", "", "maybe"} {
			set(t, bad)
			for _, enforce := range []bool{true, false} {
				var buf bytes.Buffer
				orig := log.Writer()
				log.SetOutput(&buf)
				p := NewBuilder().
					WithClient(Client{ID: "spa", Public: true, Trusted: true, RedirectURIs: []string{testRedirectURI}}).
					WithIssuer("https://auth.example.com").WithEnforcePKCE(enforce).Build()
				err := initPlugin(p)
				log.SetOutput(orig)
				require.NoError(t, err, "%q with WithEnforcePKCE(%t)", bad, enforce)
				assert.Equal(t, enforce, p.shouldEnforcePKCE())
				assert.Equal(t, !enforce, issuedWithoutPKCE(p))
				assert.Contains(t, buf.String(), "oauth.enforcePkce must be a boolean")
				assert.Contains(t, buf.String(), "WithEnforcePKCE")
			}
		}
		// A readable config value is overridden silently.
		set(t, "off")
		var buf bytes.Buffer
		orig := log.Writer()
		log.SetOutput(&buf)
		p := NewBuilder().WithIssuer("https://auth.example.com").WithEnforcePKCE(true).Build()
		err := initPlugin(p)
		log.SetOutput(orig)
		require.NoError(t, err)
		assert.True(t, p.shouldEnforcePKCE())
		assert.NotContains(t, buf.String(), "enforcePkce")
	})
}

// distinctScopes returns n distinct scopes joined by spaces.
func distinctScopes(n int) string {
	items := make([]string, n)
	for i := range items {
		items[i] = "s" + strconv.FormatInt(int64(i), 36)
	}
	return strings.Join(items, " ")
}

func TestParseScope_Limits(t *testing.T) {
	// Length: exactly the limit is accepted, one byte more is not, whatever
	// the bytes are.
	atLimit := strings.Repeat("a", MaxScopeLength)
	got, err := parseScope(atLimit)
	require.NoError(t, err)
	assert.Equal(t, []string{atLimit}, got)
	for _, over := range []string{atLimit + "a", atLimit + " ", strings.Repeat(" ", MaxScopeLength+1), strings.Repeat("a ", MaxScopeLength)} {
		_, err = parseScope(over)
		require.ErrorIs(t, err, ErrInvalidScope, "%d bytes", len(over))
	}

	// Items: distinct scopes are counted, repeats are not.
	got, err = parseScope(distinctScopes(MaxScopeItems))
	require.NoError(t, err)
	assert.Len(t, got, MaxScopeItems)
	_, err = parseScope(distinctScopes(MaxScopeItems + 1))
	require.ErrorIs(t, err, ErrInvalidScope)
	got, err = parseScope(strings.Repeat("a b ", 200))
	require.NoError(t, err)
	assert.Equal(t, []string{"a", "b"}, got)

	// The length is checked before the value is looked at: megabytes of
	// distinct scopes cost nothing. (De-duplication used to be quadratic and
	// unbounded: 13 seconds for a 734 KB value.)
	huge := distinctScopes(1_000_000)
	start := time.Now()
	for range 1000 {
		_, err = parseScope(huge)
		require.ErrorIs(t, err, ErrInvalidScope)
	}
	assert.Less(t, time.Since(start), 500*time.Millisecond)
}

// The scope parameter is read before the client is authenticated (token
// endpoint) and before the user is known (authorization endpoint). Its size
// is capped, for every client, before it is parsed; and no request body to
// the form endpoints may be larger than 64 KB.
func TestScope_RequestLimits(t *testing.T) {
	p := scopeTestPlugin(nil)
	tooLong := strings.Repeat("a", MaxScopeLength+1)
	tooMany := distinctScopes(MaxScopeItems + 1)
	// About as large as a scope can be while the body stays under the body
	// limit: 10,000 distinct scopes.
	large := distinctScopes(10_000)
	require.Less(t, len(large), maxRequestFormBytes-2000)
	require.Greater(t, len(large), 40<<10)

	t.Run("token endpoint", func(t *testing.T) {
		start := time.Now()
		for _, scope := range []string{tooLong, tooMany, large} {
			// AllowAnyScope does not lift the limit.
			for _, client := range []string{"any", "listed", "none"} {
				w, body := clientCredentialsGrant(t, p, client, &scope)
				assertInvalidScope(t, w, body)
			}
			// No credentials are needed to send a scope; the answer must
			// not depend on having them.
			w, body := postForm(t, p.tokenHandler(), "/oauth/token",
				url.Values{"grant_type": {"client_credentials"}, "scope": {scope}}, "no-such-client", "x")
			assert.NotEqual(t, http.StatusOK, w.Code)
			assert.NotContains(t, body, "access_token")
			w, body = postForm(t, p.tokenHandler(), "/oauth/token",
				url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"nope"}, "scope": {scope}}, "", "")
			assert.NotEqual(t, http.StatusOK, w.Code)
			assert.NotContains(t, body, "access_token")
		}
		w, body := postForm(t, p.tokenHandler(), "/oauth/token",
			url.Values{"grant_type": {"client_credentials"}, "scope": {tooLong}}, "no-such-client", "x")
		assertInvalidScope(t, w, body)
		assert.Less(t, time.Since(start), time.Second)

		// At the limits a client that may have any scope gets them.
		atLimit := distinctScopes(MaxScopeItems)
		w, body = clientCredentialsGrant(t, p, "any", &atLimit)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.Equal(t, atLimit, body["scope"])
	})

	t.Run("refresh", func(t *testing.T) {
		body := codeGrant(t, p, "any", str("read"))
		for _, scope := range []string{tooLong, tooMany, large} {
			w, refused := refreshGrant(t, p, "any", asString(body["refresh_token"]), &scope)
			assertInvalidScope(t, w, refused)
		}
	})

	t.Run("authorization endpoint", func(t *testing.T) {
		start := time.Now()
		for _, scope := range []string{tooLong, tooMany, large} {
			for _, client := range []string{"any", "web"} {
				for _, subject := range []string{"", "user-1"} { // anonymous, signed in
					q := authorizeQuery(client)
					q.Set("scope", scope)
					for name, w := range map[string]*httptest.ResponseRecorder{
						"GET":  authorizeGET(p, subject, q),
						"POST": authorizePOST(p, subject, "", q, nil),
					} {
						require.NotEmpty(t, w.Header().Get("Location"), "%s %s: %d %s", name, client, w.Code, w.Body.String())
						assert.Equal(t, "invalid_scope", redirectQuery(t, w).Get("error"), "%s %s", name, client)
					}
				}
			}
		}
		assert.Less(t, time.Since(start), time.Second)
	})

	t.Run("request bodies over 64 KB are refused", func(t *testing.T) {
		pad := strings.Repeat("x", maxRequestFormBytes)
		big := func(form url.Values, field string) url.Values {
			form.Set(field, pad)
			return form
		}
		refresh := asString(codeGrant(t, p, "any", str("read"))["refresh_token"])
		for name, tc := range map[string]struct {
			h    http.Handler
			form url.Values
		}{
			"token: scope":       {p.tokenHandler(), big(url.Values{"grant_type": {"client_credentials"}}, "scope")},
			"token: other field": {p.tokenHandler(), big(url.Values{"grant_type": {"client_credentials"}}, "junk")},
			"token: refresh":     {p.tokenHandler(), big(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}}, "junk")},
			"token: code":        {p.tokenHandler(), big(url.Values{"grant_type": {"authorization_code"}}, "code")},
			"revoke":             {p.revokeHandler(), big(url.Values{}, "token")},
			"introspect":         {p.introspectHandler(), big(url.Values{}, "token")},
			"authorize":          {p.authorizeHandler(), big(authorizeQuery("any"), "state")},
		} {
			// With valid credentials: the size alone is the reason.
			w, body := postForm(t, tc.h, "/", tc.form, "any", "any-secret")
			assert.Equal(t, http.StatusRequestEntityTooLarge, w.Code, "%s: %s", name, w.Body.String())
			assert.Equal(t, "invalid_request", body["error"], name)
			assert.NotContains(t, body, "access_token", name)
			assert.Empty(t, w.Header().Get("Location"), name)
		}

		// A multipart body is held to the same limit.
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		require.NoError(t, mw.WriteField("token", pad))
		require.NoError(t, mw.Close())
		for name, h := range map[string]http.Handler{"token": p.tokenHandler(), "revoke": p.revokeHandler(), "introspect": p.introspectHandler()} {
			req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(buf.Bytes())).WithContext(testCtx(""))
			req.Header.Set("Content-Type", mw.FormDataContentType())
			req.SetBasicAuth("any", "any-secret")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			assert.Equal(t, http.StatusRequestEntityTooLarge, w.Code, name)
		}

		// Just under the limit is read normally, and the refresh token was
		// not consumed by the refused request above.
		form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}, "junk": {strings.Repeat("x", maxRequestFormBytes-1000)}}
		w, body := postForm(t, p.tokenHandler(), "/oauth/token", form, "any", "any-secret")
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.Equal(t, "read", body["scope"])
	})
}
