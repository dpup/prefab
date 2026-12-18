package oauth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	stderrors "errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dpup/prefab/errors"
	"github.com/dpup/prefab/logging"
	"github.com/dpup/prefab/plugins/auth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
)

// recordingStore wraps a TokenStore and records every code/token-bearing
// string the plugin hands to it.
type recordingStore struct {
	TokenStore
	mu   sync.Mutex
	seen []string
}

func newRecordingStore() *recordingStore {
	return &recordingStore{TokenStore: NewMemoryTokenStore()}
}

func (s *recordingStore) record(vs ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, v := range vs {
		if v != "" {
			s.seen = append(s.seen, v)
		}
	}
}

func (s *recordingStore) values() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.seen...)
}

func (s *recordingStore) Create(ctx context.Context, info TokenInfo) error {
	s.record(info.Code, info.Access, info.Refresh)
	return s.TokenStore.Create(ctx, info)
}

func (s *recordingStore) RemoveByCode(ctx context.Context, v string) error {
	s.record(v)
	return s.TokenStore.RemoveByCode(ctx, v)
}

func (s *recordingStore) RemoveByAccess(ctx context.Context, v string) error {
	s.record(v)
	return s.TokenStore.RemoveByAccess(ctx, v)
}

func (s *recordingStore) RemoveByRefresh(ctx context.Context, v string) error {
	s.record(v)
	return s.TokenStore.RemoveByRefresh(ctx, v)
}

func (s *recordingStore) GetByCode(ctx context.Context, v string) (TokenInfo, error) {
	s.record(v)
	return s.TokenStore.GetByCode(ctx, v)
}

func (s *recordingStore) GetByAccess(ctx context.Context, v string) (TokenInfo, error) {
	s.record(v)
	return s.TokenStore.GetByAccess(ctx, v)
}

func (s *recordingStore) GetByRefresh(ctx context.Context, v string) (TokenInfo, error) {
	s.record(v)
	return s.TokenStore.GetByRefresh(ctx, v)
}

const (
	testRedirectURI = "https://app.example.com/callback"
	// RFC 7636 appendix B test vector.
	testVerifier  = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	testChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
)

// testCtx returns a context like the one a request has on a server with the
// auth plugin: a logger and a blocklist (without one, revocation cannot be
// checked and every token is refused), and with subject an identity.
func testCtx(subject string) context.Context {
	ctx := logging.With(context.Background(), logging.NewDevLogger())
	ctx = auth.WithBlockist(ctx, auth.NewMemoryBlocklist())
	if subject != "" {
		id := auth.Identity{Subject: subject, SessionID: "sess-" + subject, AuthTime: time.Now()}
		ctx = auth.WithIdentityExtractors(ctx, func(context.Context) (auth.Identity, error) { return id, nil })
	}
	return ctx
}

// postForm sends a form-encoded POST to a handler, optionally with Basic
// client credentials, and decodes a JSON response body if there is one.
func postForm(t *testing.T, h http.Handler, path string, form url.Values, clientID, secret string) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if clientID != "" {
		req.SetBasicAuth(clientID, secret)
	}
	req = req.WithContext(testCtx(""))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	var body map[string]any
	if w.Body.Len() > 0 {
		_ = json.Unmarshal(w.Body.Bytes(), &body)
	}
	return w, body
}

// obtainCode drives /oauth/authorize as the signed-in user, approves the
// consent prompt, and returns the authorization code delivered to the
// client's redirect URI.
func obtainCode(t *testing.T, p *OAuthPlugin, subject, scope string) string {
	t.Helper()
	q := authorizeQuery("web")
	q.Set("scope", scope)
	page := authorizeGET(p, subject, q)
	require.Equal(t, http.StatusOK, page.Code, "expected the consent page: %s", page.Body.String())

	w := submitConsent(p, subject, consentForm(t, page), ConsentApprove, page.Result().Cookies())
	require.Equal(t, http.StatusSeeOther, w.Code, w.Body.String())
	loc, err := url.Parse(w.Header().Get("Location"))
	require.NoError(t, err)
	require.Equal(t, "st4te", loc.Query().Get("state"))
	code := loc.Query().Get("code")
	require.NotEmpty(t, code, "no code in redirect: %s", loc)
	return code
}

func exchangeCode(t *testing.T, p *OAuthPlugin, code string) (access, refresh string) {
	t.Helper()
	w, body := postForm(t, p.tokenHandler(), "/oauth/token", url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {testRedirectURI},
		"code_verifier": {testVerifier},
	}, "web", "web-secret")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	access, _ = body["access_token"].(string)
	refresh, _ = body["refresh_token"].(string)
	require.NotEmpty(t, access)
	require.NotEmpty(t, refresh)
	return access, refresh
}

func refreshTokens(t *testing.T, p *OAuthPlugin, refresh string) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	return postForm(t, p.tokenHandler(), "/oauth/token", url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refresh},
	}, "web", "web-secret")
}

func introspect(t *testing.T, p *OAuthPlugin, clientID, secret, token string) map[string]any {
	t.Helper()
	w, body := postForm(t, p.introspectHandler(), "/oauth/introspect", url.Values{"token": {token}}, clientID, secret)
	require.Equal(t, http.StatusOK, w.Code)
	return body
}

func bearerCtx(ctx context.Context, token string) context.Context {
	return metadata.NewIncomingContext(ctx, metadata.Pairs("authorization", "Bearer "+token))
}

func hashedTestPlugin(store TokenStore, mod func(*Builder)) *OAuthPlugin {
	b := NewBuilder().
		WithClient(Client{
			ID:           "web",
			Secret:       "web-secret",
			RedirectURIs: []string{testRedirectURI},
			Scopes:       []string{"read", "write"},
		}).
		WithClient(Client{ID: "other", Secret: "other-secret", RedirectURIs: []string{testRedirectURI}}).
		WithIssuer("https://auth.example.com").
		WithConsentSigningKey(testConsentKey).
		WithTokenStore(store)
	if mod != nil {
		mod(b)
	}
	return b.Build()
}

// testConsentKey lets tests drive the consent step without running Init,
// which is what normally resolves the consent signing key.
var testConsentKey = []byte("test-only-consent-signing-key-0123456789")

// TestTokenStore_NeverReceivesRawTokens runs every flow that touches the
// token store and asserts the store only ever saw digests.
func TestTokenStore_NeverReceivesRawTokens(t *testing.T) {
	store := newRecordingStore()
	p := hashedTestPlugin(store, nil)
	var raw []string

	// Authorization code flow.
	code := obtainCode(t, p, "user-1", "read write")
	access, refresh := exchangeCode(t, p, code)
	raw = append(raw, code, access, refresh)

	// The code is single use.
	w, _ := postForm(t, p.tokenHandler(), "/oauth/token", url.Values{
		"grant_type": {"authorization_code"}, "code": {code},
		"redirect_uri": {testRedirectURI}, "code_verifier": {testVerifier},
	}, "web", "web-secret")
	assert.NotEqual(t, http.StatusOK, w.Code, "authorization code must not be redeemable twice")

	// Resource access with the bearer token.
	id, err := p.extractIdentityFromOAuthToken(bearerCtx(testCtx(""), access))
	require.NoError(t, err)
	assert.Equal(t, "user-1", id.Subject)
	assert.True(t, HasScope(p.injectOAuthContext(bearerCtx(testCtx(""), access)), "write"))

	// Introspection of both tokens, with and without a hint.
	assert.Equal(t, true, introspect(t, p, "web", "web-secret", access)["active"])
	body := introspect(t, p, "web", "web-secret", refresh)
	assert.Equal(t, true, body["active"])
	assert.Nil(t, body["token_type"], "refresh token must not be reported as a bearer access token")
	_, body = postForm(t, p.introspectHandler(), "/oauth/introspect",
		url.Values{"token": {refresh}, "token_type_hint": {"refresh_token"}}, "web", "web-secret")
	assert.Equal(t, true, body["active"])
	assert.Equal(t, false, introspect(t, p, "other", "other-secret", access)["active"],
		"another client must not be able to introspect the token")

	// Refresh: rotates both tokens and retires the old pair.
	w, body = refreshTokens(t, p, refresh)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	access2, _ := body["access_token"].(string)
	refresh2, _ := body["refresh_token"].(string)
	require.NotEmpty(t, access2)
	require.NotEmpty(t, refresh2)
	assert.NotEqual(t, access, access2)
	assert.NotEqual(t, refresh, refresh2)
	raw = append(raw, access2, refresh2)

	_, err = p.extractIdentityFromOAuthToken(bearerCtx(testCtx(""), access))
	require.ErrorIs(t, err, auth.ErrInvalidToken, "the old access token must stop working after refresh")
	w, _ = refreshTokens(t, p, refresh)
	assert.NotEqual(t, http.StatusOK, w.Code, "the old refresh token must stop working after refresh")
	_, err = p.extractIdentityFromOAuthToken(bearerCtx(testCtx(""), access2))
	require.NoError(t, err)

	// Revocation by access token takes the paired refresh token with it.
	w, _ = postForm(t, p.revokeHandler(), "/oauth/revoke", url.Values{"token": {access2}}, "web", "web-secret")
	require.Equal(t, http.StatusOK, w.Code)
	_, err = p.extractIdentityFromOAuthToken(bearerCtx(testCtx(""), access2))
	require.ErrorIs(t, err, auth.ErrInvalidToken)
	assert.Equal(t, false, introspect(t, p, "web", "web-secret", refresh2)["active"])

	// Revocation by refresh token takes the paired access token with it.
	code3 := obtainCode(t, p, "user-1", "read")
	access3, refresh3 := exchangeCode(t, p, code3)
	raw = append(raw, code3, access3, refresh3)
	w, _ = postForm(t, p.revokeHandler(), "/oauth/revoke",
		url.Values{"token": {refresh3}, "token_type_hint": {"refresh_token"}}, "web", "web-secret")
	require.Equal(t, http.StatusOK, w.Code)
	_, err = p.extractIdentityFromOAuthToken(bearerCtx(testCtx(""), access3))
	require.ErrorIs(t, err, auth.ErrInvalidToken)

	// Client credentials flow.
	w, body = postForm(t, p.tokenHandler(), "/oauth/token",
		url.Values{"grant_type": {"client_credentials"}, "scope": {"read"}}, "web", "web-secret")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	ccAccess, _ := body["access_token"].(string)
	require.NotEmpty(t, ccAccess)
	raw = append(raw, ccAccess)
	assert.Equal(t, true, introspect(t, p, "web", "web-secret", ccAccess)["active"])

	// Unknown tokens presented to every endpoint.
	const bogus = "not-a-real-token"
	raw = append(raw, bogus)
	_, err = p.extractIdentityFromOAuthToken(bearerCtx(testCtx(""), bogus))
	require.ErrorIs(t, err, auth.ErrInvalidToken)
	introspect(t, p, "web", "web-secret", bogus)
	postForm(t, p.revokeHandler(), "/oauth/revoke", url.Values{"token": {bogus}}, "web", "web-secret")
	refreshTokens(t, p, bogus)

	seen := store.values()
	require.NotEmpty(t, seen)
	digests := map[string]bool{}
	for _, r := range raw {
		digests[TokenDigest(r)] = true
	}
	for _, v := range seen {
		assert.True(t, isDigestShaped(v), "store received a value that is not a digest: %q", v)
		assert.True(t, digests[v], "store received a digest of something other than a known code/token: %q", v)
		for _, r := range raw {
			assert.NotContains(t, v, r, "store received a raw code or token")
		}
	}
}

// TestTokenDigest pins the stored representation, which custom stores and
// one-off migration scripts depend on.
func TestTokenDigest(t *testing.T) {
	sum := sha256.Sum256([]byte("token"))
	assert.Equal(t, base64.RawURLEncoding.EncodeToString(sum[:]), TokenDigest("token"))
	assert.Len(t, TokenDigest("token"), 43)
	assert.True(t, isDigestShaped(TokenDigest("x")))
	assert.False(t, isDigestShaped("MZRDGMJXG4ZTKLLDMM3DILJTMFSWELLBGYZDALLEGQ2DSNRQMM2DMZBZ"), "a pre-0.7 raw token is not digest shaped")
	assert.False(t, isDigestShaped(""))
}

// TestTokenResponses_NeverLeakStoreReferences guards the adapter's internal
// reference markers: they must not reach a client.
func TestTokenResponses_NeverLeakStoreReferences(t *testing.T) {
	p := hashedTestPlugin(NewMemoryTokenStore(), nil)
	_, refresh := exchangeCode(t, p, obtainCode(t, p, "user-1", "read"))
	w, body := refreshTokens(t, p, refresh)
	require.Equal(t, http.StatusOK, w.Code)
	assert.NotContains(t, w.Body.String(), "prefab-oauth-ref")
	assert.NotContains(t, w.Body.String(), `\u0000`)
	for _, k := range []string{"access_token", "refresh_token"} {
		tok, _ := body[k].(string)
		assert.Len(t, tok, 48, k)
	}
}

// TestTokenStoreAdapter_ForgedReferenceIsHashed: a caller cannot make the
// adapter treat an attacker-chosen string as a storage key.
func TestTokenStoreAdapter_ForgedReferenceIsHashed(t *testing.T) {
	store := newRecordingStore()
	a := newTokenStoreAdapter(store)
	b := newTokenStoreAdapter(store)
	assert.NotEqual(t, a.refPrefix, b.refPrefix, "reference prefix must be unpredictable")

	ctx := testCtx("")
	forged := b.ref(TokenDigest("victim"))
	require.NoError(t, a.RemoveByAccess(ctx, forged))
	_, err := a.GetByAccess(ctx, forged)
	require.Error(t, err)
	for _, v := range store.values() {
		assert.Equal(t, TokenDigest(forged), v)
	}
}

// sloppyStore returns the same record whatever key it is asked for.
type sloppyStore struct {
	TokenStore
	info TokenInfo
}

func (s sloppyStore) GetByAccess(context.Context, string) (TokenInfo, error) { return s.info, nil }

func TestTokenStoreAdapter_RejectsRecordThatDoesNotMatchKey(t *testing.T) {
	a := newTokenStoreAdapter(sloppyStore{NewMemoryTokenStore(), TokenInfo{
		ClientID: "web", UserID: "user-1", Access: TokenDigest("real"),
		AccessCreateAt: time.Now(), AccessExpiresIn: time.Hour,
	}})
	_, _, err := a.lookup(testCtx(""), kindAccess, "real")
	require.NoError(t, err)
	_, _, err = a.lookup(testCtx(""), kindAccess, "guess")
	require.Error(t, err, "a record whose key differs from the lookup key must be rejected")
}

// legacyRow seeds a record the way v0.6 wrote it: keyed by raw values.
func legacyRow(t *testing.T, store TokenStore) (access, refresh string) {
	t.Helper()
	access = "MZRDGMJXG4ZTKLLDMM3DILJTMFSWELLBGYZDALLEGQ2DSNRQMM2DMZBZ"
	refresh = "NJQTCYJXMM2DCLJWGQ3TMLJVMQ3TALLCGY2TILJYMFSDSNZZGM3TIZDG"
	require.NoError(t, store.Create(context.Background(), TokenInfo{
		ClientID: "web", UserID: "user-1", Scope: "read",
		Access: access, AccessCreateAt: time.Now(), AccessExpiresIn: time.Hour,
		Refresh: refresh, RefreshCreateAt: time.Now(), RefreshExpiresIn: 24 * time.Hour,
	}))
	return access, refresh
}

func TestLegacyRawTokenLookup_OffByDefault(t *testing.T) {
	store := newRecordingStore()
	p := hashedTestPlugin(store, nil)
	access, refresh := legacyRow(t, store.TokenStore)

	_, err := p.extractIdentityFromOAuthToken(bearerCtx(testCtx(""), access))
	require.ErrorIs(t, err, auth.ErrInvalidToken)
	assert.False(t, IsOAuthRequest(p.injectOAuthContext(bearerCtx(testCtx(""), access))))
	assert.Equal(t, false, introspect(t, p, "web", "web-secret", access)["active"])
	assert.Equal(t, false, introspect(t, p, "web", "web-secret", refresh)["active"])
	w, _ := refreshTokens(t, p, refresh)
	assert.NotEqual(t, http.StatusOK, w.Code)
	postForm(t, p.revokeHandler(), "/oauth/revoke", url.Values{"token": {access}}, "web", "web-secret")

	for _, v := range store.values() {
		assert.NotEqual(t, access, v, "raw access token reached the store with the fallback off")
		assert.NotEqual(t, refresh, v, "raw refresh token reached the store with the fallback off")
	}
}

func TestLegacyRawTokenLookup_Enabled(t *testing.T) {
	enable := func(b *Builder) { b.WithLegacyRawTokenLookup(true) }

	t.Run("legacy tokens authenticate and introspect", func(t *testing.T) {
		store := NewMemoryTokenStore()
		p := hashedTestPlugin(store, enable)
		access, refresh := legacyRow(t, store)

		id, err := p.extractIdentityFromOAuthToken(bearerCtx(testCtx(""), access))
		require.NoError(t, err)
		assert.Equal(t, "user-1", id.Subject)
		assert.True(t, HasScope(p.injectOAuthContext(bearerCtx(testCtx(""), access)), "read"))
		body := introspect(t, p, "web", "web-secret", access)
		assert.Equal(t, true, body["active"])
		assert.Equal(t, "Bearer", body["token_type"])
		assert.Equal(t, true, introspect(t, p, "web", "web-secret", refresh)["active"])
	})

	t.Run("each fallback hit is logged without the token", func(t *testing.T) {
		store := NewMemoryTokenStore()
		p := hashedTestPlugin(store, enable)
		access, _ := legacyRow(t, store)
		logger := &captureLogger{Logger: logging.NewDevLogger()}
		ctx := logging.With(testCtx(""), logger)

		_, err := p.extractIdentityFromOAuthToken(bearerCtx(ctx, access))
		require.NoError(t, err)
		require.Len(t, logger.warnings, 1)
		assert.Contains(t, logger.warnings[0], "legacy fallback")
		assert.Contains(t, logger.warnings[0], "oauth.legacyRawTokenLookup")
		assert.NotContains(t, logger.warnings[0], access)

		// A digest hit is silent.
		fresh, _ := exchangeCode(t, p, obtainCode(t, p, "user-1", "read"))
		_, err = p.extractIdentityFromOAuthToken(bearerCtx(ctx, fresh))
		require.NoError(t, err)
		assert.Len(t, logger.warnings, 1)
	})

	t.Run("refreshing a legacy token migrates the grant to digests", func(t *testing.T) {
		store := NewMemoryTokenStore()
		p := hashedTestPlugin(store, enable)
		access, refresh := legacyRow(t, store)

		w, body := refreshTokens(t, p, refresh)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		access2, _ := body["access_token"].(string)
		refresh2, _ := body["refresh_token"].(string)

		ctx := context.Background()
		_, err := store.GetByAccess(ctx, access)
		require.Error(t, err, "legacy access row must be removed on refresh")
		_, err = store.GetByRefresh(ctx, refresh)
		require.Error(t, err, "legacy refresh row must be removed on refresh")
		_, err = store.GetByAccess(ctx, TokenDigest(access2))
		require.NoError(t, err, "replacement access token must be stored by digest")
		_, err = store.GetByRefresh(ctx, TokenDigest(refresh2))
		require.NoError(t, err)
		_, err = store.GetByAccess(ctx, access2)
		require.Error(t, err, "replacement token must not be stored raw")

		_, err = p.extractIdentityFromOAuthToken(bearerCtx(testCtx(""), access))
		require.ErrorIs(t, err, auth.ErrInvalidToken)
	})

	t.Run("revoking a legacy token removes the whole grant", func(t *testing.T) {
		store := NewMemoryTokenStore()
		p := hashedTestPlugin(store, enable)
		access, refresh := legacyRow(t, store)

		w, _ := postForm(t, p.revokeHandler(), "/oauth/revoke", url.Values{"token": {access}}, "web", "web-secret")
		require.Equal(t, http.StatusOK, w.Code)
		_, err := store.GetByAccess(context.Background(), access)
		require.Error(t, err)
		_, err = store.GetByRefresh(context.Background(), refresh)
		require.Error(t, err)
	})

	t.Run("digest lookups still work and are preferred", func(t *testing.T) {
		store := newRecordingStore()
		p := hashedTestPlugin(store, enable)
		access, _ := exchangeCode(t, p, obtainCode(t, p, "user-1", "read"))
		before := len(store.values())
		_, err := p.extractIdentityFromOAuthToken(bearerCtx(testCtx(""), access))
		require.NoError(t, err)
		assert.Equal(t, []string{TokenDigest(access)}, store.values()[before:],
			"a digest hit must not be followed by a raw lookup")
	})

	// With the fallback on, the store is also queried by raw value. A stolen
	// digest must not be usable as that raw value.
	t.Run("a stored digest cannot be presented as a token", func(t *testing.T) {
		store := newRecordingStore()
		p := hashedTestPlugin(store, enable)
		access, refresh := exchangeCode(t, p, obtainCode(t, p, "user-1", "read"))
		before := len(store.values())

		_, err := p.extractIdentityFromOAuthToken(bearerCtx(testCtx(""), TokenDigest(access)))
		require.ErrorIs(t, err, auth.ErrInvalidToken)
		assert.False(t, IsOAuthRequest(p.injectOAuthContext(bearerCtx(testCtx(""), TokenDigest(access)))))
		assert.Equal(t, false, introspect(t, p, "web", "web-secret", TokenDigest(access))["active"])
		w, _ := refreshTokens(t, p, TokenDigest(refresh))
		assert.NotEqual(t, http.StatusOK, w.Code)
		postForm(t, p.revokeHandler(), "/oauth/revoke", url.Values{"token": {TokenDigest(access)}}, "web", "web-secret")

		for _, v := range store.values()[before:] {
			assert.NotEqual(t, TokenDigest(access), v, "store was queried with the presented digest")
			assert.NotEqual(t, TokenDigest(refresh), v, "store was queried with the presented digest")
		}
		_, err = p.extractIdentityFromOAuthToken(bearerCtx(testCtx(""), access))
		require.NoError(t, err, "the real token must have survived the attempts")
	})
}

func TestStoredDigestIsNotAToken(t *testing.T) {
	store := NewMemoryTokenStore()
	p := hashedTestPlugin(store, nil)
	access, refresh := exchangeCode(t, p, obtainCode(t, p, "user-1", "read"))

	_, err := p.extractIdentityFromOAuthToken(bearerCtx(testCtx(""), TokenDigest(access)))
	require.ErrorIs(t, err, auth.ErrInvalidToken)
	w, _ := refreshTokens(t, p, TokenDigest(refresh))
	assert.NotEqual(t, http.StatusOK, w.Code)
}

func TestOAuthSessionID(t *testing.T) {
	store := NewMemoryTokenStore()
	p := hashedTestPlugin(store, nil)
	access, refresh := exchangeCode(t, p, obtainCode(t, p, "user-1", "read"))
	otherAccess, _ := exchangeCode(t, p, obtainCode(t, p, "user-2", "read"))

	id1, err := p.extractIdentityFromOAuthToken(bearerCtx(testCtx(""), access))
	require.NoError(t, err)
	id2, err := p.extractIdentityFromOAuthToken(bearerCtx(testCtx(""), access))
	require.NoError(t, err)
	other, err := p.extractIdentityFromOAuthToken(bearerCtx(testCtx(""), otherAccess))
	require.NoError(t, err)
	assert.Equal(t, "user-2", other.Subject)

	t.Run("stable for the life of the token and across instances", func(t *testing.T) {
		assert.Equal(t, id1.SessionID, id2.SessionID)
		// A second plugin instance sharing the store derives the same ID.
		p2 := hashedTestPlugin(store, nil)
		id3, err := p2.extractIdentityFromOAuthToken(bearerCtx(testCtx(""), access))
		require.NoError(t, err)
		assert.Equal(t, id1.SessionID, id3.SessionID)
	})

	t.Run("unique per token", func(t *testing.T) {
		assert.NotEqual(t, id1.SessionID, other.SessionID)
	})

	t.Run("does not leak the token or its storage key", func(t *testing.T) {
		assert.Len(t, id1.SessionID, 22)
		assert.NotEqual(t, access[:16], id1.SessionID, "v0.6 derivation: a prefix of the raw token")
		for n := 6; n <= len(id1.SessionID); n++ {
			assert.NotContains(t, access, id1.SessionID[:n])
			assert.NotContains(t, TokenDigest(access), id1.SessionID[:n])
		}
		assert.Equal(t, SessionIDForTokenDigest(TokenDigest(access)), id1.SessionID,
			"derivable from the stored record without the token")
	})

	t.Run("changes when the token is refreshed", func(t *testing.T) {
		_, body := refreshTokens(t, p, refresh)
		access2, _ := body["access_token"].(string)
		require.NotEmpty(t, access2)
		id, err := p.extractIdentityFromOAuthToken(bearerCtx(testCtx(""), access2))
		require.NoError(t, err)
		assert.NotEqual(t, id1.SessionID, id.SessionID)
	})

	t.Run("the same with the legacy fallback", func(t *testing.T) {
		legacyStore := NewMemoryTokenStore()
		lp := hashedTestPlugin(legacyStore, func(b *Builder) { b.WithLegacyRawTokenLookup(true) })
		legacyAccess, _ := legacyRow(t, legacyStore)
		a, err := lp.extractIdentityFromOAuthToken(bearerCtx(testCtx(""), legacyAccess))
		require.NoError(t, err)
		b, err := lp.extractIdentityFromOAuthToken(bearerCtx(testCtx(""), legacyAccess))
		require.NoError(t, err)
		assert.Equal(t, a.SessionID, b.SessionID)
		assert.Equal(t, oauthSessionID(legacyAccess), a.SessionID)
	})

	// A record written before v0.7.0 holds the raw access token. The helper
	// applications are told to call with info.Access must still produce the
	// SessionID the token gets when presented, or blocking it would silently
	// do nothing; and it must never derive anything from the raw value itself.
	t.Run("derived from a digest even for a legacy raw record", func(t *testing.T) {
		legacyStore := NewMemoryTokenStore()
		lp := hashedTestPlugin(legacyStore, func(b *Builder) { b.WithLegacyRawTokenLookup(true) })
		legacyAccess, legacyRefresh := legacyRow(t, legacyStore)
		info, err := legacyStore.GetByRefresh(context.Background(), legacyRefresh)
		require.NoError(t, err)
		require.Equal(t, legacyAccess, info.Access, "the legacy record holds the raw token")

		id, err := lp.extractIdentityFromOAuthToken(bearerCtx(testCtx(""), legacyAccess))
		require.NoError(t, err)
		assert.Equal(t, id.SessionID, SessionIDForTokenDigest(info.Access))
		assert.Equal(t, SessionIDForTokenDigest(TokenDigest(legacyAccess)), SessionIDForTokenDigest(legacyAccess))
		// A digest is used as it is, not hashed again.
		d := TokenDigest(access)
		assert.NotEqual(t, SessionIDForTokenDigest(TokenDigest(d)), SessionIDForTokenDigest(d))
	})
}

// The blocklist is consulted through a real server in e2e_test.go. These
// cover what is awkward to reach from there.
func TestBlockedSession(t *testing.T) {
	bl := &testBlocklist{blocked: map[string]bool{}}
	refreshWith := func(p *OAuthPlugin, refresh string) (*httptest.ResponseRecorder, map[string]any) {
		form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}}
		req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth("web", "web-secret")
		req = req.WithContext(auth.WithBlockist(testCtx(""), bl))
		w := httptest.NewRecorder()
		p.tokenHandler().ServeHTTP(w, req)
		var body map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &body)
		return w, body
	}

	t.Run("a blocked token contributes no identity and no scopes", func(t *testing.T) {
		p := hashedTestPlugin(NewMemoryTokenStore(), nil)
		access, _ := exchangeCode(t, p, obtainCode(t, p, "user-1", "read"))
		ctx := auth.WithBlockist(testCtx(""), bl)
		id, err := p.extractIdentityFromOAuthToken(bearerCtx(ctx, access))
		require.NoError(t, err)
		require.True(t, IsOAuthRequest(p.injectOAuthContext(bearerCtx(ctx, access))))

		added, err := auth.Block(ctx, id.SessionID, time.Time{})
		require.NoError(t, err)
		require.True(t, added)
		_, err = p.extractIdentityFromOAuthToken(bearerCtx(ctx, access))
		require.ErrorIs(t, err, auth.ErrRevoked)
		assert.False(t, IsOAuthRequest(p.injectOAuthContext(bearerCtx(ctx, access))))
	})

	t.Run("refresh of a blocked legacy grant is refused and the legacy rows removed", func(t *testing.T) {
		store := NewMemoryTokenStore()
		p := hashedTestPlugin(store, func(b *Builder) { b.WithLegacyRawTokenLookup(true) })
		access, refresh := legacyRow(t, store)
		info, err := store.GetByAccess(context.Background(), access)
		require.NoError(t, err)
		_, err = bl.Block(context.Background(), SessionIDForTokenDigest(info.Access), time.Time{})
		require.NoError(t, err)

		w, body := refreshWith(p, refresh)
		assert.Equal(t, http.StatusBadRequest, w.Code)
		assert.Equal(t, "invalid_grant", body["error"])
		_, err = store.GetByRefresh(context.Background(), refresh)
		require.Error(t, err)
		_, err = store.GetByAccess(context.Background(), access)
		require.Error(t, err)
	})

	t.Run("the block is only acted on for the grant's own client", func(t *testing.T) {
		store := NewMemoryTokenStore()
		p := hashedTestPlugin(store, nil)
		access, refresh := exchangeCode(t, p, obtainCode(t, p, "user-1", "read"))
		_, blockErr := bl.Block(context.Background(), SessionIDForTokenDigest(TokenDigest(access)), time.Time{})
		require.NoError(t, blockErr)

		// Another client presenting the refresh token learns nothing and
		// removes nothing.
		form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}}
		req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth("other", "other-secret")
		req = req.WithContext(auth.WithBlockist(testCtx(""), bl))
		w := httptest.NewRecorder()
		p.tokenHandler().ServeHTTP(w, req)
		assert.Equal(t, http.StatusUnauthorized, w.Code)
		_, err := store.GetByRefresh(context.Background(), TokenDigest(refresh))
		require.NoError(t, err)
	})

	t.Run("a blocklist error refuses the refresh and keeps the grant", func(t *testing.T) {
		store := NewMemoryTokenStore()
		p := hashedTestPlugin(store, nil)
		_, refresh := exchangeCode(t, p, obtainCode(t, p, "user-1", "read"))

		bl.fail = true
		w, body := refreshWith(p, refresh)
		bl.fail = false
		assert.Equal(t, http.StatusServiceUnavailable, w.Code)
		assert.Nil(t, body["access_token"])
		_, err := store.GetByRefresh(context.Background(), TokenDigest(refresh))
		require.NoError(t, err, "an outage must not delete a grant that was never blocked")

		w, _ = refreshWith(p, refresh)
		assert.Equal(t, http.StatusOK, w.Code, w.Body.String())
	})
}

// testBlocklist is a minimal auth.Blocklist whose lookups can be made to fail.
type testBlocklist struct {
	blocked map[string]bool
	fail    bool
}

func (b *testBlocklist) IsBlocked(_ context.Context, key string) (bool, error) {
	if b.fail {
		return false, assert.AnError
	}
	return b.blocked[key], nil
}

func (b *testBlocklist) Block(_ context.Context, key string, _ time.Time) (bool, error) {
	added := !b.blocked[key]
	b.blocked[key] = true
	return added, nil
}

// With the fallback on, the store must still not be handed the raw value of a
// credential it holds a hashed record for: not when it is removed (code
// redemption, refresh rotation, revocation) and not when it is presented as
// the wrong kind of token.
func TestLegacyRawTokenLookup_CurrentTokensStayHashed(t *testing.T) {
	store := newRecordingStore()
	p := hashedTestPlugin(store, func(b *Builder) { b.WithLegacyRawTokenLookup(true) })
	secrets := map[string]string{}
	assertNoneRaw := func(step string) {
		t.Helper()
		for _, v := range store.values() {
			if name, ok := secrets[v]; ok {
				t.Errorf("%s: the store received the raw %s", step, name)
			}
		}
	}

	code := obtainCode(t, p, "user-1", "read")
	secrets[code] = "authorization code"
	access, refresh := exchangeCode(t, p, code)
	secrets[access], secrets[refresh] = "access token", "refresh token"
	assertNoneRaw("code exchange")

	// Presented as the wrong kind: no hint tries access first, then refresh.
	assert.Equal(t, true, introspect(t, p, "web", "web-secret", refresh)["active"])
	assertNoneRaw("introspection without a hint")
	for _, hint := range []struct{ token, hint string }{{refresh, "access_token"}, {access, "refresh_token"}} {
		_, body := postForm(t, p.introspectHandler(), "/oauth/introspect",
			url.Values{"token": {hint.token}, "token_type_hint": {hint.hint}}, "web", "web-secret")
		assert.Equal(t, false, body["active"])
		postForm(t, p.revokeHandler(), "/oauth/revoke",
			url.Values{"token": {hint.token}, "token_type_hint": {hint.hint}}, "web", "web-secret")
	}
	assertNoneRaw("wrong token_type_hint")
	w, _ := postForm(t, p.tokenHandler(), "/oauth/token", url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {access}}, "web", "web-secret")
	assert.NotEqual(t, http.StatusOK, w.Code)
	_, err := p.extractIdentityFromOAuthToken(bearerCtx(testCtx(""), refresh))
	require.Error(t, err)
	assertNoneRaw("token presented at the wrong endpoint")
	_, err = p.extractIdentityFromOAuthToken(bearerCtx(testCtx(""), access))
	require.NoError(t, err, "the wrong-hint revocations must not have removed anything")

	// Rotation removes the old pair.
	w, body := refreshTokens(t, p, refresh)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	access2, _ := body["access_token"].(string)
	refresh2, _ := body["refresh_token"].(string)
	secrets[access2], secrets[refresh2] = "rotated access token", "rotated refresh token"
	assertNoneRaw("refresh")
	_, err = store.TokenStore.GetByAccess(context.Background(), TokenDigest(access))
	require.Error(t, err, "rotation must still remove the old access record")
	_, err = store.TokenStore.GetByRefresh(context.Background(), TokenDigest(refresh))
	require.Error(t, err, "rotation must still remove the old refresh record")

	// Revocation, without a hint and by refresh token.
	postForm(t, p.revokeHandler(), "/oauth/revoke", url.Values{"token": {refresh2}}, "web", "web-secret")
	_, err = store.TokenStore.GetByAccess(context.Background(), TokenDigest(access2))
	require.Error(t, err)
	// Checked before the next line on purpose: once its records are gone a
	// value is no longer a credential, and is looked up raw like any unknown.
	assertNoneRaw("revocation")
}

// A legacy record is removed under the raw key it is stored by, and by
// nothing else: the adapter does not guess.
func TestLegacyRawTokenLookup_RemovesOnlyByMatchedKey(t *testing.T) {
	store := newRecordingStore()
	a := newTokenStoreAdapter(store)
	a.legacyRawLookup = func() bool { return true }
	ctx := testCtx("")

	access, refresh := legacyRow(t, store.TokenStore)
	require.NoError(t, a.RemoveByRefresh(ctx, refresh))
	_, err := store.TokenStore.GetByRefresh(ctx, refresh)
	require.Error(t, err, "legacy record must be removed")
	_, err = store.TokenStore.GetByAccess(ctx, access)
	require.NoError(t, err, "only the matched record is removed")

	// A hashed record: removed by digest, raw value never sent.
	require.NoError(t, store.TokenStore.Create(ctx, TokenInfo{ClientID: "web", Access: TokenDigest("current-token"),
		AccessCreateAt: time.Now(), AccessExpiresIn: time.Hour}))
	before := len(store.values())
	require.NoError(t, a.RemoveByAccess(ctx, "current-token"))
	assert.NotContains(t, store.values()[before:], "current-token")
	_, err = store.TokenStore.GetByAccess(ctx, TokenDigest("current-token"))
	require.Error(t, err)

	// With the fallback off nothing is looked up before a removal.
	a.legacyRawLookup = nil
	before = len(store.values())
	require.NoError(t, a.RemoveByAccess(ctx, "whatever"))
	assert.Equal(t, []string{TokenDigest("whatever")}, store.values()[before:])
}

func TestClientSecretHashing(t *testing.T) {
	t.Run("generated secret verifies against its stored form", func(t *testing.T) {
		secret, stored, err := GenerateClientSecret()
		require.NoError(t, err)
		assert.Len(t, secret, 43, "256 bits, base64url")
		assert.True(t, IsHashedClientSecret(stored))
		assert.NotContains(t, stored, secret)
		assert.True(t, verifyClientSecret(stored, secret))

		secret2, stored2, err := GenerateClientSecret()
		require.NoError(t, err)
		assert.NotEqual(t, secret, secret2)
		assert.False(t, verifyClientSecret(stored, secret2))
		assert.False(t, verifyClientSecret(stored2, secret))
	})

	t.Run("the stored form is not itself a credential", func(t *testing.T) {
		secret, stored, err := GenerateClientSecret()
		require.NoError(t, err)
		assert.False(t, verifyClientSecret(stored, stored))
		assert.False(t, verifyClientSecret(stored, strings.TrimPrefix(stored, "sha256:")))
		assert.False(t, verifyClientSecret(stored, HashClientSecret(stored)))
		assert.True(t, verifyClientSecret(stored, secret))
	})

	t.Run("empty and malformed values never verify", func(t *testing.T) {
		assert.False(t, verifyClientSecret("", ""))
		assert.False(t, verifyClientSecret("", "x"))
		assert.False(t, verifyClientSecret("plain", ""))
		assert.False(t, verifyClientSecret("sha256:", ""))
		assert.False(t, verifyClientSecret("sha256:", "sha256:"), "malformed hash must not fall back to plaintext compare")
		assert.False(t, verifyClientSecret("sha256:short", "sha256:short"))
		assert.False(t, verifyClientSecret("sha256:"+strings.Repeat("!", 43), "sha256:"+strings.Repeat("!", 43)))
		assert.False(t, verifyClientSecret(HashClientSecret(""), ""))
	})

	t.Run("plaintext stored secrets keep working", func(t *testing.T) {
		assert.True(t, verifyClientSecret("legacy-secret", "legacy-secret"))
		assert.False(t, verifyClientSecret("legacy-secret", "legacy-secreT"))
		assert.False(t, verifyClientSecret("legacy-secret", "legacy-secret "))
		assert.False(t, verifyClientSecret("legacy-secret", HashClientSecret("legacy-secret")))
	})

	t.Run("HashClientSecret is idempotent", func(t *testing.T) {
		h := HashClientSecret("s3cret")
		assert.Equal(t, "sha256:"+TokenDigest("s3cret"), h)
		assert.Equal(t, h, HashClientSecret(h))
	})

	t.Run("Validate rejects a malformed stored form", func(t *testing.T) {
		require.Error(t, (&Client{ID: "c", Secret: "sha256:nope"}).Validate())
		require.NoError(t, (&Client{ID: "c", Secret: HashClientSecret("x")}).Validate())
		require.Error(t, (&Client{ID: "c", Secret: ""}).Validate(), "confidential client still needs a secret")
		require.Error(t, (&Client{ID: "c", Public: true, Secret: HashClientSecret("x")}).Validate())
	})

	t.Run("static clients are stored hashed", func(t *testing.T) {
		p := hashedTestPlugin(NewMemoryTokenStore(), nil)
		c, err := p.GetClientStore().GetClient(context.Background(), "web")
		require.NoError(t, err)
		assert.Equal(t, HashClientSecret("web-secret"), c.Secret)
		assert.NotContains(t, c.Secret, "web-secret")
	})

	t.Run("endpoints authenticate against a hashed secret", func(t *testing.T) {
		secret, stored, err := GenerateClientSecret()
		require.NoError(t, err)
		p := hashedTestPlugin(NewMemoryTokenStore(), nil)
		require.NoError(t, p.AddClient(Client{ID: "svc", Secret: stored, Scopes: []string{"read"}}))

		form := url.Values{"grant_type": {"client_credentials"}, "scope": {"read"}}
		w, body := postForm(t, p.tokenHandler(), "/oauth/token", form, "svc", secret)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		access, _ := body["access_token"].(string)

		for name, bad := range map[string]string{
			"stored form":  stored,
			"bare digest":  strings.TrimPrefix(stored, "sha256:"),
			"wrong secret": secret + "x",
			"empty":        "",
		} {
			w, _ = postForm(t, p.tokenHandler(), "/oauth/token", form, "svc", bad)
			assert.NotEqual(t, http.StatusOK, w.Code, "token endpoint accepted %s", name)
			w, _ = postForm(t, p.introspectHandler(), "/oauth/introspect", url.Values{"token": {access}}, "svc", bad)
			assert.Equal(t, http.StatusUnauthorized, w.Code, "introspection accepted %s", name)
			w, _ = postForm(t, p.revokeHandler(), "/oauth/revoke", url.Values{"token": {access}}, "svc", bad)
			assert.Equal(t, http.StatusUnauthorized, w.Code, "revocation accepted %s", name)
		}

		// Form-encoded credentials take the same path.
		form.Set("client_id", "svc")
		form.Set("client_secret", stored)
		w, _ = postForm(t, p.tokenHandler(), "/oauth/token", form, "", "")
		assert.NotEqual(t, http.StatusOK, w.Code)
		form.Set("client_secret", secret)
		w, _ = postForm(t, p.tokenHandler(), "/oauth/token", form, "", "")
		assert.Equal(t, http.StatusOK, w.Code)

		assert.Equal(t, true, introspect(t, p, "svc", secret, access)["active"])
	})
}

// captureLogger records Warnw calls.
type captureLogger struct {
	logging.Logger
	warnings []string
}

func (l *captureLogger) Warnw(msg string, kv ...interface{}) {
	l.warnings = append(l.warnings, msg+" "+fmt.Sprint(kv...))
}

// failingStore wraps a recordingStore and fails chosen Get calls with an
// error that is not ErrInvalidGrant, as a store does when its database is
// unreachable (or when it reports a miss with an error of its own).
type failingStore struct {
	*recordingStore
	// fail decides, per call, whether the Get fails. kind is the method.
	fail func(kind tokenKind, key string) error
}

func (s *failingStore) get(kind tokenKind, key string, get func(context.Context, string) (TokenInfo, error)) (TokenInfo, error) {
	s.record(key)
	if s.fail != nil {
		if err := s.fail(kind, key); err != nil {
			return TokenInfo{}, err
		}
	}
	return get(context.Background(), key)
}

func (s *failingStore) GetByCode(_ context.Context, v string) (TokenInfo, error) {
	return s.get(kindCode, v, s.TokenStore.GetByCode)
}

func (s *failingStore) GetByAccess(_ context.Context, v string) (TokenInfo, error) {
	return s.get(kindAccess, v, s.TokenStore.GetByAccess)
}

func (s *failingStore) GetByRefresh(_ context.Context, v string) (TokenInfo, error) {
	return s.get(kindRefresh, v, s.TokenStore.GetByRefresh)
}

// With the fallback on, a store error that is not "not found" must end the
// lookup. Treating it as a miss sent the raw value of a current, valid token
// to the store on any transient failure.
func TestLegacyRawTokenLookup_StoreErrorIsNotAMiss(t *testing.T) {
	errDown := stderrors.New("connection reset by peer")

	newPlugin := func(t *testing.T) (*OAuthPlugin, *failingStore, map[string]string) {
		t.Helper()
		store := &failingStore{recordingStore: newRecordingStore()}
		p := hashedTestPlugin(store, func(b *Builder) { b.WithLegacyRawTokenLookup(true) })
		code := obtainCode(t, p, "user-1", "read")
		access, refresh := exchangeCode(t, p, code)
		code2 := obtainCode(t, p, "user-1", "read")
		return p, store, map[string]string{access: "access token", refresh: "refresh token", code2: "authorization code"}
	}
	assertNoneRaw := func(t *testing.T, store *failingStore, secrets map[string]string) {
		t.Helper()
		for _, v := range store.values() {
			if name, ok := secrets[v]; ok {
				t.Errorf("the store received the raw %s", name)
			}
		}
	}
	byName := func(secrets map[string]string, name string) string {
		for v, n := range secrets {
			if n == name {
				return v
			}
		}
		return ""
	}
	// Each failure mode: the lookup for the token's own kind fails, or it
	// misses properly and a lookup for another kind fails.
	modes := map[string]func(own tokenKind) func(tokenKind, string) error{
		"own kind fails": func(own tokenKind) func(tokenKind, string) error {
			return func(k tokenKind, _ string) error {
				if k == own {
					return errDown
				}
				return nil
			}
		},
		"every lookup fails": func(tokenKind) func(tokenKind, string) error {
			return func(tokenKind, string) error { return errDown }
		},
		"store reports misses with its own error": func(tokenKind) func(tokenKind, string) error {
			return func(tokenKind, string) error { return stderrors.New("sql: no rows in result set") }
		},
	}

	for name, mode := range modes {
		t.Run(name, func(t *testing.T) {
			p, store, secrets := newPlugin(t)
			access, refresh, code := byName(secrets, "access token"), byName(secrets, "refresh token"), byName(secrets, "authorization code")

			// Bearer authentication: unavailable, not "invalid token".
			store.fail = mode(kindAccess)
			_, err := p.extractIdentityFromOAuthToken(bearerCtx(testCtx(""), access))
			require.ErrorIs(t, err, errTokenStoreUnavailable)
			assert.Equal(t, codes.Unavailable, errors.Code(err))
			require.NotErrorIs(t, err, auth.ErrInvalidToken)
			assert.False(t, IsOAuthRequest(p.injectOAuthContext(bearerCtx(testCtx(""), access))))
			assertNoneRaw(t, store, secrets)

			// Refresh grant: 503, and the grant survives.
			store.fail = mode(kindRefresh)
			w, body := refreshTokens(t, p, refresh)
			assert.Equal(t, http.StatusServiceUnavailable, w.Code, w.Body.String())
			assert.Equal(t, "temporarily_unavailable", body["error"])
			assertNoneRaw(t, store, secrets)

			// Code exchange.
			store.fail = mode(kindCode)
			w, body = postForm(t, p.tokenHandler(), "/oauth/token", url.Values{
				"grant_type": {"authorization_code"}, "code": {code},
				"redirect_uri": {testRedirectURI}, "code_verifier": {testVerifier},
			}, "web", "web-secret")
			assert.Equal(t, http.StatusServiceUnavailable, w.Code, w.Body.String())
			assert.Equal(t, "temporarily_unavailable", body["error"])
			assert.Nil(t, body["access_token"])
			assertNoneRaw(t, store, secrets)

			// The outage ends: nothing was lost or consumed.
			store.fail = nil
			_, err = p.extractIdentityFromOAuthToken(bearerCtx(testCtx(""), access))
			require.NoError(t, err)

			// Introspection and revocation during an outage. (Revocation may
			// succeed when the failing lookup is not the one it needs.)
			for _, tok := range []string{access, refresh} {
				for _, hint := range []string{"", "access_token", "refresh_token"} {
					for _, kind := range []tokenKind{kindAccess, kindRefresh} {
						store.fail = mode(kind)
						form := url.Values{"token": {tok}}
						if hint != "" {
							form.Set("token_type_hint", hint)
						}
						postForm(t, p.introspectHandler(), "/oauth/introspect", form, "web", "web-secret")
						postForm(t, p.revokeHandler(), "/oauth/revoke", form, "web", "web-secret")
					}
				}
			}
			assertNoneRaw(t, store, secrets)
		})
	}

	// A proper miss for the token's own kind, then a failure while checking
	// the other kinds: the value may be a current credential of another
	// kind, so it is not sent raw either.
	t.Run("other kind fails after a miss", func(t *testing.T) {
		p, store, secrets := newPlugin(t)
		refresh := byName(secrets, "refresh token")
		store.fail = func(k tokenKind, _ string) error {
			if k == kindRefresh {
				return errDown
			}
			return nil
		}
		// A refresh token presented as a bearer: the access lookup misses.
		_, err := p.extractIdentityFromOAuthToken(bearerCtx(testCtx(""), refresh))
		require.ErrorIs(t, err, errTokenStoreUnavailable)
		assertNoneRaw(t, store, secrets)
	})

	// The raw lookup itself failing is also an outage, not a miss.
	t.Run("raw lookup fails", func(t *testing.T) {
		store := &failingStore{recordingStore: newRecordingStore()}
		p := hashedTestPlugin(store, func(b *Builder) { b.WithLegacyRawTokenLookup(true) })
		access, _ := legacyRow(t, store.TokenStore)
		store.fail = func(_ tokenKind, key string) error {
			if key == access {
				return errDown
			}
			return nil
		}
		_, err := p.extractIdentityFromOAuthToken(bearerCtx(testCtx(""), access))
		require.ErrorIs(t, err, errTokenStoreUnavailable)
		require.ErrorIs(t, p.tokenStore.remove(testCtx(""), kindAccess, access), errTokenStoreUnavailable,
			"a legacy record that cannot be located must not be reported as removed")

		store.fail = nil
		_, err = p.extractIdentityFromOAuthToken(bearerCtx(testCtx(""), access))
		require.NoError(t, err, "a real miss (ErrInvalidGrant) still reaches the legacy row")
	})

	// With the fallback off nothing changes: a store error is a failed
	// lookup and the raw value was never going to be sent.
	t.Run("fallback off", func(t *testing.T) {
		store := &failingStore{recordingStore: newRecordingStore()}
		p := hashedTestPlugin(store, nil)
		code := obtainCode(t, p, "user-1", "read")
		access, _ := exchangeCode(t, p, code)
		store.fail = func(tokenKind, string) error { return errDown }
		_, err := p.extractIdentityFromOAuthToken(bearerCtx(testCtx(""), access))
		require.ErrorIs(t, err, auth.ErrInvalidToken)
		assertNoneRaw(t, store, map[string]string{access: "access token"})
	})
}

// The skipped fallback is logged, so that a store which reports misses with
// its own error (and so never reaches its legacy rows) is noticed.
func TestLegacyRawTokenLookup_StoreErrorIsLogged(t *testing.T) {
	store := &failingStore{recordingStore: newRecordingStore()}
	store.fail = func(tokenKind, string) error { return stderrors.New("no rows") }
	p := hashedTestPlugin(store, func(b *Builder) { b.WithLegacyRawTokenLookup(true) })
	logger := &captureLogger{Logger: logging.NewDevLogger()}
	_, _, err := p.tokenStore.lookup(logging.With(context.Background(), logger), kindAccess, "some-opaque-token")
	require.ErrorIs(t, err, errTokenStoreUnavailable)
	require.Len(t, logger.warnings, 1)
	assert.Contains(t, logger.warnings[0], "ErrInvalidGrant")
	assert.NotContains(t, logger.warnings[0], "some-opaque-token")
}
