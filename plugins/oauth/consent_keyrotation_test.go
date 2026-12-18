package oauth

import (
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dpup/prefab"
	"github.com/dpup/prefab/internal/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newConsentTestKey(t *testing.T) []byte {
	t.Helper()
	b := make([]byte, 32)
	_, err := rand.Read(b)
	require.NoError(t, err)
	return []byte(hex.EncodeToString(b))
}

// noConsentKeyConfig removes every configured source of a consent key and
// the ephemeral opt-in that TestMain sets.
func noConsentKeyConfig(t *testing.T) {
	t.Helper()
	unsetConfig(t, "oauth.consentSigningKey")
	unsetConfig(t, "oauth.consentSigningKeys")
	setConfig(t, "server.ephemeralSigningKeys", "false")
}

// consentInstance is one server instance's OAuth plugin, initialized with
// the given consent keys.
func consentInstance(t *testing.T, keys ...[]byte) *OAuthPlugin {
	t.Helper()
	p := authorizeTestPlugin(nil, func(b *Builder) { b.WithConsentSigningKeys(keys...) })
	require.NoError(t, initPlugin(p))
	return p
}

// approved reports whether the response delivers an authorization code.
func approved(w *httptest.ResponseRecorder) bool {
	return w.Code == http.StatusSeeOther && strings.Contains(w.Header().Get("Location"), "code=")
}

// A consent page rendered before a rotation can be approved throughout the
// first two steps, on any instance, and not once its key has been removed.
func TestConsentKeyRotation_endToEnd(t *testing.T) {
	noConsentKeyConfig(t)
	oldKey, newKey := newConsentTestKey(t), newConsentTestKey(t)

	// Configured as in v0.7.0: one key, through the single-key option.
	before := authorizeTestPlugin(nil, func(b *Builder) { b.WithConsentSigningKey(oldKey) })
	require.NoError(t, initPlugin(before))
	step1 := consentInstance(t, oldKey, newKey)
	step2 := consentInstance(t, newKey, oldKey)
	step3 := consentInstance(t, newKey)

	// decide renders the consent page on one instance and submits the
	// approval to another, as a load balancer may route it.
	decide := func(render, submit *OAuthPlugin) *httptest.ResponseRecorder {
		page := authorizeGET(render, "user-1", authorizeQuery("web"))
		assertConsentPage(t, page)
		return submitConsent(submit, "user-1", consentForm(t, page), ConsentApprove, page.Result().Cookies())
	}

	for name, pair := range map[string][2]*OAuthPlugin{
		"before -> before": {before, before},
		"before -> step1":  {before, step1},
		"step1 -> before":  {step1, before}, // step 1 still signs with the old key
		"before -> step2":  {before, step2},
		"step1 -> step2":   {step1, step2},
		"step2 -> step1":   {step2, step1}, // signed with the new key, which step 1 already verifies
		"step2 -> step2":   {step2, step2},
		"step2 -> step3":   {step2, step3},
		"step3 -> step2":   {step3, step2},
		"step3 -> step3":   {step3, step3},
	} {
		w := decide(pair[0], pair[1])
		assert.True(t, approved(w), "%s: status %d, body %s", name, w.Code, w.Body.String())
	}

	for name, pair := range map[string][2]*OAuthPlugin{
		"before -> step3": {before, step3}, // the old key has been removed
		"step1 -> step3":  {step1, step3},
		"step2 -> before": {step2, before}, // an instance that skipped step 1
		"step3 -> before": {step3, before},
	} {
		w := decide(pair[0], pair[1])
		assert.False(t, approved(w), name)
		assertConsentPage(t, w) // asked again; nothing granted
	}

	t.Run("the browser's consent cookie is kept while any key verifies it", func(t *testing.T) {
		page := authorizeGET(before, "user-1", authorizeQuery("web"))
		cookies := page.Result().Cookies()
		require.Len(t, cookies, 1)
		again := authorizeGET(step2, "user-1", authorizeQuery("web"), cookies...)
		require.Len(t, again.Result().Cookies(), 1)
		assert.Equal(t, cookies[0].Value, again.Result().Cookies()[0].Value, "a second tab does not invalidate the first")

		replaced := authorizeGET(step3, "user-1", authorizeQuery("web"), cookies...)
		require.Len(t, replaced.Result().Cookies(), 1)
		assert.NotEqual(t, cookies[0].Value, replaced.Result().Cookies()[0].Value, "a cookie from a removed key is replaced")
	})
}

// What a consent form is bound to does not depend on how many keys verify.
func TestConsentKeyRotation_bindingsHoldForEveryKey(t *testing.T) {
	noConsentKeyConfig(t)
	oldKey, newKey := newConsentTestKey(t), newConsentTestKey(t)
	signer := consentInstance(t, oldKey)
	p := consentInstance(t, newKey, oldKey)

	page := authorizeGET(signer, "user-1", authorizeQuery("web"))
	fields, cookies := consentForm(t, page), page.Result().Cookies()

	t.Run("another user", func(t *testing.T) {
		w := submitConsent(p, "user-2", fields, ConsentApprove, cookies)
		assert.False(t, approved(w))
	})
	t.Run("another client", func(t *testing.T) {
		tampered := consentForm(t, page)
		tampered.Set("client_id", "other")
		assert.False(t, approved(submitConsent(p, "user-1", tampered, ConsentApprove, cookies)))
	})
	t.Run("another scope", func(t *testing.T) {
		tampered := consentForm(t, page)
		tampered.Set("scope", "read write")
		assert.False(t, approved(submitConsent(p, "user-1", tampered, ConsentApprove, cookies)))
	})
	t.Run("without the cookie", func(t *testing.T) {
		assert.False(t, approved(submitConsent(p, "user-1", fields, ConsentApprove, nil)))
	})
	t.Run("single use", func(t *testing.T) {
		require.True(t, approved(submitConsent(p, "user-1", fields, ConsentApprove, cookies)), "control")
		assert.False(t, approved(submitConsent(p, "user-1", fields, ConsentApprove, cookies)))
	})

	t.Run("verifyConsentTokenAny", func(t *testing.T) {
		params := authorizeParams{ClientID: "web", RedirectURI: testRedirectURI, ResponseType: "code", Scope: "read"}
		k1, k2, k3 := deriveConsentKey(oldKey), deriveConsentKey(newKey), deriveConsentKey(newConsentTestKey(t))
		now := time.Now()
		token := consentToken(k1, "form", "nonce", "user-1", params, now.Add(time.Minute))

		assert.True(t, verifyConsentTokenAny([][]byte{k1}, token, "nonce", "user-1", params, now))
		assert.True(t, verifyConsentTokenAny([][]byte{k2, k1}, token, "nonce", "user-1", params, now))
		assert.True(t, verifyConsentTokenAny([][]byte{k1, k2}, token, "nonce", "user-1", params, now))
		assert.False(t, verifyConsentTokenAny([][]byte{k2, k3}, token, "nonce", "user-1", params, now))
		assert.False(t, verifyConsentTokenAny(nil, token, "nonce", "user-1", params, now))
		assert.False(t, verifyConsentTokenAny([][]byte{k2, k1}, token, "nonce", "user-2", params, now))
		assert.False(t, verifyConsentTokenAny([][]byte{k2, k1}, token, "nonce", "user-1", params, now.Add(time.Hour)), "expired")

		// A token anyone can compute, with the empty key, verifies with no list.
		forged := consentToken(nil, "form", "nonce", "user-1", params, now.Add(time.Minute))
		assert.False(t, verifyConsentTokenAny([][]byte{nil}, forged, "nonce", "user-1", params, now))
		assert.False(t, verifyConsentTokenAny([][]byte{k1, {}}, forged, "nonce", "user-1", params, now))
	})
}

func TestInit_ConsentSigningKeyLists(t *testing.T) {
	a, b := newConsentTestKey(t), newConsentTestKey(t)
	build := func(mod func(*Builder)) *OAuthPlugin {
		builder := NewBuilder().WithIssuer("https://auth.example.com")
		if mod != nil {
			mod(builder)
		}
		return builder.Build()
	}
	derived := func(keys ...[]byte) [][]byte { return deriveConsentKeys(keys) }

	t.Run("option", func(t *testing.T) {
		noConsentKeyConfig(t)
		setConfigValue(t, "oauth.consentSigningKey", string(newConsentTestKey(t)))
		p := build(func(bld *Builder) { bld.WithConsentSigningKeys(a, b) })
		require.NoError(t, initPlugin(p))
		assert.Equal(t, deriveConsentKey(a), p.consentSigningKey(), "the first key signs")
		assert.Equal(t, derived(a, b), p.consentVerifyingKeys())
	})

	t.Run("the last option wins", func(t *testing.T) {
		noConsentKeyConfig(t)
		p := build(func(bld *Builder) { bld.WithConsentSigningKeys(a, b).WithConsentSigningKey(b) })
		require.NoError(t, initPlugin(p))
		assert.Equal(t, derived(b), p.consentVerifyingKeys())

		p = build(func(bld *Builder) { bld.WithConsentSigningKey(b).WithConsentSigningKeys(a, b) })
		require.NoError(t, initPlugin(p))
		assert.Equal(t, derived(a, b), p.consentVerifyingKeys())
	})

	t.Run("config: a single string, with or without a comma, is one key", func(t *testing.T) {
		noConsentKeyConfig(t)
		setConfigValue(t, "oauth.consentSigningKey", string(a))
		p := build(nil)
		require.NoError(t, initPlugin(p))
		assert.Equal(t, derived(a), p.consentVerifyingKeys())

		joined := string(a) + "," + string(b)
		setConfigValue(t, "oauth.consentSigningKey", joined)
		p = build(nil)
		require.NoError(t, initPlugin(p))
		assert.Equal(t, derived([]byte(joined)), p.consentVerifyingKeys())
	})

	// v0.7.0 starts with such a value, as the single key "[<a> <b>]".
	t.Run("config: a list under the single key is refused", func(t *testing.T) {
		noConsentKeyConfig(t)
		setConfigValue(t, "oauth.consentSigningKey", []any{string(a), string(b)})
		p := build(nil)
		err := initPlugin(p)
		require.ErrorContains(t, err, "oauth.consentSigningKey must be a single string")
		require.ErrorContains(t, err, "use oauth.consentSigningKeys (environment variable PF__OAUTH__CONSENT_SIGNING_KEYS)")
		assert.NotContains(t, err.Error(), string(a))
		assert.Empty(t, p.consentSigningKey())
	})

	t.Run("config: a list", func(t *testing.T) {
		noConsentKeyConfig(t)
		setConfigValue(t, "oauth.consentSigningKeys", []any{string(a), string(b)})
		p := build(nil)
		require.NoError(t, initPlugin(p))
		assert.Equal(t, derived(a, b), p.consentVerifyingKeys())
	})

	t.Run("config: oauth.consentSigningKeys", func(t *testing.T) {
		noConsentKeyConfig(t)
		setConfigValue(t, "oauth.consentSigningKeys", []string{string(b), string(a)})
		p := build(nil)
		require.NoError(t, initPlugin(p))
		assert.Equal(t, derived(b, a), p.consentVerifyingKeys())
	})

	t.Run("config: both keys set", func(t *testing.T) {
		noConsentKeyConfig(t)
		setConfigValue(t, "oauth.consentSigningKey", string(a))
		setConfigValue(t, "oauth.consentSigningKeys", []string{string(b)})
		p := build(nil)
		err := initPlugin(p)
		require.ErrorContains(t, err, "both oauth.consentSigningKey (PF__OAUTH__CONSENT_SIGNING_KEY) and "+
			"oauth.consentSigningKeys (PF__OAUTH__CONSENT_SIGNING_KEYS) are set")
		assert.Empty(t, p.consentSigningKey())
	})

	t.Run("config: set but empty keeps its v0.7.0 error", func(t *testing.T) {
		noConsentKeyConfig(t)
		setConfigValue(t, "oauth.consentSigningKey", "")
		err := initPlugin(build(nil))
		require.EqualError(t, err, "oauth: config key oauth.consentSigningKey is set but empty")
	})

	t.Run("bad lists stop the server, with or without ephemeral keys", func(t *testing.T) {
		var tooMany [][]byte
		for range prefab.MaxSigningKeys + 1 {
			tooMany = append(tooMany, newConsentTestKey(t))
		}
		for name, tt := range map[string]struct {
			keys [][]byte
			want string
		}{
			"empty list":  {nil, "the OAuth consent signing key list is empty"},
			"empty entry": {[][]byte{a, nil}, "key 2 of 2 in the OAuth consent signing key list is blank"},
			"short entry": {[][]byte{[]byte("helloworld"), a}, "key 1 of 2 in the OAuth consent signing key list is 10 bytes"},
			"sample":      {[][]byte{a, []byte("demo-consent-signing-key-change-me")}, "key 2 of 2"},
			"duplicate":   {[][]byte{a, b, a}, "keys 1 and 3 in the OAuth consent signing key list are the same key"},
			"too many":    {tooMany, "at most 8 are allowed"},
		} {
			for _, ephemeral := range []string{"false", "true"} {
				noConsentKeyConfig(t)
				setConfig(t, "server.ephemeralSigningKeys", ephemeral)
				setConfig(t, "address", "http://localhost:8000")

				p := build(func(bld *Builder) { bld.WithConsentSigningKeys(tt.keys...) })
				err := initPlugin(p)
				require.ErrorContains(t, err, tt.want, name)
				assert.NotContains(t, err.Error(), string(a), name)
				assert.Empty(t, p.consentSigningKey(), name)
				assert.Empty(t, p.consentVerifyingKeys(), name)

				items := make([]any, len(tt.keys))
				for i, k := range tt.keys {
					items[i] = string(k)
				}
				setConfigValue(t, "oauth.consentSigningKeys", items)
				p = build(nil)
				require.ErrorContains(t, initPlugin(p), tt.want, name)
				assert.Empty(t, p.consentSigningKey(), name)
			}
		}
	})

	// Not new, and deliberately unchanged: the single-key option has never
	// validated its key beyond "not empty", and an application that passes a
	// short one must keep starting.
	t.Run("the single-key option accepts what it accepted in v0.7.0", func(t *testing.T) {
		noConsentKeyConfig(t)
		p := build(func(bld *Builder) { bld.WithConsentSigningKey([]byte("short-but-accepted")) })
		require.NoError(t, initPlugin(p))
		assert.Equal(t, derived([]byte("short-but-accepted")), p.consentVerifyingKeys())
	})
}

// setConfigValue sets a config key to a value of any type for the length of
// a test.
func setConfigValue(t *testing.T, key string, value any) {
	t.Helper()
	unsetConfig(t, key)
	require.NoError(t, prefab.Config.Set(key, value))
}

// Both forms of the consent key are registered as secrets, which is what
// keeps them out of templates (templates.exposeConfig) and out of anything
// else that lists configuration.
func TestConsentSigningKeys_areRegisteredSecret(t *testing.T) {
	assert.Contains(t, config.SecretKeys(), "oauth.consentSigningKey")
	assert.Contains(t, config.SecretKeys(), "oauth.consentSigningKeys")
}
