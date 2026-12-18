package google

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	perrors "github.com/dpup/prefab/errors"
	"github.com/dpup/prefab/serverutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
	"google.golang.org/grpc/codes"
)

func testPlugin() *GooglePlugin {
	return &GooglePlugin{clientID: "test-client-id", clientSecret: "test-client-secret-of-some-length"}
}

// rawState builds a correctly signed state from arbitrary payload bytes, for
// tests that need contents newOauthState would never produce.
func rawState(p *GooglePlugin, payload, flowSecret string) string {
	encoded := stateEncoding.EncodeToString([]byte(payload))
	return encoded + "." + p.stateMAC(encoded, flowSecret)
}

func splitState(t *testing.T, state string) (payload []byte, encoded, mac string) {
	t.Helper()
	encoded, mac, ok := strings.Cut(state, ".")
	require.True(t, ok)
	payload, err := stateEncoding.DecodeString(encoded)
	require.NoError(t, err)
	return payload, encoded, mac
}

func TestOauthState_RoundTrip(t *testing.T) {
	p := testPlugin()
	secret := oauth2.GenerateVerifier()

	encoded := p.newOauthState("/dashboard?tab=1", "client-state", secret)
	state, err := p.parseState(encoded, secret)
	require.NoError(t, err)
	assert.Equal(t, "/dashboard?tab=1", state.RequestUri)
	assert.Equal(t, "client-state", state.OriginalState)
	assert.InDelta(t, time.Now().Unix(), state.IssuedAt, 2)

	// Only URL-safe characters, so no layer has to escape it.
	assert.Regexp(t, `^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{43}$`, encoded)
}

// A state is useless without the flow secret from the browser that started the
// login. This is the property that stops login CSRF.
func TestParseState_requiresMatchingFlowSecret(t *testing.T) {
	p := testPlugin()
	secret := oauth2.GenerateVerifier()
	encoded := p.newOauthState("/dashboard", "", secret)

	for name, other := range map[string]string{
		"no cookie":                 "",
		"cookie from another login": oauth2.GenerateVerifier(),
		"truncated secret":          secret[:len(secret)-1],
		"secret with a suffix":      secret + "A",
		"secret with different case": func() string {
			if s := strings.ToUpper(secret); s != secret {
				return s
			}
			return strings.ToLower(secret)
		}(),
		"not base64url": strings.Repeat(".", flowSecretLen),
	} {
		t.Run(name, func(t *testing.T) {
			state, err := p.parseState(encoded, other)
			require.Error(t, err)
			assert.Nil(t, state)
		})
	}
}

func TestParseState_rejectsEveryAlteration(t *testing.T) {
	p := testPlugin()
	secret := oauth2.GenerateVerifier()
	good := p.newOauthState("/dashboard", "client-state", secret)
	payload, encoded, mac := splitState(t, good)

	_, err := p.parseState(good, secret)
	require.NoError(t, err, "baseline must verify")

	reencode := func(b []byte) string { return stateEncoding.EncodeToString(b) + "." + mac }
	replace := func(old, repl string) string {
		require.Contains(t, string(payload), old)
		return reencode([]byte(strings.Replace(string(payload), old, repl, 1)))
	}
	macBytes, err := stateEncoding.DecodeString(mac)
	require.NoError(t, err)

	other := p.newOauthState("/elsewhere", "", secret)
	_, otherEncoded, otherMac := splitState(t, other)

	tests := map[string]string{
		// Field changes.
		"redirect changed to another path":   replace(`"/dashboard"`, `"/admin"`),
		"redirect changed to another origin": replace(`"/dashboard"`, `"https://evil.example/"`),
		"client state changed":               replace(`"client-state"`, `"other"`),
		"timestamp moved forward":            replace(`"t":`, `"t":1`),

		// Encodings that the previous format accepted as the same state.
		"unknown member added":     replace(`{`, `{"x":1,`),
		"duplicate member added":   replace(`{`, `{"r":"/admin",`),
		"member name case changed": replace(`"r":`, `"R":`),
		"whitespace added":         replace(`{`, `{ `),
		"trailing data":            reencode(append(append([]byte{}, payload...), ' ')),

		// Alternative spellings of the same bytes.
		"payload with padding":        encoded + "=." + mac,
		"payload in std alphabet":     base64.StdEncoding.EncodeToString(payload) + "." + mac,
		"mac with padding":            encoded + "." + mac + "=",
		"mac in hex":                  encoded + "." + hex.EncodeToString(macBytes),
		"mac in std base64":           encoded + "." + base64.StdEncoding.EncodeToString(macBytes),
		"mac with trailing newline":   good + "\n",
		"leading whitespace":          " " + good,
		"mac with non-canonical bits": encoded + "." + mac[:len(mac)-1] + nonCanonicalLast(mac),

		// Structure.
		"mac removed":              encoded,
		"mac empty":                encoded + ".",
		"payload empty":            "." + mac,
		"extra segment":            good + "." + mac,
		"mac from another state":   encoded + "." + otherMac,
		"payload from another":     otherEncoded + "." + mac,
		"mac truncated":            encoded + "." + mac[:len(mac)-2],
		"only a delimiter":         ".",
		"garbage":                  "not-a-state",
		"the flow secret as state": secret,
	}
	for name, tampered := range tests {
		t.Run(name, func(t *testing.T) {
			require.NotEqual(t, good, tampered)
			state, err := p.parseState(tampered, secret)
			require.Error(t, err)
			assert.Nil(t, state)
		})
	}

	t.Run("empty", func(t *testing.T) {
		_, err := p.parseState("", secret)
		assert.ErrorContains(t, err, "state parameter is empty")
	})
}

// nonCanonicalLast returns a different final base64 character that decodes, in
// lenient mode, to the same bytes: the last character of a 43-character
// encoding carries two unused bits.
func nonCanonicalLast(mac string) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	i := strings.IndexByte(alphabet, mac[len(mac)-1])
	return string(alphabet[i|1])
}

// Even a correctly signed state is rejected when its contents are not exactly
// what newOauthState writes. Defense in depth: reaching this needs the key.
func TestParseState_strictPayload(t *testing.T) {
	p := testPlugin()
	secret := oauth2.GenerateVerifier()
	now := time.Now().Unix()

	valid := func(issuedAt int64) string {
		b, err := json.Marshal(oauthState{RequestUri: "/x", IssuedAt: issuedAt})
		require.NoError(t, err)
		return string(b)
	}
	_, err := p.parseState(rawState(p, valid(now), secret), secret)
	require.NoError(t, err)

	tests := map[string]struct {
		payload string
		wantErr string
	}{
		"expired":              {valid(now - int64(stateExpiration/time.Second) - 5), "expired"},
		"long expired":         {valid(0), "expired"},
		"missing timestamp":    {`{"s":"","r":"/x"}`, "expired"},
		"issued in the future": {valid(now + 3600), "invalid state"},
		"unknown member":       {`{"s":"","r":"/x","t":` + itoa(now) + `,"x":1}`, "invalid state"},
		"not json":             {"hello", "invalid state"},
		"wrong type":           {`{"s":"","r":1,"t":` + itoa(now) + `}`, "invalid state"},
		"empty":                {"", "invalid state"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := p.parseState(rawState(p, tt.payload, secret), secret)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErr)
		})
	}

	t.Run("just inside the expiry window", func(t *testing.T) {
		_, err := p.parseState(rawState(p, valid(now-int64(stateExpiration/time.Second)+5), secret), secret)
		assert.NoError(t, err)
	})
}

func itoa(i int64) string {
	b, _ := json.Marshal(i)
	return string(b)
}

func TestOauthState_DifferentSecrets(t *testing.T) {
	p1 := &GooglePlugin{clientID: "test-client-id", clientSecret: "secret-1-of-reasonable-length"}
	p2 := &GooglePlugin{clientID: "test-client-id", clientSecret: "secret-2-of-reasonable-length"}
	secret := oauth2.GenerateVerifier()

	_, err := p2.parseState(p1.newOauthState("/dashboard", "", secret), secret)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid state")
}

func TestGooglePlugin_stateKey(t *testing.T) {
	p := testPlugin()
	key := p.stateKey()

	assert.Len(t, key, sha256.Size)
	assert.NotEqual(t, []byte(p.clientSecret), key, "the state key must not be the client secret itself")
	assert.Equal(t, key, p.stateKey(), "derivation must be deterministic")

	other := &GooglePlugin{clientSecret: p.clientSecret + "x"}
	assert.NotEqual(t, key, other.stateKey())
}

// The client secret must only ever authenticate to Google. A state signed
// with the secret directly must not verify.
func TestParseState_rejectsClientSecretSignature(t *testing.T) {
	p := testPlugin()
	secret := oauth2.GenerateVerifier()
	_, encoded, _ := splitState(t, p.newOauthState("/dashboard", "", secret))

	h := hmac.New(sha256.New, []byte(p.clientSecret))
	h.Write([]byte(encoded + "." + secret))
	forged := encoded + "." + stateEncoding.EncodeToString(h.Sum(nil))

	_, err := p.parseState(forged, secret)
	require.Error(t, err)
}

// The HKDF label is versioned with the state format. A state in today's format
// whose MAC was made with the key derived under the previous label must not
// verify: that is what stops a state signed by one format's code from being
// accepted by another's. Fails if stateKeyInfo is changed back to v1.
func TestParseState_rejectsPreviousKeyLabel(t *testing.T) {
	const previousLabel = "prefab google oauth state v1"
	p := testPlugin()
	secret := oauth2.GenerateVerifier()
	_, encoded, mac := splitState(t, p.newOauthState("/dashboard", "", secret))

	sign := func(label string) string {
		key, err := hkdf.Key(sha256.New, []byte(p.clientSecret), nil, label, sha256.Size)
		require.NoError(t, err)
		h := hmac.New(sha256.New, key)
		h.Write([]byte(encoded + "." + secret))
		return stateEncoding.EncodeToString(h.Sum(nil))
	}

	// The helper reproduces the real MAC, so the rejection below is down to the
	// label and nothing else.
	require.Equal(t, mac, sign(stateKeyInfo))
	_, err := p.parseState(encoded+"."+sign(stateKeyInfo), secret)
	require.NoError(t, err)

	_, err = p.parseState(encoded+"."+sign(previousLabel), secret)
	require.ErrorIs(t, err, errStateInvalid)
}

// States in the format used before the flow cookie existed carried no browser
// binding. They must not verify, with or without a cookie.
func TestParseState_rejectsLegacyFormat(t *testing.T) {
	p := testPlugin()
	secret := oauth2.GenerateVerifier()

	type legacyState struct {
		OriginalState string    `json:"s"`
		RequestUri    string    `json:"r"`
		TimeStamp     time.Time `json:"t"`
		Signature     string    `json:"sig"`
	}
	s := legacyState{RequestUri: "/dashboard", TimeStamp: time.Now()}
	unsigned, err := json.Marshal(s)
	require.NoError(t, err)
	for _, key := range [][]byte{p.stateKey(), []byte(p.clientSecret)} {
		h := hmac.New(sha256.New, key)
		h.Write([]byte(base64.StdEncoding.EncodeToString(unsigned)))
		s.Signature = hex.EncodeToString(h.Sum(nil))
		signed, err := json.Marshal(s)
		require.NoError(t, err)
		legacy := base64.StdEncoding.EncodeToString(signed)

		_, err = p.parseState(legacy, secret)
		require.Error(t, err)
		_, err = p.parseState(legacy, "")
		require.Error(t, err)
	}
}

func TestValidFlowSecret(t *testing.T) {
	assert.True(t, validFlowSecret(oauth2.GenerateVerifier()))
	assert.True(t, validFlowSecret(strings.Repeat("a", 41)+"-_"))
	for _, bad := range []string{
		"",
		"short",
		strings.Repeat("a", 42),
		strings.Repeat("a", 44),
		strings.Repeat("a", 42) + ".",
		strings.Repeat("a", 42) + "=",
		strings.Repeat("a", 42) + "+",
		strings.Repeat("a", 42) + "/",
		strings.Repeat("a", 42) + " ",
		strings.Repeat("a", 42) + "\x00",
		strings.Repeat("a", 41) + "é",
	} {
		assert.False(t, validFlowSecret(bad), "%q", bad)
	}
}

func TestFlowCookie(t *testing.T) {
	secret := oauth2.GenerateVerifier()

	t.Run("secure deployment", func(t *testing.T) {
		ctx := serverutil.WithCookieMode(t.Context(), serverutil.CookieModeSecure)
		c := newFlowCookie(ctx, secret)
		require.NoError(t, c.Valid())
		assert.Equal(t, "__Host-pf-google-oauth", c.Name)
		assert.Equal(t, secret, c.Value)
		assert.True(t, c.Secure)
		assert.True(t, c.HttpOnly)
		assert.Equal(t, "/", c.Path, "__Host- requires Path=/")
		assert.Empty(t, c.Domain, "__Host- forbids Domain")
		assert.Equal(t, http.SameSiteLaxMode, c.SameSite, "must survive the redirect back from Google")
		assert.Equal(t, 300, c.MaxAge)

		gone := expiredFlowCookie(ctx)
		require.NoError(t, gone.Valid())
		assert.Equal(t, c.Name, gone.Name)
		assert.Equal(t, c.Path, gone.Path)
		assert.Equal(t, c.Domain, gone.Domain)
		assert.Empty(t, gone.Value)
		assert.Negative(t, gone.MaxAge)
		assert.True(t, gone.Secure, "a __Host- cookie can only be overwritten by a Secure one")
	})

	t.Run("local development", func(t *testing.T) {
		ctx := serverutil.WithAddress(t.Context(), "http://localhost:8000")
		c := newFlowCookie(ctx, secret)
		assert.Equal(t, "pf-google-oauth", c.Name)
		assert.False(t, c.Secure)
		assert.True(t, c.HttpOnly)
	})
}

// A state that fails to parse is reported with the plugin's own sentences.
// The parse error is wrapped, not formatted into the message, so text that was
// not written for clients could not reach them.
func TestHandleAuthorizationCode_stateErrorMessage(t *testing.T) {
	p := testPlugin()
	for raw, want := range map[string]string{
		"":         "google: failed to parse state: google: state parameter is empty",
		"x.y":      "google: failed to parse state: google: login was not started in this browser, has expired, or was already completed",
		"no-delim": "google: failed to parse state: google: login was not started in this browser, has expired, or was already completed",
	} {
		_, _, err := p.handleAuthorizationCode(t.Context(), "code", raw, "")
		require.Error(t, err)
		st := perrors.ClientStatus(err)
		assert.Equal(t, codes.InvalidArgument, st.Code())
		assert.Equal(t, want, st.Message())
		assert.Equal(t, want, err.Error())
	}
}
