package prefab

import (
	"bytes"
	"log"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// captureLog redirects the standard logger for the duration of fn and returns
// what was written.
func captureLog(t *testing.T, fn func()) string {
	t.Helper()
	var buf bytes.Buffer
	orig := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(orig)
	fn()
	return buf.String()
}

func TestWithCSRFSigningKey(t *testing.T) {
	b := &builder{csrfSigningKey: []byte("existing")}
	WithCSRFSigningKey("replacement")(b)
	assert.Equal(t, []byte("replacement"), b.csrfSigningKey)
}

// An empty key must never replace the resolved key: HMAC with an empty key
// makes every CSRF token forgeable.
func TestWithCSRFSigningKey_emptyIsIgnored(t *testing.T) {
	for name, opt := range map[string]func(string) ServerOption{
		"WithCSRFSigningKey":            WithCSRFSigningKey,
		"WithCRSFSigningKey deprecated": WithCRSFSigningKey,
	} {
		t.Run(name, func(t *testing.T) {
			for _, blank := range []string{"", " ", "\t\n ", "   "} {
				b := &builder{csrfSigningKey: []byte("existing")}
				out := captureLog(t, func() { opt(blank)(b) })

				assert.Equal(t, []byte("existing"), b.csrfSigningKey, "%q", blank)
				assert.Contains(t, out, "empty key; ignoring it", "%q", blank)
			}
		})
	}
}

func TestWarnIfWeakSigningKey(t *testing.T) {
	tests := []struct {
		name     string
		key      []byte
		wantWarn bool
	}{
		{"empty", nil, true},
		{"31 bytes", []byte(strings.Repeat("k", MinSigningKeyBytes-1)), true},
		{"32 bytes", []byte(strings.Repeat("k", MinSigningKeyBytes)), false},
		{"64 bytes", []byte(strings.Repeat("k", 64)), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out := captureLog(t, func() {
				WarnIfWeakSigningKey("CSRF", "server.csrfSigningKey", tt.key)
			})
			if !tt.wantWarn {
				assert.Empty(t, out)
				return
			}
			assert.Contains(t, out, "at least 32 bytes are recommended")
			assert.Contains(t, out, "server.csrfSigningKey")
			if len(tt.key) > 0 {
				assert.NotContains(t, out, string(tt.key), "the key itself must not be logged")
			}
		})
	}
}

// The sample prefab.yaml keys are long enough to pass the length check but are
// public, so they get their own warning.
func TestWarnIfWeakSigningKey_placeholder(t *testing.T) {
	key := []byte("dev-only-csrf-key-replace-with-32-random-bytes")
	out := captureLog(t, func() {
		WarnIfWeakSigningKey("CSRF", "server.csrfSigningKey", key)
	})
	assert.Contains(t, out, "placeholder from the sample configuration")
	assert.Contains(t, out, "server.csrfSigningKey")
	assert.NotContains(t, out, string(key))
}

func TestIsBlankSigningKey(t *testing.T) {
	for _, k := range []string{"", " ", "\t", "\n", " \r\n "} {
		assert.True(t, IsBlankSigningKey(k), "%q", k)
	}
	for _, k := range []string{"a", " a ", "0"} {
		assert.False(t, IsBlankSigningKey(k), "%q", k)
	}
}

// With an empty key anyone can compute a valid MAC, so verification must fail
// even for a token that was "correctly" signed with it.
func TestVerifyCSRFToken_rejectsEmptyKey(t *testing.T) {
	for _, key := range [][]byte{nil, {}} {
		token := GenerateCSRFToken(key)
		err := VerifyCSRFToken(token, key)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "signing key is empty")
	}

	// Control: a real key round-trips.
	key := []byte(strings.Repeat("k", MinSigningKeyBytes))
	require.NoError(t, VerifyCSRFToken(GenerateCSRFToken(key), key))
}

// A blank configured key falls back to a random one, like an unset key.
func TestResolveCSRFSigningKey_blankConfigFallsBackToRandom(t *testing.T) {
	orig := Config.String("server.csrfSigningKey")
	t.Cleanup(func() { require.NoError(t, Config.Set("server.csrfSigningKey", orig)) })

	for _, blank := range []string{"", "   "} {
		require.NoError(t, Config.Set("server.csrfSigningKey", blank))
		var key []byte
		out := captureLog(t, func() { key = resolveCSRFSigningKey() })
		assert.Len(t, key, 32, "%q", blank)
		assert.Contains(t, out, "randomly generated CSRF signing key")
	}
}
