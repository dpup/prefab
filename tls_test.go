package prefab

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSafeTLSConfig guards against narrowing Go's TLS defaults. Setting
// CurvePreferences would silently disable the hybrid post-quantum key exchange
// group (X25519MLKEM768) that Go negotiates by default. CipherSuites does not
// affect key exchange; it stays nil so TLS 1.2 uses Go's maintained defaults.
func TestSafeTLSConfig(t *testing.T) {
	cfg := safeTLSConfig()

	assert.Nil(t, cfg.CurvePreferences, "CurvePreferences must stay nil to inherit Go's default key exchange groups")
	assert.Nil(t, cfg.CipherSuites, "CipherSuites must stay nil to inherit Go's default TLS 1.2 suites")
	assert.Equal(t, uint16(tls.VersionTLS12), cfg.MinVersion)
	assert.Equal(t, uint16(tls.VersionTLS13), cfg.MaxVersion)
	assert.Equal(t, []string{"h2"}, cfg.NextProtos)
}

// TestSafeTLSConfig_negotiatesHybridKeyExchange checks the behavior the nil
// CurvePreferences is there to preserve: a server using safeTLSConfig and a
// default Go client agree on the hybrid post-quantum key exchange.
//
// It covers the config returned by safeTLSConfig, not every place the server
// uses it.
func TestSafeTLSConfig_negotiatesHybridKeyExchange(t *testing.T) {
	// The hybrid group can be switched off for the whole process, in which
	// case there is nothing to assert.
	godebug := os.Getenv("GODEBUG")
	if strings.Contains(godebug, "tlsmlkem=0") || strings.Contains(godebug, "fips140=only") {
		t.Skipf("hybrid key exchange disabled by GODEBUG=%s", godebug)
	}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	srv.TLS = safeTLSConfig()
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	resp, err := srv.Client().Get(srv.URL)
	require.NoError(t, err)
	defer resp.Body.Close()

	require.NotNil(t, resp.TLS)
	assert.Equal(t, uint16(tls.VersionTLS13), resp.TLS.Version)
	assert.Equal(t, tls.X25519MLKEM768, resp.TLS.CurveID)
}
