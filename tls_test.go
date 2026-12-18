package prefab

import (
	"crypto/tls"
	"crypto/x509"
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
	assert.Equal(t, uint16(tls.VersionTLS13), cfg.MinVersion, "TLS 1.2 is opt-in, see tlsConfigWithMinVersion")
	assert.Equal(t, uint16(tls.VersionTLS13), cfg.MaxVersion)
	assert.Equal(t, []string{"h2"}, cfg.NextProtos)
}

// The Gateway's loopback client only ever talks to this server, so it is held
// to TLS 1.3 whatever minimum the server accepts from other clients.
func TestLoopbackClientTLSConfig(t *testing.T) {
	pool := x509.NewCertPool()
	cfg := loopbackClientTLSConfig(pool)
	assert.Equal(t, uint16(tls.VersionTLS13), cfg.MinVersion)
	assert.Equal(t, uint16(tls.VersionTLS13), cfg.MaxVersion)
	assert.Same(t, pool, cfg.RootCAs)
	assert.False(t, cfg.InsecureSkipVerify)
	assert.Nil(t, cfg.CurvePreferences)
	assert.Nil(t, cfg.CipherSuites)

	// And for real: it refuses to talk to a server that only offers TLS 1.2,
	// while a config with the TLS 1.2 opt-out connects to the same server.
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12}
	srv.StartTLS()
	defer srv.Close()
	pool.AddCert(srv.Certificate())

	dial := func(cfg *tls.Config) error {
		cfg.ServerName = "example.com" // A name on httptest's certificate.
		cfg.NextProtos = nil
		d := tls.Dialer{Config: cfg}
		conn, err := d.DialContext(t.Context(), "tcp", srv.Listener.Addr().String())
		if err == nil {
			_ = conn.Close()
		}
		return err
	}
	err := dial(loopbackClientTLSConfig(pool))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "protocol version")

	optOut := tlsConfigWithMinVersion(tls.VersionTLS12)
	optOut.RootCAs = pool
	require.NoError(t, dial(optOut))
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
