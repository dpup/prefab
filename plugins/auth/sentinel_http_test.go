package auth_test

import (
	"fmt"
	"net"
	"net/http"
	"runtime"
	"testing"
	"time"

	"github.com/dpup/prefab"
	"github.com/dpup/prefab/plugins/auth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Unauthenticated calls to /api/auth/assume fail with a decorated copy of
// auth.ErrNotFound. The decoration used to be applied to the package-level
// sentinel itself (errors.Wrap returned the same pointer and Append wrote to
// it), so its message, and the memory it retained, grew with every request:
// 5000 requests left about 540 MiB of live heap. This drives the real endpoint
// and checks that the sentinel and the heap stay as they were.
func TestAssumeIdentityFailuresDoNotGrowSentinel(t *testing.T) {
	var lc net.ListenConfig
	l, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := l.Addr().(*net.TCPAddr).Port
	require.NoError(t, l.Close())

	s := prefab.New(
		prefab.WithHost("127.0.0.1"),
		prefab.WithPort(port),
		prefab.WithPlugin(auth.Plugin(
			auth.WithSigningKey("5a7c2e4b6d8f0a1c3e5a7b9d1f3e2c0c8e6a4f7f3a9c1e5b2d8f4a6c0e9b1d3f"),
			auth.WithDelegationEnabled(true),
		)),
	)
	go func() { _ = s.Start() }()
	t.Cleanup(func() { _ = s.Shutdown() })

	addr := fmt.Sprintf("127.0.0.1:%d", port)
	require.Eventually(t, func() bool {
		var d net.Dialer
		c, err := d.DialContext(t.Context(), "tcp", addr)
		if err != nil {
			return false
		}
		_ = c.Close()
		return true
	}, 5*time.Second, 20*time.Millisecond)

	const body = `{"provider":"google","subject":"victim","reason":"x"}`
	call := func() httpResult {
		return do(t, http.MethodPost, "http://"+addr+"/api/auth/assume", body, map[string]string{xhr: "1"})
	}

	before := auth.ErrNotFound.Error()
	first := call()
	require.Equal(t, http.StatusUnauthorized, first.status, first.body)

	// With in-place mutation each call retained a longer copy of the message:
	// 1500 calls held about 50 MiB.
	const calls = 1500
	var m0, m1 runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m0)
	var last httpResult
	for range calls {
		last = call()
	}
	runtime.GC()
	runtime.ReadMemStats(&m1)

	assert.Equal(t, before, auth.ErrNotFound.Error(), "the sentinel must not change")
	assert.Equal(t, first.status, last.status)
	assert.Equal(t, first.body, last.body, "the response must not depend on how many requests failed before")
	grew := int64(m1.HeapAlloc) - int64(m0.HeapAlloc)
	assert.Less(t, grew, int64(16<<20), "live heap grew by %d bytes over %d failed requests", grew, calls)
}
