package prefab

import (
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func newStartStopServer(t *testing.T) *Server {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	return New(WithListener(ln))
}

// Shutdown before Start must not panic, and Start must then return instead
// of serving.
func TestServer_ShutdownBeforeStart(t *testing.T) {
	s := newStartStopServer(t)
	require.NoError(t, s.Shutdown())

	done := make(chan error, 1)
	go func() { done <- s.Start() }()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("Start did not return after an earlier Shutdown")
	}
}

// Shutdown racing with Start used to dereference a nil *http.Server in
// whichever of the two lost the race.
func TestServer_ShutdownDuringStart(t *testing.T) {
	for range 50 {
		s := newStartStopServer(t)
		go func() { _ = s.Start() }()
		require.NoError(t, s.Shutdown())
	}
}
