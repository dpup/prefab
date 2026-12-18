package prefab

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// shutdownProbe is a plugin that records the context its Shutdown was given.
type shutdownProbe struct {
	name string
	err  error

	mu        sync.Mutex
	called    bool
	ctxErr    error
	remaining time.Duration
}

func (p *shutdownProbe) Name() string { return p.name }

func (p *shutdownProbe) Shutdown(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.called = true
	p.ctxErr = ctx.Err()
	if dl, ok := ctx.Deadline(); ok {
		p.remaining = time.Until(dl)
	}
	return p.err
}

// A plugin that fails to shut down must not stop the plugins after it from
// being shut down, and every error must be reported.
func TestRegistryShutdown_ContinuesPastErrorsAndJoins(t *testing.T) {
	errA := errors.New("a failed")
	errC := errors.New("c failed")
	a := &shutdownProbe{name: "a", err: errA}
	b := &shutdownProbe{name: "b"}
	c := &shutdownProbe{name: "c", err: errC}

	r := &Registry{}
	r.Register(a) // Initialised first, so shut down last.
	r.Register(b)
	r.Register(c)
	require.NoError(t, r.Init(t.Context()))

	err := r.Shutdown(t.Context())
	require.ErrorIs(t, err, errA)
	require.ErrorIs(t, err, errC)
	assert.True(t, a.called, "the first plugin's error stopped the shutdown of the rest")
	assert.True(t, b.called)
	assert.True(t, c.called)

	// No errors: still nil, not an empty joined error.
	ok := &Registry{}
	ok.Register(&shutdownProbe{name: "x"})
	require.NoError(t, ok.Init(t.Context()))
	require.NoError(t, ok.Shutdown(t.Context()))
}

// startForShutdownTest serves a handler that holds its request open until the
// returned release function is called, and returns once such a request is in
// flight.
func startForShutdownTest(t *testing.T, opts ...ServerOption) (s *Server, release func()) {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)

	inFlight := make(chan struct{})
	hold := make(chan struct{})
	var once sync.Once
	release = func() { once.Do(func() { close(hold) }) }
	t.Cleanup(release)

	s = New(append([]ServerOption{
		WithListener(ln),
		WithHTTPHandlerFunc("/hold", func(w http.ResponseWriter, _ *http.Request) {
			close(inFlight)
			<-hold
			w.WriteHeader(http.StatusNoContent)
		}),
	}, opts...)...)
	go func() { _ = s.Start() }()

	go func() {
		req, rerr := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://"+ln.Addr().String()+"/hold", nil)
		if rerr != nil {
			return
		}
		if resp, derr := http.DefaultClient.Do(req); derr == nil {
			_ = resp.Body.Close()
		}
	}()
	select {
	case <-inFlight:
	case <-time.After(10 * time.Second):
		t.Fatal("request did not reach the server")
	}
	return s, release
}

// A request that outlasts the grace period used to leave plugins an expired
// context (so the event bus discarded its backlog), and the plugin's error
// was neither logged nor returned.
func TestServerShutdown_PluginsGetTheirOwnBudget(t *testing.T) {
	const grace = 300 * time.Millisecond
	pluginErr := errors.New("plugin could not flush")
	failing := &shutdownProbe{name: "failing", err: pluginErr}
	other := &shutdownProbe{name: "other"}

	s, _ := startForShutdownTest(t, WithShutdownGracePeriod(grace), WithPlugin(other), WithPlugin(failing))

	begin := time.Now()
	err := s.Shutdown()
	elapsed := time.Since(begin)

	require.ErrorIs(t, err, context.DeadlineExceeded, "the held request should have used up the HTTP drain")
	require.ErrorIs(t, err, pluginErr, "plugin shutdown errors must be returned")
	assert.GreaterOrEqual(t, elapsed, grace)
	assert.Less(t, elapsed, 2*grace+5*time.Second)

	for _, p := range []*shutdownProbe{failing, other} {
		assert.True(t, p.called, p.name)
		require.NoError(t, p.ctxErr, "%s was given an expired context", p.name)
		assert.Greater(t, p.remaining, grace/2, "%s did not get a budget of its own", p.name)
		assert.LessOrEqual(t, p.remaining, grace)
	}
}

// Cancelling the server's base context is a common way to trigger shutdown;
// plugins must still get time to drain.
func TestServerShutdown_PluginBudgetSurvivesCancelledBaseContext(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	probe := &shutdownProbe{name: "probe"}
	s, release := startForShutdownTest(t, WithContext(ctx), WithPlugin(probe))
	release()
	cancel()

	_ = s.Shutdown()
	assert.True(t, probe.called)
	require.NoError(t, probe.ctxErr)
	assert.Greater(t, probe.remaining, defaultShutdownGracePeriod/2)
}

func TestShutdownGracePeriod_Config(t *testing.T) {
	t.Run("default", func(t *testing.T) {
		assert.Equal(t, 2*time.Second, New().shutdownGracePeriod)
	})
	t.Run("option", func(t *testing.T) {
		assert.Equal(t, 20*time.Second, New(WithShutdownGracePeriod(20*time.Second)).shutdownGracePeriod)
	})
	t.Run("config key", func(t *testing.T) {
		useTestConfig(t, map[string]any{"server.shutdownGracePeriod": "15s"})
		assert.Equal(t, 15*time.Second, New().shutdownGracePeriod)
	})
	t.Run("option wins over config", func(t *testing.T) {
		useTestConfig(t, map[string]any{"server.shutdownGracePeriod": "15s"})
		assert.Equal(t, time.Second, New(WithShutdownGracePeriod(time.Second)).shutdownGracePeriod)
	})
	t.Run("blank config key means the default", func(t *testing.T) {
		useTestConfig(t, map[string]any{"server.shutdownGracePeriod": ""})
		assert.Equal(t, 2*time.Second, New().shutdownGracePeriod)
	})
	for _, bad := range []any{"0", 0, "-1s", "soon", 30, "1d"} {
		t.Run(fmt.Sprintf("config value %v is rejected", bad), func(t *testing.T) {
			useTestConfig(t, map[string]any{"server.shutdownGracePeriod": bad})
			errs := ValidateConfig()
			require.Len(t, errs, 1)
			assert.Equal(t, "server.shutdownGracePeriod", errs[0].Key)
			assert.Panics(t, func() { New() })
		})
	}
	for _, bad := range []time.Duration{0, -time.Second} {
		func() {
			defer func() {
				assert.Contains(t, fmt.Sprint(recover()),
					"server.shutdownGracePeriod (WithShutdownGracePeriod) must be positive, got: "+bad.String())
			}()
			New(WithShutdownGracePeriod(bad))
		}()
	}
}
