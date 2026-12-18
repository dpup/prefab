package membus

import (
	"context"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dpup/prefab/logging"
	"github.com/dpup/prefab/plugins/eventbus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// These tests cover the shutdown, back-pressure and re-entrancy behaviour
// documented on the package. Each is written so that the pre-fix bus fails it
// by panicking ("send on closed channel"), deadlocking or timing out.

func newBus(t *testing.T, opts ...Option) *Bus {
	t.Helper()
	return New(logging.EnsureLogger(t.Context()), opts...).(*Bus)
}

// deadline bounds a wait so that a regression is a test failure, not a hung
// test binary.
func deadline(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// within fails the test if fn has not returned after ten seconds.
func within(t *testing.T, what string, fn func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn()
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatalf("%s did not return: deadlocked or blocked", what)
	}
}

func TestBus_PublishAfterShutdown(t *testing.T) {
	for _, workers := range []int{0, 1, 100} {
		bus := newBus(t, WithWorkerPool(workers))
		var handled atomic.Int64
		bus.Subscribe("topic", func(context.Context, *eventbus.Message) error {
			handled.Add(1)
			return nil
		})

		bus.Publish("topic", 1)
		require.NoError(t, bus.Shutdown(deadline(t)))
		assert.Equal(t, int64(1), handled.Load())

		// Used to panic with "send on closed channel".
		assert.NotPanics(t, func() { bus.Publish("topic", 2) })
		assert.NotPanics(t, func() { bus.Publish("no-subscribers", 3) })
		require.NoError(t, bus.Wait(deadline(t)))
		assert.Equal(t, int64(1), handled.Load(), "a message published after shutdown must not be delivered")
		assert.Equal(t, uint64(1), bus.Dropped())

		// Shutdown is idempotent.
		require.NoError(t, bus.Shutdown(deadline(t)))
	}
}

func TestBus_ShutdownBeforeFirstPublish(t *testing.T) {
	bus := newBus(t)
	bus.Subscribe("topic", func(context.Context, *eventbus.Message) error { return nil })
	require.NoError(t, bus.Shutdown(deadline(t)))
	assert.NotPanics(t, func() { bus.Publish("topic", 1) })
	assert.Equal(t, uint64(1), bus.Dropped())
}

func TestBus_PublishAfterShutdownCountsEverySubscriber(t *testing.T) {
	bus := newBus(t)
	for range 3 {
		bus.Subscribe("topic", func(context.Context, *eventbus.Message) error { return nil })
	}
	require.NoError(t, bus.Shutdown(deadline(t)))
	bus.Publish("topic", 1)
	assert.Equal(t, uint64(3), bus.Dropped())
}

// Publishers race Shutdown and Wait. Nothing may panic or hang, and every
// delivery is accounted for: it either ran or was counted as dropped.
func TestBus_ConcurrentPublishDuringShutdown(t *testing.T) {
	const (
		rounds     = 200
		publishers = 16
		perRoutine = 25
	)
	for round := range rounds {
		bus := newBus(t, WithWorkerPool(round%5)) // Includes the unbounded mode.
		var handled atomic.Int64
		bus.Subscribe("topic", func(context.Context, *eventbus.Message) error {
			handled.Add(1)
			return nil
		})

		start := make(chan struct{})
		var wg sync.WaitGroup
		for range publishers {
			wg.Go(func() {
				<-start
				for range perRoutine {
					bus.Publish("topic", "x")
				}
			})
		}
		for range 2 {
			wg.Go(func() {
				<-start
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				assert.NoError(t, bus.Wait(ctx))
			})
		}
		wg.Go(func() {
			<-start
			runtime.Gosched()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			assert.NoError(t, bus.Shutdown(ctx))
		})
		close(start)
		within(t, "publish/shutdown race", wg.Wait)

		require.NoError(t, bus.Wait(deadline(t)))
		require.Equal(t, uint64(publishers*perRoutine), uint64(handled.Load())+bus.Dropped(), "round %d", round)
	}
}

// A handler publishes far more messages than the old 500-slot channel held,
// from the bus's only worker. Before the fix the worker blocked on the channel
// send while holding the bus mutex, and nothing could ever drain it.
func TestBus_ReentrantPublish(t *testing.T) {
	const fanout = 5000
	bus := newBus(t, WithWorkerPool(1))
	var leaves atomic.Int64
	bus.Subscribe("root", func(context.Context, *eventbus.Message) error {
		for i := range fanout {
			bus.Publish("leaf", i)
		}
		return nil
	})
	bus.Subscribe("leaf", func(context.Context, *eventbus.Message) error {
		leaves.Add(1)
		return nil
	})

	within(t, "Publish", func() { bus.Publish("root", nil) })
	require.NoError(t, bus.Wait(deadline(t)), "re-entrant publish deadlocked")
	assert.Equal(t, int64(fanout), leaves.Load())
	assert.Zero(t, bus.Dropped())
}

// Every worker is stuck in a handler that is itself publishing.
func TestBus_ReentrantPublishFromEveryWorker(t *testing.T) {
	const (
		workers = 4
		fanout  = 1000
	)
	bus := newBus(t, WithWorkerPool(workers))
	var leaves atomic.Int64
	bus.Subscribe("root", func(context.Context, *eventbus.Message) error {
		for i := range fanout {
			bus.Publish("leaf", i)
		}
		return nil
	})
	bus.Subscribe("leaf", func(context.Context, *eventbus.Message) error {
		leaves.Add(1)
		return nil
	})
	for range workers * 2 {
		bus.Publish("root", nil)
	}
	require.NoError(t, bus.Wait(deadline(t)), "re-entrant publish deadlocked")
	assert.Equal(t, int64(workers*2*fanout), leaves.Load())
}

// A publisher is never blocked by slow subscribers, and nothing is dropped
// while the backlog is within its bound. Before the fix the 501st Publish blocked (holding the mutex)
// until a worker freed up.
func TestBus_SlowHandlerDoesNotBlockPublisher(t *testing.T) {
	const messages = 2000
	bus := newBus(t, WithWorkerPool(1))
	release := make(chan struct{})
	var handled atomic.Int64
	bus.Subscribe("topic", func(context.Context, *eventbus.Message) error {
		<-release
		handled.Add(1)
		return nil
	})

	within(t, "Publish with a stalled subscriber", func() {
		for i := range messages {
			bus.Publish("topic", i)
		}
	})
	// Subscribing must not be blocked by the backlog either.
	within(t, "Subscribe with a stalled subscriber", func() {
		bus.Subscribe("other", func(context.Context, *eventbus.Message) error { return nil })
	})
	assert.Zero(t, handled.Load())

	close(release)
	require.NoError(t, bus.Wait(deadline(t)))
	assert.Equal(t, int64(messages), handled.Load(), "nothing may be dropped below the bound")
	assert.Zero(t, bus.Dropped())
}

// With WithMaxPending the backlog bound is set explicitly and the overflow is
// dropped and counted instead of blocking.
func TestBus_MaxPendingDropsOverflow(t *testing.T) {
	const (
		pending  = 5
		messages = 50
	)
	bus := newBus(t, WithWorkerPool(1), WithMaxPending(pending))
	release := make(chan struct{})
	started := make(chan struct{}, messages)
	var handled atomic.Int64
	bus.Subscribe("topic", func(context.Context, *eventbus.Message) error {
		started <- struct{}{}
		<-release
		handled.Add(1)
		return nil
	})

	bus.Publish("topic", 0)
	<-started // The only worker is now busy.
	within(t, "Publish to a full backlog", func() {
		for i := 1; i < messages; i++ {
			bus.Publish("topic", i)
		}
	})
	assert.Equal(t, uint64(messages-1-pending), bus.Dropped())

	close(release)
	require.NoError(t, bus.Wait(deadline(t)))
	assert.Equal(t, int64(1+pending), handled.Load())

	// The bus recovers once the backlog drains.
	bus.Publish("topic", "again")
	require.NoError(t, bus.Wait(deadline(t)))
	assert.Equal(t, int64(2+pending), handled.Load())
}

type panicky struct{}

func (panicky) Error() string  { panic("panic while formatting the panic value") }
func (panicky) String() string { panic("panic while formatting the panic value") }

// A panicking handler must not take down the process, the worker it ran on, or
// other subscribers, whatever the panic value is.
func TestBus_HandlerPanicIsContained(t *testing.T) {
	values := []any{"boom", assert.AnError, nil, panicky{}, 42}
	for _, workers := range []int{0, 1} {
		bus := newBus(t, WithWorkerPool(workers))
		var good atomic.Int64
		bus.Subscribe("topic", func(_ context.Context, msg *eventbus.Message) error {
			panic(msg.Data)
		})
		bus.Subscribe("topic", func(context.Context, *eventbus.Message) error {
			good.Add(1)
			return nil
		})
		for range 20 {
			for _, v := range values {
				bus.Publish("topic", v)
			}
		}
		require.NoError(t, bus.Wait(deadline(t)), "a panicking handler broke the bus's accounting")
		assert.Equal(t, int64(20*len(values)), good.Load())
		require.NoError(t, bus.Shutdown(deadline(t)))
	}
}

// Shutdown returns at its deadline even when a handler never finishes, cancels
// the handlers' context, and discards what has not started.
func TestBus_ShutdownHonoursDeadline(t *testing.T) {
	bus := newBus(t, WithWorkerPool(1))
	started := make(chan struct{})
	stuck := make(chan struct{})
	t.Cleanup(func() { close(stuck) })
	var handled atomic.Int64
	var cancelled atomic.Bool

	bus.Subscribe("stuck", func(ctx context.Context, _ *eventbus.Message) error {
		close(started)
		<-ctx.Done()
		cancelled.Store(true)
		<-stuck // Ignores cancellation from here on.
		return nil
	})
	bus.Subscribe("queued", func(context.Context, *eventbus.Message) error {
		handled.Add(1)
		return nil
	})

	bus.Publish("stuck", nil)
	<-started
	for i := range 10 {
		bus.Publish("queued", i)
	}

	// Taken before the deadline is set, so the elapsed time cannot read short.
	begin := time.Now()
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	var err error
	within(t, "Shutdown", func() { err = bus.Shutdown(ctx) })
	require.Error(t, err)
	assert.Contains(t, err.Error(), "1 handlers still running")
	assert.Contains(t, err.Error(), "10 queued messages discarded")
	assert.GreaterOrEqual(t, time.Since(begin), 50*time.Millisecond, "Shutdown gave up before its deadline")
	assert.Less(t, time.Since(begin), 5*time.Second)

	assert.Eventually(t, cancelled.Load, 5*time.Second, time.Millisecond,
		"the handler context should be cancelled when the deadline passes")
	assert.Zero(t, handled.Load(), "discarded messages must not run")
	assert.Equal(t, uint64(10), bus.Dropped())

	// Still closed, still no panic.
	assert.NotPanics(t, func() { bus.Publish("queued", "late") })
	assert.Equal(t, uint64(11), bus.Dropped())
}

// With time in hand, Shutdown drains the backlog rather than discarding it.
func TestBus_ShutdownDrainsBacklog(t *testing.T) {
	bus := newBus(t, WithWorkerPool(2))
	var handled atomic.Int64
	bus.Subscribe("topic", func(ctx context.Context, _ *eventbus.Message) error {
		time.Sleep(time.Millisecond)
		if ctx.Err() == nil {
			handled.Add(1)
		}
		return nil
	})
	for i := range 200 {
		bus.Publish("topic", i)
	}
	require.NoError(t, bus.Shutdown(deadline(t)))
	assert.Equal(t, int64(200), handled.Load(), "handlers must see a live context while draining")
	assert.Zero(t, bus.Dropped())
}

// Follow-up work published by a handler while bus is draining is accepted and
// handled, however long the chain, as long as time remains. bus stops
// accepting when it goes idle: an outside Publish after Shutdown has returned
// is dropped.
func TestBus_PublishFromHandlerDuringShutdownIsHandled(t *testing.T) {
	const chain = 25
	for _, workers := range []int{0, 1, 8} {
		bus := newBus(t, WithWorkerPool(workers))
		started := make(chan struct{})
		release := make(chan struct{})
		var handled atomic.Int64
		bus.Subscribe("first", func(context.Context, *eventbus.Message) error {
			close(started)
			<-release
			bus.Publish("follow-up", 1)
			return nil
		})
		bus.Subscribe("follow-up", func(ctx context.Context, m *eventbus.Message) error {
			if ctx.Err() != nil {
				return ctx.Err() // The context must stay live during the drain.
			}
			handled.Add(1)
			if n := m.Data.(int); n < chain {
				bus.Publish("follow-up", n+1)
			}
			return nil
		})

		bus.Publish("first", nil)
		<-started
		done := make(chan error, 1)
		go func() { done <- bus.Shutdown(deadline(t)) }()
		time.Sleep(20 * time.Millisecond) // Shutdown is now waiting for the handler.
		close(release)

		select {
		case err := <-done:
			require.NoError(t, err)
		case <-time.After(10 * time.Second):
			t.Fatal("Shutdown did not return")
		}
		assert.Equal(t, int64(chain), handled.Load(), "workers=%d", workers)
		assert.Zero(t, bus.Dropped())

		bus.Publish("follow-up", chain)
		assert.Equal(t, uint64(1), bus.Dropped(), "Publish after Shutdown returned must be dropped")
		assert.Equal(t, int64(chain), handled.Load())
	}
}

// A handler that keeps publishing cannot hold Shutdown past its deadline, and
// what it publishes after the deadline is dropped.
func TestBus_EndlessChainStopsAtShutdownDeadline(t *testing.T) {
	bus := newBus(t, WithWorkerPool(2))
	var afterReturn atomic.Int64
	var returned atomic.Bool
	bus.Subscribe("loop", func(ctx context.Context, _ *eventbus.Message) error {
		if returned.Load() && ctx.Err() == nil {
			afterReturn.Add(1)
		}
		time.Sleep(time.Millisecond)
		bus.Publish("loop", nil)
		return nil
	})
	bus.Publish("loop", nil)

	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	var err error
	within(t, "Shutdown", func() { err = bus.Shutdown(ctx) })
	require.Error(t, err)
	returned.Store(true)
	time.Sleep(20 * time.Millisecond)
	assert.Zero(t, afterReturn.Load(), "a handler started with a live context after Shutdown returned")
	assert.NotZero(t, bus.Dropped())
	require.NoError(t, bus.Wait(deadline(t)))
}

// Shutdown at its deadline, under load. Whatever was accepted either ran or
// was counted as dropped, and nothing runs with a live context once Shutdown
// has returned: unstarted messages are discarded, and the context is cancelled
// before Shutdown returns.
func TestBus_ShutdownDeadlineUnderLoad(t *testing.T) {
	const published = 5000
	for round := range 100 {
		bus := newBus(t, WithWorkerPool(4))
		var returned atomic.Bool
		var ran, liveAfterReturn atomic.Int64
		bus.Subscribe("topic", func(ctx context.Context, _ *eventbus.Message) error {
			if returned.Load() && ctx.Err() == nil {
				liveAfterReturn.Add(1)
			}
			ran.Add(1)
			runtime.Gosched()
			return nil
		})
		for i := range published {
			bus.Publish("topic", i)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Microsecond)
		err := bus.Shutdown(ctx)
		returned.Store(true)
		cancel()
		ranAtReturn := ran.Load()

		require.NoError(t, bus.Wait(deadline(t)))
		require.Zero(t, liveAfterReturn.Load(), "round %d", round)
		require.Equal(t, int64(published), ran.Load()+int64(bus.Dropped()), "round %d", round)
		if err == nil {
			require.Zero(t, bus.Dropped(), "round %d: a clean Shutdown must not have dropped anything", round)
		}
		// At most the handlers that were running (one per worker) finish
		// after Shutdown has returned.
		require.LessOrEqual(t, ran.Load()-ranAtReturn, int64(4), "round %d: queued messages ran after Shutdown returned", round)
	}
}

// The context handlers receive is live while they run and cancelled once
// Shutdown has returned, after a complete drain as well as at the deadline.
func TestBus_HandlerContextCancelledAfterCleanShutdown(t *testing.T) {
	bus := newBus(t)
	got := make(chan context.Context, 1)
	bus.Subscribe("topic", func(ctx context.Context, _ *eventbus.Message) error {
		got <- ctx
		return ctx.Err()
	})
	bus.Publish("topic", nil)
	ctx := <-got
	require.NoError(t, bus.Wait(deadline(t)))
	require.NoError(t, ctx.Err(), "Wait must not cancel the handlers' context")

	require.NoError(t, bus.Shutdown(deadline(t)))
	require.ErrorIs(t, ctx.Err(), context.Canceled, "Shutdown must cancel the handlers' context")
}

// Out of the box the backlog is bounded at DefaultMaxPending; 0 means the
// default and a negative value removes the bound.
func TestBus_DefaultMaxPending(t *testing.T) {
	const extra = 250
	for name, tc := range map[string]struct {
		opts    []Option
		dropped uint64
	}{
		"default":   {nil, extra},
		"zero":      {[]Option{WithMaxPending(0)}, extra},
		"unlimited": {[]Option{WithMaxPending(-1)}, 0},
	} {
		t.Run(name, func(t *testing.T) {
			bus := newBus(t, append([]Option{WithWorkerPool(1)}, tc.opts...)...)
			release := make(chan struct{})
			started := make(chan struct{}, 1)
			var handled atomic.Int64
			bus.Subscribe("topic", func(context.Context, *eventbus.Message) error {
				select {
				case started <- struct{}{}:
				default:
				}
				<-release
				handled.Add(1)
				return nil
			})
			bus.Publish("topic", 0)
			<-started // The only worker is busy; everything else queues.
			within(t, "Publish", func() {
				for i := range DefaultMaxPending + extra {
					bus.Publish("topic", i)
				}
			})
			assert.Equal(t, tc.dropped, bus.Dropped())

			close(release)
			require.NoError(t, bus.Wait(deadline(t)))
			assert.Equal(t, int64(1+DefaultMaxPending+extra)-int64(tc.dropped), handled.Load())
		})
	}
}

// Dropped is reachable through the interface New returns, as the package
// documentation shows.
func TestBus_DroppedThroughInterface(t *testing.T) {
	bus := New(logging.EnsureLogger(t.Context()))
	d, ok := bus.(interface{ Dropped() uint64 })
	require.True(t, ok)
	require.NoError(t, bus.(interface{ Shutdown(context.Context) error }).Shutdown(deadline(t)))
	bus.Subscribe("topic", func(context.Context, *eventbus.Message) error { return nil })
	bus.Publish("topic", nil)
	assert.Equal(t, uint64(1), d.Dropped())
}

// Shutdown and Wait called with a handler's own context return an error
// instead of waiting for the handler that is calling them.
func TestBus_ShutdownAndWaitFromInsideHandler(t *testing.T) {
	bus := newBus(t, WithWorkerPool(2))
	errs := make(chan error, 3)
	bus.Subscribe("topic", func(ctx context.Context, _ *eventbus.Message) error {
		errs <- bus.Shutdown(ctx)
		errs <- bus.Wait(ctx)
		derived, cancel := context.WithTimeout(ctx, time.Minute)
		defer cancel()
		errs <- bus.Shutdown(derived)
		return nil
	})
	bus.Publish("topic", nil)
	for _, want := range []string{"Shutdown called from inside a handler", "Wait called from inside a handler", "Shutdown called from inside a handler"} {
		select {
		case err := <-errs:
			require.ErrorContains(t, err, want)
		case <-time.After(10 * time.Second):
			t.Fatal("deadlocked")
		}
	}
	// The refused calls changed nothing: bus still works and shuts down.
	require.NoError(t, bus.Wait(deadline(t)))
	bus.Publish("topic", nil)
	require.NoError(t, bus.Shutdown(deadline(t)))
	assert.Zero(t, bus.Dropped())
}

func TestGenerateMessageID(t *testing.T) {
	seen := map[string]bool{}
	for range 1000 {
		id := generateMessageID()
		require.Len(t, id, 32)
		require.False(t, seen[id], "duplicate message ID")
		seen[id] = true
	}
}
