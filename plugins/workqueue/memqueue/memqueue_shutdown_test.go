package memqueue

import (
	"context"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dpup/prefab/logging"
	"github.com/dpup/prefab/plugins/workqueue"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// These tests cover the shutdown, back-pressure and re-entrancy behaviour
// documented on the package. Each is written so that the pre-fix queue fails it
// by panicking ("send on closed channel"), deadlocking or timing out.

func newQueue(t *testing.T, opts ...Option) *Queue {
	t.Helper()
	return New(logging.EnsureLogger(t.Context()), opts...).(*Queue)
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

func TestQueue_EnqueueAfterShutdown(t *testing.T) {
	for _, workers := range []int{0, 1, 100} {
		queue := newQueue(t, WithWorkerPool(workers))
		var handled atomic.Int64
		queue.Subscribe("tasks", func(context.Context, *workqueue.Task) error {
			handled.Add(1)
			return nil
		})

		queue.Enqueue("tasks", 1)
		require.NoError(t, queue.Shutdown(deadline(t)))
		assert.Equal(t, int64(1), handled.Load())

		// Used to panic with "send on closed channel".
		assert.NotPanics(t, func() { queue.Enqueue("tasks", 2) })
		assert.NotPanics(t, func() { queue.Enqueue("no-handlers", 3) })
		require.NoError(t, queue.Wait(deadline(t)))
		assert.Equal(t, int64(1), handled.Load(), "a task enqueued after shutdown must not run")
		assert.Equal(t, uint64(1), queue.Dropped())

		// Shutdown is idempotent.
		require.NoError(t, queue.Shutdown(deadline(t)))
	}
}

func TestQueue_ShutdownBeforeFirstEnqueue(t *testing.T) {
	queue := newQueue(t)
	queue.Subscribe("tasks", func(context.Context, *workqueue.Task) error { return nil })
	require.NoError(t, queue.Shutdown(deadline(t)))
	assert.NotPanics(t, func() { queue.Enqueue("tasks", 1) })
	assert.Equal(t, uint64(1), queue.Dropped())
}

// Producers race Shutdown and Wait. Nothing may panic or hang, and every
// delivery is accounted for: it either ran or was counted as dropped.
func TestQueue_ConcurrentEnqueueDuringShutdown(t *testing.T) {
	const (
		rounds     = 200
		producers  = 16
		perRoutine = 25
	)
	for round := range rounds {
		queue := newQueue(t, WithWorkerPool(round%5)) // Includes the unbounded mode.
		var handled atomic.Int64
		queue.Subscribe("tasks", func(context.Context, *workqueue.Task) error {
			handled.Add(1)
			return nil
		})

		start := make(chan struct{})
		var wg sync.WaitGroup
		for range producers {
			wg.Go(func() {
				<-start
				for range perRoutine {
					queue.Enqueue("tasks", "x")
				}
			})
		}
		for range 2 {
			wg.Go(func() {
				<-start
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				assert.NoError(t, queue.Wait(ctx))
			})
		}
		wg.Go(func() {
			<-start
			runtime.Gosched()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			assert.NoError(t, queue.Shutdown(ctx))
		})
		close(start)
		within(t, "enqueue/shutdown race", wg.Wait)

		require.NoError(t, queue.Wait(deadline(t)))
		require.Equal(t, uint64(producers*perRoutine), uint64(handled.Load())+queue.Dropped(), "round %d", round)
	}
}

// A handler enqueues far more tasks than the old 500-slot channel held,
// from the queue's only worker. Before the fix the worker blocked on the channel
// send while holding the queue mutex, and nothing could ever drain it.
func TestQueue_ReentrantEnqueue(t *testing.T) {
	const fanout = 5000
	queue := newQueue(t, WithWorkerPool(1))
	var leaves atomic.Int64
	queue.Subscribe("root", func(context.Context, *workqueue.Task) error {
		for i := range fanout {
			queue.Enqueue("leaf", i)
		}
		return nil
	})
	queue.Subscribe("leaf", func(context.Context, *workqueue.Task) error {
		leaves.Add(1)
		return nil
	})

	within(t, "Enqueue", func() { queue.Enqueue("root", nil) })
	require.NoError(t, queue.Wait(deadline(t)), "re-entrant enqueue deadlocked")
	assert.Equal(t, int64(fanout), leaves.Load())
	assert.Zero(t, queue.Dropped())
}

// Every worker is stuck in a handler that is itself enqueueing.
func TestQueue_ReentrantEnqueueFromEveryWorker(t *testing.T) {
	const (
		workers = 4
		fanout  = 1000
	)
	queue := newQueue(t, WithWorkerPool(workers))
	var leaves atomic.Int64
	queue.Subscribe("root", func(context.Context, *workqueue.Task) error {
		for i := range fanout {
			queue.Enqueue("leaf", i)
		}
		return nil
	})
	queue.Subscribe("leaf", func(context.Context, *workqueue.Task) error {
		leaves.Add(1)
		return nil
	})
	for range workers * 2 {
		queue.Enqueue("root", nil)
	}
	require.NoError(t, queue.Wait(deadline(t)), "re-entrant enqueue deadlocked")
	assert.Equal(t, int64(workers*2*fanout), leaves.Load())
}

// A producer is never blocked by slow handlers, and nothing is dropped
// while the backlog is within its bound. Before the fix the 501st Enqueue blocked (holding the mutex)
// until a worker freed up.
func TestQueue_SlowHandlerDoesNotBlockProducer(t *testing.T) {
	const tasks = 2000
	queue := newQueue(t, WithWorkerPool(1))
	release := make(chan struct{})
	var handled atomic.Int64
	queue.Subscribe("tasks", func(context.Context, *workqueue.Task) error {
		<-release
		handled.Add(1)
		return nil
	})

	within(t, "Enqueue with a stalled handler", func() {
		for i := range tasks {
			queue.Enqueue("tasks", i)
		}
	})
	// Subscribing must not be blocked by the backlog either.
	within(t, "Subscribe with a stalled handler", func() {
		queue.Subscribe("other", func(context.Context, *workqueue.Task) error { return nil })
	})
	assert.Zero(t, handled.Load())

	close(release)
	require.NoError(t, queue.Wait(deadline(t)))
	assert.Equal(t, int64(tasks), handled.Load(), "nothing may be dropped below the bound")
	assert.Zero(t, queue.Dropped())
}

// With WithMaxPending the backlog bound is set explicitly and the overflow is
// dropped and counted instead of blocking.
func TestQueue_MaxPendingDropsOverflow(t *testing.T) {
	const (
		pending = 5
		tasks   = 50
	)
	queue := newQueue(t, WithWorkerPool(1), WithMaxPending(pending))
	release := make(chan struct{})
	started := make(chan struct{}, tasks)
	var handled atomic.Int64
	queue.Subscribe("tasks", func(context.Context, *workqueue.Task) error {
		started <- struct{}{}
		<-release
		handled.Add(1)
		return nil
	})

	queue.Enqueue("tasks", 0)
	<-started // The only worker is now busy.
	within(t, "Enqueue to a full backlog", func() {
		for i := 1; i < tasks; i++ {
			queue.Enqueue("tasks", i)
		}
	})
	assert.Equal(t, uint64(tasks-1-pending), queue.Dropped())

	close(release)
	require.NoError(t, queue.Wait(deadline(t)))
	assert.Equal(t, int64(1+pending), handled.Load())

	// The queue recovers once the backlog drains.
	queue.Enqueue("tasks", "again")
	require.NoError(t, queue.Wait(deadline(t)))
	assert.Equal(t, int64(2+pending), handled.Load())
}

type panicky struct{}

func (panicky) Error() string  { panic("panic while formatting the panic value") }
func (panicky) String() string { panic("panic while formatting the panic value") }

// A panicking handler must not take down the process, the worker it ran on, or
// other queues, whatever the panic value is.
func TestQueue_HandlerPanicIsContained(t *testing.T) {
	values := []any{"boom", assert.AnError, nil, panicky{}, 42}
	for _, workers := range []int{0, 1} {
		queue := newQueue(t, WithWorkerPool(workers))
		var good atomic.Int64
		queue.Subscribe("bad", func(_ context.Context, task *workqueue.Task) error {
			panic(task.Data)
		})
		queue.Subscribe("good", func(context.Context, *workqueue.Task) error {
			good.Add(1)
			return nil
		})
		for range 20 {
			for _, v := range values {
				queue.Enqueue("bad", v)
				queue.Enqueue("good", v)
			}
		}
		require.NoError(t, queue.Wait(deadline(t)), "a panicking handler broke the queue's accounting")
		assert.Equal(t, int64(20*len(values)), good.Load())
		require.NoError(t, queue.Shutdown(deadline(t)))
	}
}

// Shutdown returns at its deadline even when a handler never finishes, cancels
// the handlers' context, and discards what has not started.
func TestQueue_ShutdownHonoursDeadline(t *testing.T) {
	queue := newQueue(t, WithWorkerPool(1))
	started := make(chan struct{})
	stuck := make(chan struct{})
	t.Cleanup(func() { close(stuck) })
	var handled atomic.Int64
	var cancelled atomic.Bool

	queue.Subscribe("stuck", func(ctx context.Context, _ *workqueue.Task) error {
		close(started)
		<-ctx.Done()
		cancelled.Store(true)
		<-stuck // Ignores cancellation from here on.
		return nil
	})
	queue.Subscribe("queued", func(context.Context, *workqueue.Task) error {
		handled.Add(1)
		return nil
	})

	queue.Enqueue("stuck", nil)
	<-started
	for i := range 10 {
		queue.Enqueue("queued", i)
	}

	// Taken before the deadline is set, so the elapsed time cannot read short.
	begin := time.Now()
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	var err error
	within(t, "Shutdown", func() { err = queue.Shutdown(ctx) })
	require.Error(t, err)
	assert.Contains(t, err.Error(), "1 handlers still running")
	assert.Contains(t, err.Error(), "10 queued tasks discarded")
	assert.GreaterOrEqual(t, time.Since(begin), 50*time.Millisecond, "Shutdown gave up before its deadline")
	assert.Less(t, time.Since(begin), 5*time.Second)

	assert.Eventually(t, cancelled.Load, 5*time.Second, time.Millisecond,
		"the handler context should be cancelled when the deadline passes")
	assert.Zero(t, handled.Load(), "discarded tasks must not run")
	assert.Equal(t, uint64(10), queue.Dropped())

	// Still closed, still no panic.
	assert.NotPanics(t, func() { queue.Enqueue("queued", "late") })
	assert.Equal(t, uint64(11), queue.Dropped())
}

// With time in hand, Shutdown drains the backlog rather than discarding it.
func TestQueue_ShutdownDrainsBacklog(t *testing.T) {
	queue := newQueue(t, WithWorkerPool(2))
	var handled atomic.Int64
	queue.Subscribe("tasks", func(ctx context.Context, _ *workqueue.Task) error {
		time.Sleep(time.Millisecond)
		if ctx.Err() == nil {
			handled.Add(1)
		}
		return nil
	})
	for i := range 200 {
		queue.Enqueue("tasks", i)
	}
	require.NoError(t, queue.Shutdown(deadline(t)))
	assert.Equal(t, int64(200), handled.Load(), "handlers must see a live context while draining")
	assert.Zero(t, queue.Dropped())
}

// Follow-up work enqueued by a handler while queue is draining is accepted and
// handled, however long the chain, as long as time remains. queue stops
// accepting when it goes idle: an outside Enqueue after Shutdown has returned
// is dropped.
func TestQueue_EnqueueFromHandlerDuringShutdownIsHandled(t *testing.T) {
	const chain = 25
	for _, workers := range []int{0, 1, 8} {
		queue := newQueue(t, WithWorkerPool(workers))
		started := make(chan struct{})
		release := make(chan struct{})
		var handled atomic.Int64
		queue.Subscribe("first", func(context.Context, *workqueue.Task) error {
			close(started)
			<-release
			queue.Enqueue("follow-up", 1)
			return nil
		})
		queue.Subscribe("follow-up", func(ctx context.Context, m *workqueue.Task) error {
			if ctx.Err() != nil {
				return ctx.Err() // The context must stay live during the drain.
			}
			handled.Add(1)
			if n := m.Data.(int); n < chain {
				queue.Enqueue("follow-up", n+1)
			}
			return nil
		})

		queue.Enqueue("first", nil)
		<-started
		done := make(chan error, 1)
		go func() { done <- queue.Shutdown(deadline(t)) }()
		time.Sleep(20 * time.Millisecond) // Shutdown is now waiting for the handler.
		close(release)

		select {
		case err := <-done:
			require.NoError(t, err)
		case <-time.After(10 * time.Second):
			t.Fatal("Shutdown did not return")
		}
		assert.Equal(t, int64(chain), handled.Load(), "workers=%d", workers)
		assert.Zero(t, queue.Dropped())

		queue.Enqueue("follow-up", chain)
		assert.Equal(t, uint64(1), queue.Dropped(), "Enqueue after Shutdown returned must be dropped")
		assert.Equal(t, int64(chain), handled.Load())
	}
}

// A handler that keeps enqueueing cannot hold Shutdown past its deadline, and
// what it enqueues after the deadline is dropped.
func TestQueue_EndlessChainStopsAtShutdownDeadline(t *testing.T) {
	queue := newQueue(t, WithWorkerPool(2))
	var afterReturn atomic.Int64
	var returned atomic.Bool
	queue.Subscribe("loop", func(ctx context.Context, _ *workqueue.Task) error {
		if returned.Load() && ctx.Err() == nil {
			afterReturn.Add(1)
		}
		time.Sleep(time.Millisecond)
		queue.Enqueue("loop", nil)
		return nil
	})
	queue.Enqueue("loop", nil)

	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	var err error
	within(t, "Shutdown", func() { err = queue.Shutdown(ctx) })
	require.Error(t, err)
	returned.Store(true)
	time.Sleep(20 * time.Millisecond)
	assert.Zero(t, afterReturn.Load(), "a handler started with a live context after Shutdown returned")
	assert.NotZero(t, queue.Dropped())
	require.NoError(t, queue.Wait(deadline(t)))
}

// Shutdown at its deadline, under load. Whatever was accepted either ran or
// was counted as dropped, and nothing runs with a live context once Shutdown
// has returned: unstarted tasks are discarded, and the context is cancelled
// before Shutdown returns.
func TestQueue_ShutdownDeadlineUnderLoad(t *testing.T) {
	const published = 5000
	for round := range 100 {
		queue := newQueue(t, WithWorkerPool(4))
		var returned atomic.Bool
		var ran, liveAfterReturn atomic.Int64
		queue.Subscribe("topic", func(ctx context.Context, _ *workqueue.Task) error {
			if returned.Load() && ctx.Err() == nil {
				liveAfterReturn.Add(1)
			}
			ran.Add(1)
			runtime.Gosched()
			return nil
		})
		for i := range published {
			queue.Enqueue("topic", i)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Microsecond)
		err := queue.Shutdown(ctx)
		returned.Store(true)
		cancel()
		ranAtReturn := ran.Load()

		require.NoError(t, queue.Wait(deadline(t)))
		require.Zero(t, liveAfterReturn.Load(), "round %d", round)
		require.Equal(t, int64(published), ran.Load()+int64(queue.Dropped()), "round %d", round)
		if err == nil {
			require.Zero(t, queue.Dropped(), "round %d: a clean Shutdown must not have dropped anything", round)
		}
		// At most the handlers that were running (one per worker) finish
		// after Shutdown has returned.
		require.LessOrEqual(t, ran.Load()-ranAtReturn, int64(4), "round %d: queued tasks ran after Shutdown returned", round)
	}
}

// The context handlers receive is live while they run and cancelled once
// Shutdown has returned, after a complete drain as well as at the deadline.
func TestQueue_HandlerContextCancelledAfterCleanShutdown(t *testing.T) {
	queue := newQueue(t)
	got := make(chan context.Context, 1)
	queue.Subscribe("topic", func(ctx context.Context, _ *workqueue.Task) error {
		got <- ctx
		return ctx.Err()
	})
	queue.Enqueue("topic", nil)
	ctx := <-got
	require.NoError(t, queue.Wait(deadline(t)))
	require.NoError(t, ctx.Err(), "Wait must not cancel the handlers' context")

	require.NoError(t, queue.Shutdown(deadline(t)))
	require.ErrorIs(t, ctx.Err(), context.Canceled, "Shutdown must cancel the handlers' context")
}

// Out of the box the backlog is bounded at DefaultMaxPending; 0 means the
// default and a negative value removes the bound.
func TestQueue_DefaultMaxPending(t *testing.T) {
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
			queue := newQueue(t, append([]Option{WithWorkerPool(1)}, tc.opts...)...)
			release := make(chan struct{})
			started := make(chan struct{}, 1)
			var handled atomic.Int64
			queue.Subscribe("topic", func(context.Context, *workqueue.Task) error {
				select {
				case started <- struct{}{}:
				default:
				}
				<-release
				handled.Add(1)
				return nil
			})
			queue.Enqueue("topic", 0)
			<-started // The only worker is busy; everything else queues.
			within(t, "Enqueue", func() {
				for i := range DefaultMaxPending + extra {
					queue.Enqueue("topic", i)
				}
			})
			assert.Equal(t, tc.dropped, queue.Dropped())

			close(release)
			require.NoError(t, queue.Wait(deadline(t)))
			assert.Equal(t, int64(1+DefaultMaxPending+extra)-int64(tc.dropped), handled.Load())
		})
	}
}

// Dropped is reachable through the interface New returns, as the package
// documentation shows.
func TestQueue_DroppedThroughInterface(t *testing.T) {
	queue := New(logging.EnsureLogger(t.Context()))
	d, ok := queue.(interface{ Dropped() uint64 })
	require.True(t, ok)
	require.NoError(t, queue.(interface{ Shutdown(context.Context) error }).Shutdown(deadline(t)))
	queue.Subscribe("topic", func(context.Context, *workqueue.Task) error { return nil })
	queue.Enqueue("topic", nil)
	assert.Equal(t, uint64(1), d.Dropped())
}

// Shutdown and Wait called with a handler's own context return an error
// instead of waiting for the handler that is calling them.
func TestQueue_ShutdownAndWaitFromInsideHandler(t *testing.T) {
	queue := newQueue(t, WithWorkerPool(2))
	errs := make(chan error, 3)
	queue.Subscribe("topic", func(ctx context.Context, _ *workqueue.Task) error {
		errs <- queue.Shutdown(ctx)
		errs <- queue.Wait(ctx)
		derived, cancel := context.WithTimeout(ctx, time.Minute)
		defer cancel()
		errs <- queue.Shutdown(derived)
		return nil
	})
	queue.Enqueue("topic", nil)
	for _, want := range []string{"Shutdown called from inside a handler", "Wait called from inside a handler", "Shutdown called from inside a handler"} {
		select {
		case err := <-errs:
			require.ErrorContains(t, err, want)
		case <-time.After(10 * time.Second):
			t.Fatal("deadlocked")
		}
	}
	// The refused calls changed nothing: queue still works and shuts down.
	require.NoError(t, queue.Wait(deadline(t)))
	queue.Enqueue("topic", nil)
	require.NoError(t, queue.Shutdown(deadline(t)))
	assert.Zero(t, queue.Dropped())
}

func TestGenerateTaskID(t *testing.T) {
	seen := map[string]bool{}
	for range 1000 {
		id := generateTaskID()
		require.Len(t, id, 32)
		require.False(t, seen[id], "duplicate task ID")
		seen[id] = true
	}
}
