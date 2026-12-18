package taskpool

import (
	"context"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// waitCtx bounds a test's wait so that a regression shows up as a failure
// rather than as a hung test binary.
func waitCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func TestPool_RunsInOrderWithOneWorker(t *testing.T) {
	p := New(1, 0)
	var mu sync.Mutex
	var got []int
	for i := range 1000 {
		require.NoError(t, p.Submit(func() {
			mu.Lock()
			got = append(got, i)
			mu.Unlock()
		}))
	}
	require.NoError(t, p.Wait(waitCtx(t)))
	require.Len(t, got, 1000)
	for i, v := range got {
		require.Equal(t, i, v, "tasks ran out of order")
	}
}

func TestPool_LimitsConcurrency(t *testing.T) {
	p := New(4, 0)
	var cur, peak, ran atomic.Int64
	for range 200 {
		require.NoError(t, p.Submit(func() {
			n := cur.Add(1)
			for {
				old := peak.Load()
				if n <= old || peak.CompareAndSwap(old, n) {
					break
				}
			}
			time.Sleep(100 * time.Microsecond)
			cur.Add(-1)
			ran.Add(1)
		}))
	}
	require.NoError(t, p.Wait(waitCtx(t)))
	assert.Equal(t, int64(200), ran.Load())
	assert.LessOrEqual(t, peak.Load(), int64(4))
}

func TestPool_UnboundedWorkers(t *testing.T) {
	p := New(0, 1) // The backlog limit is irrelevant: nothing ever queues.
	release := make(chan struct{})
	var started sync.WaitGroup
	for range 50 {
		started.Add(1)
		require.NoError(t, p.Submit(func() {
			started.Done()
			<-release
		}))
	}
	started.Wait() // All 50 run at once.
	close(release)
	require.NoError(t, p.Wait(waitCtx(t)))
}

func shutdown(ctx context.Context, p *Pool) error {
	_, _, err := p.Shutdown(ctx)
	return err
}

func TestPool_SubmitAfterShutdown(t *testing.T) {
	p := New(2, 0)
	var ran atomic.Int64
	require.NoError(t, p.Submit(func() { ran.Add(1) }))
	require.NoError(t, shutdown(waitCtx(t), p))
	require.NoError(t, shutdown(waitCtx(t), p)) // Idempotent.
	require.ErrorIs(t, p.Submit(func() { ran.Add(1) }), ErrClosed)
	require.NoError(t, p.Wait(waitCtx(t)))
	assert.Equal(t, int64(1), ran.Load())
}

func TestPool_ShutdownOnIdlePoolClosesImmediately(t *testing.T) {
	p := New(2, 0)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.NoError(t, shutdown(ctx, p), "nothing to drain, so an expired context is not an error")
	require.ErrorIs(t, p.Submit(func() {}), ErrClosed)
}

func TestPool_ShutdownDrainsBacklog(t *testing.T) {
	p := New(1, 0)
	release := make(chan struct{})
	var ran atomic.Int64
	for range 10 {
		require.NoError(t, p.Submit(func() {
			<-release
			ran.Add(1)
		}))
	}
	close(release)
	require.NoError(t, shutdown(waitCtx(t), p))
	assert.Equal(t, int64(10), ran.Load(), "tasks accepted before Shutdown must still run")
	require.ErrorIs(t, p.Submit(func() {}), ErrClosed)
}

// A task submitted by a running task while Shutdown is draining is accepted,
// and so is the work that one submits, until the pool goes idle.
func TestPool_ShutdownAcceptsFollowUpWorkWhileDraining(t *testing.T) {
	for _, workers := range []int{0, 1, 4} {
		p := New(workers, 0)
		started := make(chan struct{})
		release := make(chan struct{})
		var ran atomic.Int64
		var chain func(depth int) func()
		chain = func(depth int) func() {
			return func() {
				if depth == 0 {
					close(started)
					<-release
				}
				ran.Add(1)
				if depth < 20 {
					assert.NoError(t, p.Submit(chain(depth+1)), "depth %d", depth)
				}
			}
		}
		require.NoError(t, p.Submit(chain(0)))
		<-started

		done := make(chan error, 1)
		go func() { done <- shutdown(waitCtx(t), p) }()
		// Shutdown has been called (or is about to be); either way the chain
		// must complete, and an outside submit is still accepted while the
		// pool is busy.
		time.Sleep(10 * time.Millisecond)
		require.NoError(t, p.Submit(func() { ran.Add(1) }))
		close(release)

		require.NoError(t, <-done)
		assert.Equal(t, int64(22), ran.Load(), "workers=%d", workers)
		require.ErrorIs(t, p.Submit(func() { ran.Add(1) }), ErrClosed, "closed once idle")
		assert.Equal(t, int64(22), ran.Load())
	}
}

// Once Shutdown has returned at its deadline no task may start: not one
// queued behind a busy worker, and not one whose worker goroutine had been
// created but had not yet taken it.
func TestPool_NoTaskStartsAfterShutdownDeadline(t *testing.T) {
	hold := make(chan struct{})
	var held atomic.Int64
	testHookBeforeTake = func() {
		if held.Add(1) == 2 {
			<-hold // The second worker stalls before taking its task.
		}
	}
	defer func() { testHookBeforeTake = nil }()

	p := New(2, 0)
	release := make(chan struct{})
	started := make(chan struct{})
	var late atomic.Int64
	require.NoError(t, p.Submit(func() {
		close(started)
		<-release
	}))
	<-started
	require.NoError(t, p.Submit(func() { late.Add(1) })) // Handed to the stalled worker.
	require.NoError(t, p.Submit(func() { late.Add(1) })) // Queued.

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	discarded, running, err := p.Shutdown(ctx)
	require.ErrorIs(t, err, context.Canceled)
	assert.Equal(t, 2, discarded)
	assert.Equal(t, 1, running, "the stalled worker is not running a task")

	close(hold)
	close(release)
	require.NoError(t, p.Wait(waitCtx(t)))
	assert.Zero(t, late.Load(), "a task started after Shutdown returned")
	require.ErrorIs(t, p.Submit(func() {}), ErrClosed)
}

// A worker that had taken a task when the deadline arrived has, by the time
// Shutdown returns, reached the call: Shutdown waits for it rather than
// returning while the task is merely about to start. (Releasing a contended
// mutex commonly runs the waiter first, so without this a task started after
// Shutdown had returned about once in every few hundred shutdowns under load.)
func TestPool_ShutdownWaitsForTakenTaskToBeCalled(t *testing.T) {
	taken := make(chan struct{})
	hold := make(chan struct{})
	testHookBeforeCall = func() {
		close(taken)
		<-hold
	}
	defer func() { testHookBeforeCall = nil }()

	p := New(1, 0)
	var ran atomic.Int64
	require.NoError(t, p.Submit(func() { ran.Add(1) }))
	<-taken // The worker has taken the task and is held before calling it.

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	type result struct {
		discarded, running int
		err                error
	}
	done := make(chan result, 1)
	go func() {
		d, r, err := p.Shutdown(ctx)
		done <- result{d, r, err}
	}()
	select {
	case <-done:
		t.Fatal("Shutdown returned while a taken task had not been called")
	case <-time.After(50 * time.Millisecond):
	}
	close(hold)

	select {
	case r := <-done:
		require.ErrorIs(t, r.err, context.Canceled)
		assert.Equal(t, 0, r.discarded)
		assert.Equal(t, 1, r.running, "the taken task counts as running")
	case <-time.After(10 * time.Second):
		t.Fatal("Shutdown did not return")
	}
	require.NoError(t, p.Wait(waitCtx(t)))
	assert.Equal(t, int64(1), ran.Load())
}

// A context that is already done when the last task finishes must not turn a
// complete drain into an error.
func TestPool_ShutdownNoSpuriousError(t *testing.T) {
	for range 2000 {
		p := New(1, 0)
		var ran atomic.Int64
		require.NoError(t, p.Submit(func() { ran.Add(1) }))
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		discarded, running, err := p.Shutdown(ctx)
		if err == nil {
			require.Equal(t, int64(1), ran.Load())
			continue
		}
		// An error means something really was left: the task was discarded
		// or was still running.
		require.Equal(t, 1, discarded+running)
		require.NoError(t, p.Wait(waitCtx(t)))
		require.Equal(t, int64(running), ran.Load())
	}
}

func TestPool_BacklogLimit(t *testing.T) {
	p := New(1, 3)
	release := make(chan struct{})
	started := make(chan struct{})
	var ran atomic.Int64
	require.NoError(t, p.Submit(func() {
		close(started)
		<-release
		ran.Add(1)
	}))
	<-started
	for range 3 {
		require.NoError(t, p.Submit(func() { ran.Add(1) }))
	}
	for range 5 {
		require.ErrorIs(t, p.Submit(func() { ran.Add(1) }), ErrFull)
	}
	close(release)
	require.NoError(t, p.Wait(waitCtx(t)))
	assert.Equal(t, int64(4), ran.Load())

	// Capacity is available again once the backlog has drained.
	require.NoError(t, p.Submit(func() { ran.Add(1) }))
	require.NoError(t, p.Wait(waitCtx(t)))
	assert.Equal(t, int64(5), ran.Load())
}

// A task that submits more work than there are workers must not block: with a
// channel-backed queue this is the classic self-deadlock.
func TestPool_ReentrantSubmit(t *testing.T) {
	p := New(2, 0)
	var ran atomic.Int64
	var submit func(depth int)
	submit = func(depth int) {
		ran.Add(1)
		if depth == 0 {
			return
		}
		for range 3 {
			assert.NoError(t, p.Submit(func() { submit(depth - 1) }))
		}
	}
	require.NoError(t, p.Submit(func() { submit(7) }))
	require.NoError(t, p.Wait(waitCtx(t)))
	assert.Equal(t, int64(3280), ran.Load()) // (3^8 - 1) / 2
}

func TestPool_PanicIsContained(t *testing.T) {
	p := New(1, 0)
	var ran atomic.Int64
	for i := range 100 {
		require.NoError(t, p.Submit(func() {
			if i%2 == 0 {
				panic("boom")
			}
			ran.Add(1)
		}))
	}
	require.NoError(t, p.Wait(waitCtx(t)))
	assert.Equal(t, int64(50), ran.Load())
}

func TestPool_GoexitIsContained(t *testing.T) {
	for _, workers := range []int{0, 1, 3} {
		p := New(workers, 0)
		var ran atomic.Int64
		for i := range 100 {
			require.NoError(t, p.Submit(func() {
				if i%2 == 0 {
					runtime.Goexit()
				}
				ran.Add(1)
			}))
		}
		require.NoError(t, p.Wait(waitCtx(t)), "workers=%d", workers)
		assert.Equal(t, int64(50), ran.Load(), "workers=%d", workers)

		// The worker slots were handed on, not lost.
		require.NoError(t, p.Submit(func() { ran.Add(1) }))
		require.NoError(t, p.Wait(waitCtx(t)))
		assert.Equal(t, int64(51), ran.Load())
	}
}

func TestPool_WaitOnIdlePool(t *testing.T) {
	p := New(1, 0)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	// Nothing to wait for, so even a cancelled context succeeds.
	require.NoError(t, p.Wait(ctx))
}

func TestPool_ShutdownHonoursContextAndAbandons(t *testing.T) {
	p := New(1, 0)
	release := make(chan struct{})
	started := make(chan struct{})
	var ran atomic.Int64
	require.NoError(t, p.Submit(func() {
		close(started)
		<-release
		ran.Add(1)
	}))
	<-started
	for range 5 {
		require.NoError(t, p.Submit(func() { ran.Add(1) }))
	}

	// Taken before the deadline is set, so the elapsed time cannot read short.
	begin := time.Now()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	require.ErrorIs(t, p.Wait(ctx), context.DeadlineExceeded)
	assert.Less(t, time.Since(begin), 5*time.Second)

	discarded, running, err := p.Shutdown(ctx)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Equal(t, 5, discarded)
	assert.Equal(t, 1, running)
	require.ErrorIs(t, p.Submit(func() { ran.Add(1) }), ErrClosed)

	close(release)
	require.NoError(t, p.Wait(waitCtx(t)))
	assert.Equal(t, int64(1), ran.Load(), "abandoned tasks must not run")
	// A second Shutdown waits for what is left.
	require.NoError(t, shutdown(waitCtx(t), p))
}

// Submit, Wait and Shutdown race from many goroutines. Every task that Submit
// accepted must run exactly once, every rejected one must not run, and nothing
// may panic or hang. (With a sync.WaitGroup and a closed channel this is where
// "send on closed channel" and "WaitGroup misuse" panics came from.)
func TestPool_ConcurrentSubmitWaitShutdown(t *testing.T) {
	const (
		rounds     = 300
		submitters = 16
		perRoutine = 50
	)
	for round := range rounds {
		p := New(1+round%4, 0)
		var accepted, rejected, ran atomic.Int64
		start := make(chan struct{})
		var wg sync.WaitGroup
		for range submitters {
			wg.Go(func() {
				<-start
				for range perRoutine {
					if err := p.Submit(func() { ran.Add(1) }); err != nil {
						rejected.Add(1)
					} else {
						accepted.Add(1)
					}
				}
			})
		}
		for range 4 {
			wg.Go(func() {
				<-start
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				assert.NoError(t, p.Wait(ctx))
			})
		}
		wg.Go(func() {
			<-start
			runtime.Gosched()
			assert.NoError(t, shutdown(waitCtx(t), p))
		})
		close(start)
		wg.Wait()

		require.NoError(t, p.Wait(waitCtx(t)))
		require.Equal(t, int64(submitters*perRoutine), accepted.Load()+rejected.Load())
		require.Equal(t, accepted.Load(), ran.Load(), "round %d", round)
		require.ErrorIs(t, p.Submit(func() {}), ErrClosed)
	}
}
