// Package taskpool runs functions on a bounded number of goroutines, fed from
// a FIFO backlog. It is the scheduler behind the in-memory event bus and work
// queue.
//
// The design goals, in order, are:
//
//   - Submit never blocks and never holds a lock while a task runs, so a task
//     may submit further tasks to its own pool without deadlocking, however
//     long the backlog is.
//   - Submit after Shutdown is a defined error rather than a panic.
//   - Wait and Shutdown cannot race with Submit: all state lives under one
//     mutex and there is no sync.WaitGroup or channel send to misuse.
//   - A task is committed to (taken from the backlog) under that mutex, by the
//     goroutine that will run it, immediately before it runs. Shutdown gives
//     up on unstarted tasks under the same mutex and then waits for any
//     worker that had just taken a task to reach the call, so once Shutdown
//     has returned at its deadline no further task is started.
//   - A task that panics or calls runtime.Goexit cannot kill the process or
//     leave the pool's accounting wrong.
//
// The pool holds no goroutines while idle, so a pool that is never closed does
// not leak.
package taskpool

import (
	"context"
	"errors"
	"runtime"
	"sync"
	"sync/atomic"
)

var (
	// ErrClosed is returned by Submit once the pool has stopped accepting
	// tasks: Shutdown was called and the pool then went idle or reached its
	// deadline.
	ErrClosed = errors.New("taskpool: closed")

	// ErrFull is returned by Submit when the backlog is at its limit.
	ErrFull = errors.New("taskpool: backlog full")
)

// Test hooks, nil outside tests. testHookBeforeTake is called by a worker
// before it takes its next task, and testHookBeforeCall after it has taken one
// and before it calls it. Tests use them to hold a worker at those points.
var (
	testHookBeforeTake func()
	testHookBeforeCall func()
)

// Pool is a FIFO task scheduler. Use New to create one.
type Pool struct {
	workers    int // Maximum concurrent tasks, 0 for one goroutine per task.
	maxBacklog int // Maximum queued tasks, 0 for no limit.

	mu       sync.Mutex
	backlog  []func()
	running  int           // Goroutines currently owned by the pool.
	starting int           // Of running, those that have not yet asked for a task.
	draining bool          // Shutdown has been called; close when idle.
	closed   bool          // No more tasks are accepted. Never cleared.
	idle     chan struct{} // Non-nil while a waiter is blocked; closed when the pool empties.

	// entering counts workers that have taken a task but not yet called it.
	// Incremented under mu, decremented without it: see Shutdown.
	entering atomic.Int32
}

// New returns a pool that runs at most workers tasks at once. With workers <= 0
// every task gets its own goroutine and the backlog limit does not apply.
// maxBacklog limits how many tasks may be queued behind busy workers; <= 0
// means no limit.
func New(workers, maxBacklog int) *Pool {
	return &Pool{workers: max(workers, 0), maxBacklog: max(maxBacklog, 0)}
}

// Submit schedules fn. It never blocks. It returns ErrClosed once the pool has
// stopped accepting tasks, and ErrFull if all workers are busy and the backlog
// is at its limit; in both cases fn will not run.
//
// Tasks are still accepted after Shutdown has been called for as long as the
// pool is draining, so that a task may submit follow-up work.
func (p *Pool) Submit(fn func()) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.closed {
		return ErrClosed
	}
	if p.workers == 0 || p.running < p.workers {
		// The task goes through the backlog even when a worker is free, so
		// that the worker commits to it under the lock when it is actually
		// running, not when its goroutine is created. Tasks queued for workers
		// that are still starting do not count towards the backlog limit.
		p.backlog = append(p.backlog, fn)
		p.running++
		p.starting++
		go p.work()
		return nil
	}
	if p.maxBacklog > 0 && len(p.backlog)-p.starting >= p.maxBacklog {
		return ErrFull
	}
	p.backlog = append(p.backlog, fn)
	return nil
}

// Wait blocks until the pool is empty (nothing queued, nothing running) or ctx
// is done, in which case it returns ctx.Err(). Tasks submitted while waiting
// are waited for too. Wait must not be called from inside a task, since the
// task itself keeps the pool non-empty.
func (p *Pool) Wait(ctx context.Context) error {
	p.mu.Lock()
	if p.running == 0 {
		p.mu.Unlock()
		return nil
	}
	idle := p.idleLocked()
	p.mu.Unlock()

	select {
	case <-idle:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Shutdown drains the pool and stops it accepting tasks.
//
// While tasks are queued or running, and ctx is not done, the pool keeps
// accepting tasks, so that work which submits follow-up work can run to
// completion. The pool closes at the moment it becomes idle, and Shutdown
// returns nil.
//
// If ctx is done first, the pool closes immediately, every task that has not
// been taken by a worker is discarded, and Shutdown returns ctx.Err() with
// the number of tasks discarded and the number still running. No task is
// taken after that, and Shutdown does not return until every worker that had
// already taken a task is at the point of calling it. (That is as far as a
// scheduler can go: a goroutine preempted between that point and the first
// statement of its task executes that statement later. Callers that need a
// task to notice should cancel a context the task checks before returning
// from their own shutdown.) Running tasks cannot be interrupted by the pool.
//
// Shutdown is idempotent and, like Wait, must not be called from inside a
// task.
func (p *Pool) Shutdown(ctx context.Context) (discarded, running int, err error) {
	p.mu.Lock()
	p.draining = true
	if p.running == 0 {
		p.closed = true
		p.mu.Unlock()
		return 0, 0, nil
	}
	idle := p.idleLocked()
	p.mu.Unlock()

	select {
	case <-idle:
		return 0, 0, nil
	case <-ctx.Done():
	}

	p.mu.Lock()
	if p.running == 0 {
		// The pool emptied (and so closed) as the deadline arrived.
		p.mu.Unlock()
		return 0, 0, nil
	}
	p.closed = true
	discarded = len(p.backlog)
	p.backlog = nil
	// Workers that have not yet asked for a task will find none.
	running = p.running - p.starting
	p.mu.Unlock()

	// A worker that took a task just before the lock above may not have
	// called it yet; releasing a contended mutex commonly runs the waiter
	// (this goroutine) ahead of the goroutine that released it. Let such
	// workers reach their task, so that it has started, rather than is about
	// to start, by the time Shutdown returns. This waits only for goroutines
	// that are runnable and a few instructions from done, never for a task.
	for p.entering.Load() > 0 {
		runtime.Gosched()
	}
	return discarded, running, ctx.Err()
}

// idleLocked returns the channel that is closed when the pool next empties.
func (p *Pool) idleLocked() chan struct{} {
	if p.idle == nil {
		p.idle = make(chan struct{})
	}
	return p.idle
}

// work runs tasks from the backlog until it is empty.
func (p *Pool) work() {
	finished := false
	defer func() {
		if finished {
			return
		}
		// The task called runtime.Goexit, which unwinds this goroutine without
		// returning to the loop below. Hand the worker slot to a new goroutine
		// so the pool keeps its capacity and Wait still ends.
		p.mu.Lock()
		p.starting++
		p.mu.Unlock()
		go p.work()
	}()
	first := true
	for {
		if testHookBeforeTake != nil {
			testHookBeforeTake()
		}
		fn := p.take(first)
		if fn == nil {
			break
		}
		first = false
		if testHookBeforeCall != nil {
			testHookBeforeCall()
		}
		// From here to the first instruction of fn there is no lock, channel
		// or other scheduling point.
		p.entering.Add(-1)
		call(fn)
	}
	finished = true
}

// take commits the calling worker to the next queued task and returns it, or
// releases the worker's slot and returns nil if there is none. A pool that
// was shut down at its deadline has no queued tasks and accepts no more, so a
// worker can never take a task after that.
func (p *Pool) take(first bool) func() {
	p.mu.Lock()
	defer p.mu.Unlock()

	if first {
		p.starting--
	}
	if len(p.backlog) > 0 {
		fn := p.backlog[0]
		p.backlog[0] = nil // Let the closure be collected.
		p.backlog = p.backlog[1:]
		if len(p.backlog) == 0 {
			p.backlog = nil // Release the backing array once drained.
		}
		p.entering.Add(1)
		return fn
	}
	p.running--
	if p.running == 0 {
		if p.draining {
			p.closed = true
		}
		if p.idle != nil {
			close(p.idle)
			p.idle = nil
		}
	}
	return nil
}

// call runs fn, discarding any panic. Callers are expected to recover and
// report panics themselves; this is the backstop that keeps a panic (including
// one raised while reporting an earlier panic) from killing the process.
func call(fn func()) {
	defer func() {
		_ = recover()
	}()
	fn()
}
