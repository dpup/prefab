// Package memqueue provides an in-memory implementation of workqueue.WorkQueue.
//
// # Delivery guarantees
//
// The queue is in-process and not durable: delivery is at-most-once. Each task
// is handed to one handler, once; a handler that returns an error or panics is
// logged and the task is not retried (Ack and Nack are no-ops). Tasks are lost
// if the process exits before they are handled. Use a WorkQueue backed by a
// durable broker when tasks must survive restarts or be retried.
//
// # Back-pressure
//
// Enqueue never blocks. Handlers run on a pool of worker goroutines (100 by
// default, see WithWorkerPool) and tasks enqueued while every worker is
// busy wait in a FIFO backlog. Because Enqueue does not wait for a worker, a
// handler may enqueue from inside the queue, and a request handler that
// enqueues is never held up by slow handlers.
//
// The backlog is bounded: by default at most 10,000 deliveries may be waiting
// for a worker (see WithMaxPending). A task enqueued to a full backlog is
// dropped, counted and logged (at most one log line a second); Enqueue has no
// way to report it to the caller. Read the count with Dropped, which is a
// method of *Queue rather than of the workqueue.WorkQueue interface that New
// returns:
//
//	queue := memqueue.New(ctx)
//	if d, ok := queue.(interface{ Dropped() uint64 }); ok {
//		dropped := d.Dropped() // export as a metric, alert when it grows
//	}
//
// WithMaxPending(-1) removes the bound: nothing is dropped while the process
// is alive, at the cost of memory if handlers are persistently slower than
// producers.
//
// # Shutdown
//
// Shutdown drains the queue: it waits for queued and running handlers until
// its context is done. While it is draining, Enqueue is still accepted, so a
// handler that enqueues a follow-up task (and the handler of that task,
// and so on) completes as long as time remains. The queue stops accepting
// tasks at the moment it goes idle, or at the deadline, whichever comes
// first; from then on, and always once Shutdown has returned, Enqueue drops
// the task, counts it and logs. Enqueue never panics.
//
// If the deadline arrives first, tasks that have not started are discarded
// and counted in Dropped, the context passed to handlers is cancelled, and
// Shutdown returns an error without waiting further. No queued task is
// started after Shutdown has returned, and a handler that is still executing
// then (one a worker had already picked up) sees a cancelled context. Such
// handlers are not interrupted, so they should watch their context. After a
// complete drain the handlers' context is cancelled too.
//
// Shutdown and Wait must not be called from inside a handler: the handler
// would wait for itself. Called with the handler's context (or one derived
// from it) they return an error; called from a handler with any other context
// they block until that context is done.
package memqueue

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dpup/prefab/errors"
	"github.com/dpup/prefab/internal/taskpool"
	"github.com/dpup/prefab/logging"
	"github.com/dpup/prefab/plugins/workqueue"
)

// dropLogInterval limits how often dropped tasks are logged, so that an
// overloaded or shut-down queue does not also flood the log.
const dropLogInterval = time.Second

// DefaultMaxPending is the number of deliveries that may wait for a free
// worker unless WithMaxPending says otherwise.
const DefaultMaxPending = 10000

// handlerCtxKey marks the context passed to handlers, with the queue as its
// value, so that Shutdown and Wait can recognise a call from inside one.
type handlerCtxKey struct{}

type queueState struct {
	handlers []workqueue.Handler
	counter  uint64 // Guarded by Queue.mu.
}

// Option configures the queue.
type Option func(*Queue)

// WithWorkerPool sets the number of worker goroutines for processing tasks,
// which is the maximum number of handlers that run at once. Default is 100
// workers. Set to 0 to run every handler in its own goroutine with no limit.
func WithWorkerPool(size int) Option {
	return func(q *Queue) {
		q.workers = size
	}
}

// WithMaxPending sets how many tasks may wait for a free worker.
// When the backlog is full, further tasks are dropped, counted in
// Dropped and logged, rather than blocking the producer.
//
// The default (and n == 0) is DefaultMaxPending, 10,000. A negative n removes
// the limit: nothing is dropped and the backlog grows as needed, using memory
// for as long as handlers are slower than producers. The limit does not
// apply with WithWorkerPool(0), which never queues.
func WithMaxPending(n int) Option {
	return func(q *Queue) {
		q.maxPending = n
	}
}

// New returns a new in-memory WorkQueue. The context must carry a logger (see
// logging.With); it is the parent of the context passed to handlers.
func New(ctx context.Context, opts ...Option) workqueue.WorkQueue {
	ctx, cancel := context.WithCancel(ctx)
	q := &Queue{
		cancel:  cancel,
		workers: 100,
	}
	q.subscriberCtx = context.WithValue(
		logging.With(ctx, logging.FromContext(ctx).Named("workqueue")), handlerCtxKey{}, q)
	for _, opt := range opts {
		opt(q)
	}
	switch {
	case q.maxPending == 0:
		q.maxPending = DefaultMaxPending
	case q.maxPending < 0:
		q.maxPending = 0 // No limit.
	}
	q.pool = taskpool.New(q.workers, q.maxPending)
	return q
}

// Queue is an in-memory implementation of WorkQueue.
type Queue struct {
	subscriberCtx context.Context
	cancel        context.CancelFunc

	workers    int
	maxPending int
	pool       *taskpool.Pool

	mu          sync.Mutex
	subscribers map[string]*queueState

	dropped     atomic.Uint64
	lastDropLog atomic.Int64
}

// Subscribe registers a handler for queue tasks.
func (q *Queue) Subscribe(queue string, handler workqueue.Handler) {
	q.mu.Lock()
	defer q.mu.Unlock()

	if q.subscribers == nil {
		q.subscribers = make(map[string]*queueState)
	}
	if q.subscribers[queue] == nil {
		q.subscribers[queue] = &queueState{}
	}
	q.subscribers[queue].handlers = append(q.subscribers[queue].handlers, handler)
}

// Enqueue sends a task to one queue subscriber, chosen round-robin. It never
// blocks and never panics: once the queue has shut down, or when the backlog
// is full (see WithMaxPending), the task is dropped, counted in Dropped and
// logged.
func (q *Queue) Enqueue(queue string, data any) {
	// Only the handler selection happens under the lock; it is released before
	// the task is scheduled.
	q.mu.Lock()
	qs, ok := q.subscribers[queue]
	if !ok || len(qs.handlers) == 0 {
		q.mu.Unlock()
		return
	}
	handler := qs.handlers[qs.counter%uint64(len(qs.handlers))]
	qs.counter++
	q.mu.Unlock()

	ctx := logging.With(q.subscriberCtx, logging.FromContext(q.subscriberCtx).Named(queue))
	task := workqueue.NewTask(generateTaskID(), queue, data)

	err := q.pool.Submit(func() { q.execute(ctx, handler, task) })
	if errors.Is(err, taskpool.ErrClosed) {
		q.drop(queue, "queue is shut down")
	} else if err != nil {
		q.drop(queue, "backlog is full")
	}
}

// Dropped returns the number of tasks that were not run because the queue was
// shut down, the WithMaxPending backlog was full, or Shutdown reached its
// deadline before they started.
func (q *Queue) Dropped() uint64 {
	return q.dropped.Load()
}

// drop records an undelivered task and logs, at most once per
// dropLogInterval, with the running total.
func (q *Queue) drop(queue, reason string) {
	total := q.dropped.Add(1)
	now := time.Now().UnixNano()
	last := q.lastDropLog.Load()
	if last != 0 && now-last < int64(dropLogInterval) {
		return
	}
	if !q.lastDropLog.CompareAndSwap(last, now) {
		return // Another goroutine is logging.
	}
	logging.Errorw(q.subscriberCtx, "workqueue: task dropped",
		"queue", queue, "reason", reason, "dropped_total", total)
}

var fallbackID atomic.Uint64

func generateTaskID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		// IDs only need to be unique within the process, so fall back to a
		// timestamp and counter instead of using a partially-filled buffer.
		return fmt.Sprintf("%x-%x", time.Now().UnixNano(), fallbackID.Add(1))
	}
	return hex.EncodeToString(b)
}

// Shutdown drains the queue and stops it accepting tasks. It waits for
// queued and running handlers to finish, and keeps accepting tasks while it
// does, so that follow-up tasks enqueued by handlers are handled too. The
// queue stops accepting tasks when it goes idle or when ctx is done; after
// Shutdown has returned, Enqueue always drops.
//
// If ctx is done first, tasks that have not started are discarded and
// counted in Dropped, the handlers' context is cancelled and an error is
// returned. Nothing still queued is started after that; handlers that a
// worker had already picked up and that ignore their context keep running in
// the background. To drain completely, give
// Shutdown a context with enough time: when the queue is a server plugin that
// is the server's shutdown grace period (prefab.WithShutdownGracePeriod).
//
// Shutdown is idempotent and safe to call concurrently with Enqueue. It must
// not be called from inside a handler; see the package documentation.
func (q *Queue) Shutdown(ctx context.Context) error {
	if ctx.Value(handlerCtxKey{}) == any(q) {
		return errors.New("workqueue: Shutdown called from inside a handler, which would wait for itself")
	}
	discarded, running, err := q.pool.Shutdown(ctx)
	q.cancel()
	if err != nil {
		if discarded > 0 {
			q.dropped.Add(uint64(discarded))
		}
		return errors.Errorf("workqueue: shutdown deadline reached with %d handlers still running, %d queued tasks discarded",
			running, discarded)
	}
	return nil
}

// Wait blocks until all pending tasks are processed, or returns an error
// when ctx is done. It must not be called from inside a handler; see the
// package documentation.
func (q *Queue) Wait(ctx context.Context) error {
	if ctx.Value(handlerCtxKey{}) == any(q) {
		return errors.New("workqueue: Wait called from inside a handler, which would wait for itself")
	}
	if err := q.pool.Wait(ctx); err != nil {
		return errors.New("workqueue: timeout waiting for handlers to finish")
	}
	return nil
}

func (q *Queue) execute(ctx context.Context, handler workqueue.Handler, task *workqueue.Task) {
	defer func() {
		if r := recover(); r != nil {
			var trace []string
			if err, _ := errors.ParseStack(debug.Stack()); err != nil {
				skipFrames := 3
				numFrames := 5
				trace = err.MinimalStack(skipFrames, numFrames)
			}
			logging.Errorw(ctx, "workqueue: recovered from panic",
				"error", r, "error.stack_trace", trace, "task_id", task.ID)
		}
	}()
	if err := handler(ctx, task); err != nil {
		logging.Errorw(ctx, "workqueue: handler error", "error", err, "task_id", task.ID)
	}
}
