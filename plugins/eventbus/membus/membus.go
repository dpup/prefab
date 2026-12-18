// Package membus provides an in-memory implementation of eventbus.EventBus.
//
// # Delivery guarantees
//
// The bus is in-process and not durable: delivery is at-most-once. Each
// subscriber's handler is invoked once per message; a handler that returns an
// error or panics is logged and not retried (Ack and Nack are no-ops). Messages
// are lost if the process exits before they are handled. Use an EventBus backed
// by a durable broker when events must survive restarts or be retried.
//
// # Back-pressure
//
// Publish never blocks. Handlers run on a pool of worker goroutines (100 by
// default, see WithWorkerPool) and messages published while every worker is
// busy wait in a FIFO backlog. Because Publish does not wait for a worker, a
// handler may publish from inside the bus, and a request handler that
// publishes is never held up by slow subscribers.
//
// The backlog is bounded: by default at most 10,000 deliveries may be waiting
// for a worker (see WithMaxPending). A message published to a full backlog is
// dropped, counted and logged (at most one log line a second); Publish has no
// way to report it to the caller. Read the count with Dropped, which is a
// method of *Bus rather than of the eventbus.EventBus interface that New
// returns:
//
//	bus := membus.New(ctx)
//	if d, ok := bus.(interface{ Dropped() uint64 }); ok {
//		dropped := d.Dropped() // export as a metric, alert when it grows
//	}
//
// WithMaxPending(-1) removes the bound: nothing is dropped while the process
// is alive, at the cost of memory if subscribers are persistently slower than
// publishers.
//
// # Shutdown
//
// Shutdown drains the bus: it waits for queued and running handlers until
// its context is done. While it is draining, Publish is still accepted, so a
// handler that publishes a follow-up message (and the handler of that message,
// and so on) completes as long as time remains. The bus stops accepting
// messages at the moment it goes idle, or at the deadline, whichever comes
// first; from then on, and always once Shutdown has returned, Publish drops
// the message, counts it and logs. Publish never panics.
//
// If the deadline arrives first, messages that have not started are discarded
// and counted in Dropped, the context passed to handlers is cancelled, and
// Shutdown returns an error without waiting further. No queued message is
// started after Shutdown has returned, and a handler that is still executing
// then (one a worker had already picked up) sees a cancelled context. Such
// handlers are not interrupted, so they should watch their context. After a
// complete drain the handlers' context is cancelled too.
//
// Shutdown and Wait must not be called from inside a handler: the handler
// would wait for itself. Called with the handler's context (or one derived
// from it) they return an error; called from a handler with any other context
// they block until that context is done.
package membus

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
	"github.com/dpup/prefab/plugins/eventbus"
)

// dropLogInterval limits how often dropped messages are logged, so that an
// overloaded or shut-down bus does not also flood the log.
const dropLogInterval = time.Second

// DefaultMaxPending is the number of deliveries that may wait for a free
// worker unless WithMaxPending says otherwise.
const DefaultMaxPending = 10000

// handlerCtxKey marks the context passed to handlers, with the bus as its
// value, so that Shutdown and Wait can recognise a call from inside one.
type handlerCtxKey struct{}

// Option configures the bus.
type Option func(*Bus)

// WithWorkerPool sets the number of worker goroutines for processing events,
// which is the maximum number of handlers that run at once. Default is 100
// workers. Set to 0 to run every handler in its own goroutine with no limit.
func WithWorkerPool(size int) Option {
	return func(b *Bus) {
		b.workers = size
	}
}

// WithMaxPending sets how many deliveries (one per message per subscriber) may wait for a free worker.
// When the backlog is full, further deliveries (one per message per subscriber) are dropped, counted in
// Dropped and logged, rather than blocking the publisher.
//
// The default (and n == 0) is DefaultMaxPending, 10,000. A negative n removes
// the limit: nothing is dropped and the backlog grows as needed, using memory
// for as long as handlers are slower than publishers. The limit does not
// apply with WithWorkerPool(0), which never queues.
func WithMaxPending(n int) Option {
	return func(b *Bus) {
		b.maxPending = n
	}
}

// New returns a new in-memory EventBus. The context must carry a logger (see
// logging.With); it is the parent of the context passed to handlers.
func New(ctx context.Context, opts ...Option) eventbus.EventBus {
	ctx, cancel := context.WithCancel(ctx)
	b := &Bus{
		cancel:  cancel,
		workers: 100,
	}
	b.subscriberCtx = context.WithValue(
		logging.With(ctx, logging.FromContext(ctx).Named("eventbus")), handlerCtxKey{}, b)
	for _, opt := range opts {
		opt(b)
	}
	switch {
	case b.maxPending == 0:
		b.maxPending = DefaultMaxPending
	case b.maxPending < 0:
		b.maxPending = 0 // No limit.
	}
	b.pool = taskpool.New(b.workers, b.maxPending)
	return b
}

// Bus is an in-memory implementation of EventBus.
type Bus struct {
	subscriberCtx context.Context
	cancel        context.CancelFunc

	workers    int
	maxPending int
	pool       *taskpool.Pool

	mu          sync.Mutex
	subscribers map[string][]eventbus.Handler

	dropped     atomic.Uint64
	lastDropLog atomic.Int64
}

// Subscribe registers a handler for broadcast messages.
func (b *Bus) Subscribe(topic string, handler eventbus.Handler) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.subscribers == nil {
		b.subscribers = make(map[string][]eventbus.Handler)
	}
	b.subscribers[topic] = append(b.subscribers[topic], handler)
}

// Publish sends a message to all subscribers. It never blocks and never
// panics: once the bus has shut down, or when the backlog is full (see
// WithMaxPending), the message is dropped, counted in Dropped and logged.
func (b *Bus) Publish(topic string, data any) {
	// Only the subscriber lookup happens under the lock. Handlers are appended
	// and never modified in place, so the slice can be read after unlocking.
	b.mu.Lock()
	handlers := b.subscribers[topic]
	b.mu.Unlock()

	if len(handlers) == 0 {
		return
	}

	ctx := logging.With(b.subscriberCtx, logging.FromContext(b.subscriberCtx).Named(topic))

	for i, handler := range handlers {
		msg := eventbus.NewMessage(generateMessageID(), topic, data)
		err := b.pool.Submit(func() { b.execute(ctx, handler, msg) })
		if errors.Is(err, taskpool.ErrClosed) {
			b.drop(topic, "bus is shut down", len(handlers)-i)
			return
		}
		if err != nil {
			b.drop(topic, "backlog is full", 1)
		}
	}
}

// Dropped returns the number of deliveries (one per message per subscriber)
// that were not made because the bus was shut down, the backlog was full
// (see WithMaxPending), or Shutdown reached its deadline before they started.
func (b *Bus) Dropped() uint64 {
	return b.dropped.Load()
}

// drop records n undelivered messages and logs, at most once per
// dropLogInterval, with the running total.
func (b *Bus) drop(topic, reason string, n int) {
	total := b.dropped.Add(uint64(n)) //nolint:gosec // n is a small positive count.
	now := time.Now().UnixNano()
	last := b.lastDropLog.Load()
	if last != 0 && now-last < int64(dropLogInterval) {
		return
	}
	if !b.lastDropLog.CompareAndSwap(last, now) {
		return // Another goroutine is logging.
	}
	logging.Errorw(b.subscriberCtx, "eventbus: message dropped",
		"topic", topic, "reason", reason, "dropped_total", total)
}

var fallbackID atomic.Uint64

func generateMessageID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		// IDs only need to be unique within the process, so fall back to a
		// timestamp and counter instead of using a partially-filled buffer.
		return fmt.Sprintf("%x-%x", time.Now().UnixNano(), fallbackID.Add(1))
	}
	return hex.EncodeToString(b)
}

// Shutdown drains the bus and stops it accepting messages. It waits for
// queued and running handlers to finish, and keeps accepting messages while it
// does, so that follow-up messages published by handlers are handled too. The
// bus stops accepting messages when it goes idle or when ctx is done; after
// Shutdown has returned, Publish always drops.
//
// If ctx is done first, messages that have not started are discarded and
// counted in Dropped, the handlers' context is cancelled and an error is
// returned. Nothing still queued is started after that; handlers that a
// worker had already picked up and that ignore their context keep running in
// the background. To drain completely, give
// Shutdown a context with enough time: when the bus is a server plugin that
// is the server's shutdown grace period (prefab.WithShutdownGracePeriod).
//
// Shutdown is idempotent and safe to call concurrently with Publish. It must
// not be called from inside a handler; see the package documentation.
func (b *Bus) Shutdown(ctx context.Context) error {
	if ctx.Value(handlerCtxKey{}) == any(b) {
		return errors.New("eventbus: Shutdown called from inside a handler, which would wait for itself")
	}
	discarded, running, err := b.pool.Shutdown(ctx)
	b.cancel()
	if err != nil {
		if discarded > 0 {
			b.dropped.Add(uint64(discarded))
		}
		return errors.Errorf("eventbus: shutdown deadline reached with %d handlers still running, %d queued messages discarded",
			running, discarded)
	}
	return nil
}

// Wait blocks until all pending messages are processed, or returns an error
// when ctx is done. It must not be called from inside a handler; see the
// package documentation.
func (b *Bus) Wait(ctx context.Context) error {
	if ctx.Value(handlerCtxKey{}) == any(b) {
		return errors.New("eventbus: Wait called from inside a handler, which would wait for itself")
	}
	if err := b.pool.Wait(ctx); err != nil {
		return errors.New("eventbus: timeout waiting for handlers to finish")
	}
	return nil
}

func (b *Bus) execute(ctx context.Context, handler eventbus.Handler, msg *eventbus.Message) {
	defer func() {
		if r := recover(); r != nil {
			var trace []string
			if err, _ := errors.ParseStack(debug.Stack()); err != nil {
				skipFrames := 3
				numFrames := 5
				trace = err.MinimalStack(skipFrames, numFrames)
			}
			logging.Errorw(ctx, "eventbus: recovered from panic",
				"error", r, "error.stack_trace", trace, "message_id", msg.ID)
		}
	}()
	if err := handler(ctx, msg); err != nil {
		logging.Errorw(ctx, "eventbus: handler error", "error", err, "message_id", msg.ID)
	}
}
