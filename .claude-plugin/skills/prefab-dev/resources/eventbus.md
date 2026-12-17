# Event Bus

The eventbus plugin provides a simple publish/subscribe system for inter-plugin communication.

## Setup

```go
import (
    "github.com/dpup/prefab"
    "github.com/dpup/prefab/logging"
    "github.com/dpup/prefab/plugins/eventbus"
    "github.com/dpup/prefab/plugins/eventbus/membus"
)

func main() {
    // The context must carry a logger; it is the parent of the context
    // handlers receive.
    ctx := logging.EnsureLogger(context.Background())
    bus := membus.New(ctx)

    s := prefab.New(
        prefab.WithPlugin(eventbus.Plugin(bus)),
    )
}
```

## Configuration Options

```go
// Configure worker pool size (default: 100). This is the maximum number of
// handlers running at once.
bus := membus.New(ctx, membus.WithWorkerPool(50))

// One goroutine per delivery, no limit (legacy behavior)
bus := membus.New(ctx, membus.WithWorkerPool(0))

// Backlog bound: how many deliveries (one per message per subscriber) may wait
// for a free worker. Default 10,000 (membus.DefaultMaxPending); deliveries
// beyond it are dropped, counted and logged.
bus := membus.New(ctx, membus.WithMaxPending(50000))

// No bound: nothing is dropped, memory grows while subscribers are slow.
bus := membus.New(ctx, membus.WithMaxPending(-1))
```

`membus.New` returns the `eventbus.EventBus` interface. The drop counter is a
method of the concrete `*membus.Bus`, so reach it with a type assertion:

```go
bus := membus.New(ctx)
if d, ok := bus.(interface{ Dropped() uint64 }); ok {
    dropped := d.Dropped() // export as a metric and alert when it grows
}
```

## Delivery Guarantees (in-memory bus)

`membus` is in-process and not durable. Delivery is **at-most-once**:

- Each subscriber's handler runs once per message. A handler that returns an
  error or panics is logged and **not retried**; the panic is contained and does
  not affect other subscribers or the process.
- Messages are lost if the process exits before they are handled.
- `Publish` **never blocks and never panics**. Messages published while all
  workers are busy wait in a FIFO backlog, so a handler can publish from inside
  the bus and a request handler is never held up by slow subscribers.
- The backlog is bounded, by default at 10,000 deliveries waiting for a worker.
  A delivery published to a full backlog is **dropped**, logged
  (`eventbus: message dropped`, at most once a second) and counted in
  `Dropped()`. `Publish` cannot report it to the caller. `WithMaxPending(-1)`
  removes the bound at the cost of memory.
- During a graceful shutdown the bus keeps accepting messages while it drains,
  so a handler's follow-up events are handled as long as time remains. Once
  the bus has gone idle or the deadline has passed (and always after
  `Shutdown` has returned) `Publish` drops the message, logged and counted.

Compared with v0.6.x: `Publish` used to block once 500 deliveries were queued
and never dropped a message it had accepted while the process lived (and it
could deadlock when a handler published, and panicked after shutdown). It now
never blocks, drops deliveries beyond the bound, and at the shutdown deadline
discards work that has not started.

If an event must not be lost (billing, audit trails that are the system of
record), do not rely on the in-memory bus: write the record transactionally
first, or implement `eventbus.EventBus` on a durable broker.

## Publishing Events

```go
func (s *Server) CreateOrder(ctx context.Context, req *CreateOrderRequest) (*Order, error) {
    order := &Order{ID: uuid.New().String(), ...}

    // Get event bus from context
    bus := eventbus.FromContext(ctx)
    if bus != nil {
        bus.Publish("order.created", order)
    }

    return order, nil
}
```

## Subscribing to Events

Subscribe during plugin initialization:

```go
type notificationPlugin struct {
    email *email.EmailPlugin
}

func (p *notificationPlugin) Init(ctx context.Context, r *prefab.Registry) error {
    // Get event bus
    ebp := r.Get(eventbus.PluginName).(*eventbus.EventBusPlugin)

    // Subscribe to events
    ebp.Subscribe("order.created", p.onOrderCreated)
    ebp.Subscribe("user.registered", p.onUserRegistered)

    return nil
}

func (p *notificationPlugin) onOrderCreated(ctx context.Context, msg *eventbus.Message) error {
    order := msg.Data.(*Order)
    // Send notification email
    return p.sendOrderEmail(ctx, order)
}
```

## Event Bus Interface

```go
type EventBus interface {
    Subscribe(topic string, handler Handler)
    Publish(topic string, data any)
    Wait(ctx context.Context) error
}

type Handler func(context.Context, *Message) error
```

`Wait` and `Shutdown` must not be called from inside a handler: the handler
itself is one of the things being waited for. If they are passed the
handler's context (or one derived from it) they return an error; with any
other context they block until that context is done.

## Common Events

Auth plugin events (subscribe in your plugins):

```go
const (
    EventLogin  = "auth.login"   // User logged in
    EventLogout = "auth.logout"  // User logged out
)

func (p *myPlugin) Init(ctx context.Context, r *prefab.Registry) error {
    bus := r.Get(eventbus.PluginName).(*eventbus.EventBusPlugin)

    bus.Subscribe(auth.EventLogin, func(ctx context.Context, msg *eventbus.Message) error {
        identity := msg.Data.(auth.Identity)
        // Track login event
        return nil
    })

    return nil
}
```

## Best Practices

1. **Non-blocking**: Subscribers run asynchronously; don't depend on immediate completion
2. **Idempotent handlers**: Subscribers may be called multiple times concurrently
3. **Error handling**: Errors are logged but don't affect the publisher
4. **Graceful shutdown**: The server gives the event bus the shutdown grace period (2s by default) to drain before exiting
5. **Honor the context**: The handler context is cancelled when shutdown completes or runs out of time; long-running handlers should watch it
6. **Watch `Dropped()`**: a growing count means subscribers cannot keep up or events arrived after shutdown

## Graceful Shutdown

The plugin shuts the event bus down during server shutdown. For `membus`:

1. Queued and running handlers are given until the shutdown context's deadline
   to finish. Messages published meanwhile (typically by those handlers) are
   still accepted and handled.
2. When nothing is queued or running, the bus stops accepting messages, the
   handlers' context is cancelled and `Shutdown` returns nil. `Publish` from
   then on drops the message with a log line; it does not panic.
3. If the deadline arrives first, the bus stops accepting messages, messages
   that have not started are discarded (and counted in `Dropped()`), the
   context passed to handlers is cancelled, and `Shutdown` returns an error
   saying how many handlers were still running and how many messages were
   discarded. No queued message is started after that. Handlers that a worker
   had already picked up see a cancelled context; those that ignore it keep
   running until the process exits.

The deadline comes from the server. `Server.Shutdown` first gives in-flight
HTTP requests the shutdown grace period, then gives plugins (the bus included)
the same period again, so an open SSE or gRPC stream cannot use up the bus's
time. The default is 2 seconds; raise it if handlers need longer:

```go
prefab.New(prefab.WithShutdownGracePeriod(10 * time.Second)) // or server.shutdownGracePeriod: 10s
```

Shutdown can then take up to twice that (20s here), which must fit inside the
time your platform allows between SIGTERM and SIGKILL. Plugin shutdown errors
are logged and returned from `Server.Shutdown`, and one plugin failing does
not stop the others from being shut down.

## Work Queue

`plugins/workqueue` has the same shape with single-consumer semantics: each task
goes to exactly one of the queue's handlers (round-robin).

```go
import (
    "github.com/dpup/prefab/plugins/workqueue"
    "github.com/dpup/prefab/plugins/workqueue/memqueue"
)

queue := memqueue.New(ctx, memqueue.WithWorkerPool(10))
s := prefab.New(prefab.WithPlugin(workqueue.Plugin(queue)))

queue.Subscribe("thumbnails", func(ctx context.Context, task *workqueue.Task) error {
    return makeThumbnail(ctx, task.Data.(string))
})

workqueue.FromContext(ctx).Enqueue("thumbnails", imageID)
```

`memqueue` has the same options (`WithWorkerPool`, `WithMaxPending` with the
same 10,000 default), the same `Dropped()` counter, at-most-once delivery,
non-blocking `Enqueue`, panic containment and shutdown behavior as `membus`
above. A task whose handler fails is logged and not
retried, and queued tasks do not survive a restart, so use a durable
`workqueue.WorkQueue` implementation for work that must not be lost.

## Example: Audit Logging

```go
type auditPlugin struct{}

func (p *auditPlugin) Init(ctx context.Context, r *prefab.Registry) error {
    bus := r.Get(eventbus.PluginName).(*eventbus.EventBusPlugin)

    bus.Subscribe("order.created", p.logEvent("order_created"))
    bus.Subscribe("order.updated", p.logEvent("order_updated"))
    bus.Subscribe("user.registered", p.logEvent("user_registered"))

    return nil
}

func (p *auditPlugin) logEvent(eventType string) eventbus.Handler {
    return func(ctx context.Context, msg *eventbus.Message) error {
        logging.Infow(ctx, "audit event", "type", eventType, "data", msg.Data)
        return nil
    }
}
```
