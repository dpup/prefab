# Server Setup and Initialization

## Basic Server Creation

```go
import (
    "github.com/dpup/prefab"
    // Import plugins as needed
)

func main() {
    // Create server with options
    s := prefab.New(
        prefab.WithPort(8080),
        prefab.WithHTTPHandler("/custom", myHandler),
        prefab.WithStaticFiles("/static/", "./static/"),
        // Add plugins as needed
    )

    // Register service and gateway
    s.RegisterService(
        &yourservice.YourService_ServiceDesc,
        yourservice.RegisterYourServiceHandler,
        &yourServiceImpl{},
    )

    // Start the server - this blocks until shutdown
    if err := s.Start(); err != nil {
        log.Fatalf("Server error: %v", err)
    }
}
```

## Server Options

Common server options:

- `prefab.WithPort(port)` - Set the server port
- `prefab.WithListener(ln)` - Serve on a `net.Listener` you opened (tests, socket activation); host and port are then taken from it
- `prefab.WithShutdownGracePeriod(d)` - Time `Shutdown` allows in-flight HTTP requests, and then again plugins, to finish (default 2s; config `server.shutdownGracePeriod`)
- `prefab.WithHTTPHandler(path, handler)` - Add custom HTTP handler
- `prefab.WithStaticFiles(prefix, dir)` - Serve static files
- `prefab.WithPlugin(plugin)` - Add a plugin
- `prefab.WithGRPCService(desc, impl)` - Register gRPC service without HTTP gateway

## Service Registration

Register gRPC services with automatic HTTP gateway:

```go
s.RegisterService(
    &pb.MyService_ServiceDesc,      // gRPC service descriptor
    pb.RegisterMyServiceHandler,     // gRPC-gateway registration
    &myServiceImpl{},                // Implementation
)
```

## Graceful Shutdown

The server handles shutdown signals automatically. `s.Start()` blocks until:
- SIGINT or SIGTERM is received
- An unrecoverable error occurs

## Serving on Your Own Listener

`prefab.WithListener` makes the server serve on a listener that is already
open instead of binding `server.host`:`server.port`. The gateway's loopback
connection and SSE streams dial the listener's address, so it must be a TCP or
Unix socket listener (not an in-memory one). Use it in tests to bind port 0
without a window in which another process can take the port:

```go
ln, err := net.Listen("tcp", "127.0.0.1:0")
if err != nil {
    t.Fatal(err)
}
s := prefab.New(prefab.WithListener(ln))
errc := make(chan error, 1)
go func() { errc <- s.Start() }() // Start only returns early on failure
// Connections to ln.Addr() queue until the server accepts them; poll an HTTP
// endpoint for readiness and fail the test if errc yields an error.
```

The server closes the listener when `Start` returns.

## Multiple Services

```go
s := prefab.New(prefab.WithPort(8080))

// Register multiple services
s.RegisterService(&pb.UserService_ServiceDesc, pb.RegisterUserServiceHandler, &userImpl{})
s.RegisterService(&pb.OrderService_ServiceDesc, pb.RegisterOrderServiceHandler, &orderImpl{})

if err := s.Start(); err != nil {
    log.Fatal(err)
}
```
