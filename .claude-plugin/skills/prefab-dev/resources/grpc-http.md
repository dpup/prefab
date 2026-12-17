# gRPC Services and HTTP Handlers

## gRPC Service Registration

Register gRPC services with automatic HTTP gateway:

```go
s.RegisterService(
    &pb.MyService_ServiceDesc,      // Service descriptor from generated code
    pb.RegisterMyServiceHandler,     // Gateway handler from generated code
    &myServiceImpl{},                // Your implementation
)
```

## gRPC-Only Services

For services without HTTP gateway:

```go
s := prefab.New(
    prefab.WithGRPCService(&pb.InternalService_ServiceDesc, &internalImpl{}),
)
```

## Custom HTTP Handlers

Add custom HTTP handlers for non-gRPC endpoints:

```go
s := prefab.New(
    prefab.WithHTTPHandler("/health", healthCheckHandler),
    prefab.WithHTTPHandler("/webhook", webhookHandler),
)

func healthCheckHandler(w http.ResponseWriter, r *http.Request) {
    w.WriteHeader(http.StatusOK)
    w.Write([]byte("OK"))
}
```

## Static Files

Serve static files from a directory:

```go
s := prefab.New(
    prefab.WithStaticFiles("/static/", "./static/"),
    prefab.WithStaticFiles("/assets/", "./public/assets/"),
)
```

## Proto HTTP Annotations

Define HTTP routes in your proto files:

```protobuf
import "google/api/annotations.proto";

service MyService {
    rpc GetResource(GetResourceRequest) returns (Resource) {
        option (google.api.http) = {
            get: "/api/v1/resources/{id}"
        };
    }

    rpc CreateResource(CreateResourceRequest) returns (Resource) {
        option (google.api.http) = {
            post: "/api/v1/resources"
            body: "*"
        };
    }

    rpc UpdateResource(UpdateResourceRequest) returns (Resource) {
        option (google.api.http) = {
            put: "/api/v1/resources/{id}"
            body: "*"
        };
    }
}
```

## Interceptors

Add gRPC interceptors as a unary/stream pair, so that streaming methods (and
the SSE endpoints backed by them) are covered too:

```go
s := prefab.New(
    prefab.WithGRPCInterceptors(auditUnary, auditStream),
)

func auditUnary(ctx context.Context, req interface{}, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (interface{}, error) {
    log.Printf("Method: %s", info.FullMethod)
    return handler(ctx, req)
}

func auditStream(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
    log.Printf("Method: %s", info.FullMethod)
    return handler(srv, ss) // ss.Context() carries identity, config and the logger
}
```

Other forms:

```go
prefab.WithGRPCStreamInterceptor(streamOnlyInterceptor)
// Deliberately unary-only: say so explicitly.
prefab.WithGRPCInterceptors(etagInterceptor, prefab.StreamPassthrough)
// Unary only. Does NOT run for streaming RPCs; if streaming methods exist the
// server logs a startup warning naming the interceptor (and its plugin) and
// the streaming methods it does not cover.
prefab.WithGRPCInterceptor(unaryOnlyInterceptor)
```

A panic in a handler or interceptor is recovered: the client receives
`Internal` "internal server error" (gRPC, Gateway and SSE alike) and the panic
value and stack are written to the server log only.

A method registered from a hand-written `grpc.ServiceDesc` (no proto
descriptor) has no method options: CSRF runs in `auto` mode and authz treats
it as unannotated.

The built-in chain (config/identity injection, logging and panic recovery,
CSRF) runs for unary and streaming RPCs alike, before these.

## HTTP Middleware

Add HTTP middleware:

```go
s := prefab.New(
    prefab.WithHTTPMiddleware(corsMiddleware),
)
```
