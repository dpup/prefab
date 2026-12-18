# Custom Plugins

Create custom plugins to extend Prefab functionality.

## Plugin Structure

```go
type myPlugin struct {
    dependency anotherPlugin
}

// Plugin name for dependency resolution
func (p *myPlugin) Name() string {
    return "myplugin"
}

// Specify required dependencies
func (p *myPlugin) Deps() []string {
    return []string{"anotherplugin"}
}

// Add server options
func (p *myPlugin) ServerOptions() []prefab.ServerOption {
    return []prefab.ServerOption{
        // Unary and stream halves together; WithGRPCInterceptor alone would
        // leave streaming RPCs uncovered.
        prefab.WithGRPCInterceptors(p.interceptor, p.streamInterceptor),
    }
}

// Initialize plugin
func (p *myPlugin) Init(ctx context.Context, r *prefab.Registry) error {
    // Option 1: Get by name with type assertion
    p.dependency = r.Get("anotherplugin").(anotherPlugin)

    // Option 2: Get by type
    dep, ok := prefab.GetPlugin[anotherPlugin](r)
    if !ok {
        return fmt.Errorf("failed to get anotherplugin")
    }
    p.dependency = dep

    return nil
}
```

## Registering Plugins

```go
s := prefab.New(
    prefab.WithPlugin(&myPlugin{}),
)
```

## Plugin Interface

```go
type Plugin interface {
    Name() string
}

// Optional interfaces
type PluginWithDeps interface {
    Deps() []string
}

type PluginWithInit interface {
    Init(ctx context.Context, r *Registry) error
}

type PluginWithServerOptions interface {
    ServerOptions() []ServerOption
}

// prefab.StartValidatorPlugin: called after every plugin's Init, just before
// the server listens. Return an error to abort startup.
type PluginWithStartValidation interface {
    ValidateStart(ctx context.Context) error
}

type PluginWithShutdown interface {
    Shutdown(ctx context.Context) error
}
```

## Plugin Lifecycle

1. **Registration** - Plugins are registered with `WithPlugin()`
2. **Dependency Resolution** - Dependencies are resolved based on `Deps()`
3. **ServerOptions** - `ServerOptions()` is called to gather options
4. **Initialization** - `Init()` is called in dependency order
5. **Start validation** - `ValidateStart()` is called once every plugin is initialized
6. **Running** - Server runs with all plugins active
7. **Shutdown** - `Shutdown()` is called in reverse order

Plugins can be registered in any order. `Init()` runs in dependency order, and so do request config injectors: an injector a plugin adds with `prefab.WithRequestConfig` (from `ServerOptions()`) runs after every injector of the plugins named in its `Deps()` and registered `OptDeps()`, transitively, so it can read what they put in the request context. When a plugin is registered before a dependency, the dependency's injectors move up to just before the plugin's first injector, overtaking whatever was registered in between (application injectors and unrelated plugins included); nothing else moves. Interceptors and HTTP handlers run in the order they were added. An injector the application adds directly is never moved: add it after the plugins whose context it reads. When writing a plugin, declare every plugin its injector, interceptor or handler needs in `Deps()`/`OptDeps()`, keep those two methods usable before `Init` (they are called at `prefab.New`), and return a non-empty `Name()` (a nameless plugin's injectors are not ordered). (On v0.7.0 and earlier injectors ran in registration order; on v0.7.0 the oauth plugin had to be registered after `auth.Plugin()`.)

A plugin that signs something of its own can base its key on the server's CSRF signing key: `prefab.CSRFSigningKeyFromContext(ctx)`, called with the context `Init` receives, returns the key the server actually uses (set with `prefab.WithCSRFSigningKey` or `server.csrfSigningKey`), or nil if there is none. Do not sign with it directly; derive a purpose-specific key from it, for example an HMAC of a fixed label. When the CSRF key is being rotated there are several: `prefab.CSRFSigningKeysFromContext(ctx)` returns all of them, the signing key first. Derive a key from each, sign with the first and verify with all, and what the plugin signed survives the rotation.

## Example: Metrics Plugin

```go
type metricsPlugin struct {
    requestCount int64
}

func MetricsPlugin() prefab.Plugin {
    return &metricsPlugin{}
}

func (p *metricsPlugin) Name() string {
    return "metrics"
}

func (p *metricsPlugin) ServerOptions() []prefab.ServerOption {
    return []prefab.ServerOption{
        // Always register the unary and stream halves together. A unary
        // interceptor alone does not run for streaming RPCs or SSE endpoints,
        // and the server warns at startup, naming the plugin and the methods.
        prefab.WithGRPCInterceptors(p.interceptor, p.streamInterceptor),
        prefab.WithHTTPHandler("/metrics", p.metricsHandler),
    }
}

func (p *metricsPlugin) interceptor(ctx context.Context, req interface{}, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (interface{}, error) {
    atomic.AddInt64(&p.requestCount, 1)
    return handler(ctx, req)
}

func (p *metricsPlugin) streamInterceptor(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
    atomic.AddInt64(&p.requestCount, 1)
    return handler(srv, ss)
}

func (p *metricsPlugin) metricsHandler(w http.ResponseWriter, r *http.Request) {
    fmt.Fprintf(w, "request_count %d\n", atomic.LoadInt64(&p.requestCount))
}
```

## Plugin Naming Convention

Export a `Plugin()` function and `PluginName` constant:

```go
const PluginName = "myplugin"

func Plugin(opts ...Option) prefab.Plugin {
    p := &myPlugin{}
    for _, opt := range opts {
        opt(p)
    }
    return p
}
```

For complete documentation, see [/docs/plugins.md](/docs/plugins.md).
