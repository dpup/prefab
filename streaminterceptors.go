package prefab

import (
	"reflect"
	"runtime"
	"sort"
	"strings"

	"github.com/dpup/prefab/logging"

	grpc_middleware "github.com/grpc-ecosystem/go-grpc-middleware"
	"google.golang.org/grpc"
)

// WithGRPCStreamInterceptor configures GRPC Stream Interceptors, which run for
// server-streaming, client-streaming and bidirectional RPCs. They are executed
// in the order they were added, after the built-in stream interceptors (request
// config and identity injection, logging and panic recovery, CSRF), exactly as
// unary interceptors added with WithGRPCInterceptor are for unary RPCs.
//
// Prefer WithGRPCInterceptors when the same concern applies to unary calls.
func WithGRPCStreamInterceptor(interceptor grpc.StreamServerInterceptor) ServerOption {
	if interceptor == nil {
		panic("prefab: WithGRPCStreamInterceptor requires a non-nil interceptor")
	}
	return func(b *builder) {
		b.streamInterceptors = append(b.streamInterceptors, interceptor)
	}
}

// WithGRPCInterceptors registers a unary interceptor together with its stream
// counterpart, so that a concern is applied to every RPC regardless of its
// kind. This is the option to use for anything that protects handlers:
// registering only a unary interceptor leaves every streaming method (and every
// SSE endpoint, which is backed by one) unprotected.
//
// Both interceptors are required. If the concern genuinely does not apply to
// streams (for example response ETags), say so explicitly by passing
// StreamPassthrough as the stream interceptor.
func WithGRPCInterceptors(unary grpc.UnaryServerInterceptor, stream grpc.StreamServerInterceptor) ServerOption {
	if unary == nil || stream == nil {
		panic("prefab: WithGRPCInterceptors requires both a unary and a stream interceptor; " +
			"use prefab.StreamPassthrough if the interceptor deliberately does nothing for streams")
	}
	return func(b *builder) {
		b.interceptors = append(b.interceptors, unary)
		b.streamInterceptors = append(b.streamInterceptors, stream)
	}
}

// StreamPassthrough is a stream interceptor that does nothing. Pass it to
// WithGRPCInterceptors to state that a unary interceptor deliberately has no
// effect on streaming RPCs.
func StreamPassthrough(srv any, ss grpc.ServerStream, _ *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
	return handler(srv, ss)
}

// buildStreamInterceptors returns the stream interceptor chain. It mirrors the
// unary chain in buildGRPCOpts: config, logging, CSRF, then anything registered
// by plugins or the application.
func (b *builder) buildStreamInterceptors() []grpc.StreamServerInterceptor {
	return append(
		[]grpc.StreamServerInterceptor{
			configStreamInterceptor(b.configInjectors),
			logging.StreamInterceptor(),
			tlsInfoStreamInterceptor,
			csrfStreamInterceptor(b.csrfSigningKeys...),
		},
		b.streamInterceptors...)
}

// Injects request scoped configuration from plugins into the context of a
// streaming RPC. This is what makes auth.IdentityFromContext and friends work
// inside stream handlers and stream interceptors.
func configStreamInterceptor(injectors []ConfigInjector) grpc.StreamServerInterceptor {
	return func(srv any, ss grpc.ServerStream, _ *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		wrapped := grpc_middleware.WrapServerStream(ss)
		wrapped.WrappedContext = injectConfigs(ss.Context(), injectors)
		return handler(srv, wrapped)
	}
}

// streamingMethods returns the full names of the streaming methods registered
// with the GRPC server, sorted.
func (s *Server) streamingMethods() []string {
	var methods []string
	for service, info := range s.grpcServer.GetServiceInfo() {
		for _, m := range info.Methods {
			if m.IsClientStream || m.IsServerStream {
				methods = append(methods, "/"+service+"/"+m.Name)
			}
		}
	}
	sort.Strings(methods)
	return methods
}

// warnOnUnprotectedStreams logs a startup warning when streaming methods are
// registered and some unary interceptors have no stream counterpart, since
// whatever those interceptors do is not done for the streams.
func (s *Server) warnOnUnprotectedStreams() {
	if len(s.unaryOnly) == 0 {
		return
	}
	methods := s.streamingMethods()
	if len(methods) == 0 {
		return
	}
	logging.Warnf(s.baseContext, "prefab: %d unary interceptor(s) registered with WithGRPCInterceptor [%s] do not run for "+
		"the streaming method(s) [%s]. If they enforce anything, register them with WithGRPCInterceptors and a stream "+
		"counterpart (or prefab.StreamPassthrough to silence this warning).",
		len(s.unaryOnly), strings.Join(s.unaryOnly, "; "), strings.Join(methods, ", "))
}

// funcName returns a readable name for a function value, for diagnostics: the
// package-qualified function or method name ("pkg.(*Plugin).Interceptor"), or
// the enclosing function and an index for a closure ("pkg.Limit.func1").
func funcName(fn any) string {
	v := reflect.ValueOf(fn)
	if v.Kind() != reflect.Func || v.IsNil() {
		return "<unknown>"
	}
	f := runtime.FuncForPC(v.Pointer())
	if f == nil {
		return "<unknown>"
	}
	// Method values carry a "-fm" suffix.
	return strings.TrimSuffix(f.Name(), "-fm")
}
