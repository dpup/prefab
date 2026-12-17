package prefab

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dpup/prefab/errors"
	"github.com/dpup/prefab/logging"
	"github.com/dpup/prefab/serverutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

// A hand-written streaming service. "prefab.test.Described" has a registered
// proto descriptor (built here, no generated code) so that its methods can
// carry the csrf_mode option; "prefab.test.Bare" has none, like any service
// registered from a hand-written grpc.ServiceDesc.
const (
	describedService = "prefab.test.Described"
	bareService      = "prefab.test.Bare"
)

func init() {
	method := func(name, csrfMode string) *descriptorpb.MethodDescriptorProto {
		opts := &descriptorpb.MethodOptions{}
		if csrfMode != "" {
			proto.SetExtension(opts, E_CsrfMode, csrfMode)
		}
		return &descriptorpb.MethodDescriptorProto{
			Name:            proto.String(name),
			InputType:       proto.String(".google.protobuf.StringValue"),
			OutputType:      proto.String(".google.protobuf.StringValue"),
			ClientStreaming: proto.Bool(true),
			ServerStreaming: proto.Bool(true),
			Options:         opts,
		}
	}
	fd := &descriptorpb.FileDescriptorProto{
		Name:       proto.String("prefab_streamtest_handwritten.proto"),
		Package:    proto.String("prefab.test"),
		Syntax:     proto.String("proto3"),
		Dependency: []string{"google/protobuf/wrappers.proto", "server.proto"},
		Service: []*descriptorpb.ServiceDescriptorProto{{
			Name: proto.String("Described"),
			Method: []*descriptorpb.MethodDescriptorProto{
				method("Auto", ""),
				method("On", "on"),
				method("Off", "off"),
				method("Echo", ""),
				method("Boom", ""),
			},
		}},
	}
	_ = wrapperspb.File_google_protobuf_wrappers_proto
	file, err := protodesc.NewFile(fd, protoregistry.GlobalFiles)
	if err != nil {
		panic(err)
	}
	if err := protoregistry.GlobalFiles.RegisterFile(file); err != nil {
		panic(err)
	}
}

type testCtxKey string

// recLogger is a logging.Logger that records entries, with the logger name and
// the fields attached at the time, in a sink shared with its children.
type recLogger struct {
	sink   *recSink
	name   string
	fields map[string]any
}

type recEntry struct {
	name   string
	msg    string
	fields map[string]any
}

type recSink struct {
	mu      sync.Mutex
	entries []recEntry
}

func newRecLogger() *recLogger { return &recLogger{sink: &recSink{}} }

func (l *recLogger) log(msg string) {
	l.sink.mu.Lock()
	defer l.sink.mu.Unlock()
	l.sink.entries = append(l.sink.entries, recEntry{name: l.name, msg: msg, fields: l.fields})
}

func (l *recLogger) reset() {
	l.sink.mu.Lock()
	defer l.sink.mu.Unlock()
	l.sink.entries = nil
}

func (l *recLogger) any(match func(recEntry) bool) bool {
	l.sink.mu.Lock()
	defer l.sink.mu.Unlock()
	for _, e := range l.sink.entries {
		if match(e) {
			return true
		}
	}
	return false
}

func (l *recLogger) Debug(args ...any)            { l.log(fmt.Sprint(args...)) }
func (l *recLogger) Debugw(msg string, _ ...any)  { l.log(msg) }
func (l *recLogger) Debugf(f string, args ...any) { l.log(fmt.Sprintf(f, args...)) }
func (l *recLogger) Info(args ...any)             { l.log(fmt.Sprint(args...)) }
func (l *recLogger) Infow(msg string, _ ...any)   { l.log(msg) }
func (l *recLogger) Infof(f string, args ...any)  { l.log(fmt.Sprintf(f, args...)) }
func (l *recLogger) Warn(args ...any)             { l.log(fmt.Sprint(args...)) }
func (l *recLogger) Warnw(msg string, _ ...any)   { l.log(msg) }
func (l *recLogger) Warnf(f string, args ...any)  { l.log(fmt.Sprintf(f, args...)) }
func (l *recLogger) Error(args ...any)            { l.log(fmt.Sprint(args...)) }
func (l *recLogger) Errorw(msg string, _ ...any)  { l.log(msg) }
func (l *recLogger) Errorf(f string, args ...any) { l.log(fmt.Sprintf(f, args...)) }
func (l *recLogger) Panic(args ...any)            { l.log(fmt.Sprint(args...)) }
func (l *recLogger) Panicw(msg string, _ ...any)  { l.log(msg) }
func (l *recLogger) Panicf(f string, args ...any) { l.log(fmt.Sprintf(f, args...)) }
func (l *recLogger) Fatal(args ...any)            { l.log(fmt.Sprint(args...)) }
func (l *recLogger) Fatalw(msg string, _ ...any)  { l.log(msg) }
func (l *recLogger) Fatalf(f string, args ...any) { l.log(fmt.Sprintf(f, args...)) }

func (l *recLogger) Named(name string) logging.Logger {
	return &recLogger{sink: l.sink, name: name, fields: l.fields}
}

func (l *recLogger) With(field string, value any) logging.Logger {
	fields := make(map[string]any, len(l.fields)+1)
	for k, v := range l.fields {
		fields[k] = v
	}
	fields[field] = value
	return &recLogger{sink: l.sink, name: l.name, fields: fields}
}

// echoStreamHandler replies to each message with "<prefix><ctx value>:<msg>".
func echoStreamHandler(_ any, stream grpc.ServerStream) error {
	for {
		in := &wrapperspb.StringValue{}
		err := stream.RecvMsg(in)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		injected, _ := stream.Context().Value(testCtxKey("injected")).(string)
		order, _ := stream.Context().Value(testCtxKey("order")).(string)
		logging.Track(stream.Context(), "test.tracked", in.GetValue())
		if err := stream.SendMsg(wrapperspb.String(injected + "|" + order + "|" + in.GetValue())); err != nil {
			return err
		}
	}
}

func streamServiceDescs() []*grpc.ServiceDesc {
	bidi := func(name string, h grpc.StreamHandler) grpc.StreamDesc {
		return grpc.StreamDesc{StreamName: name, Handler: h, ClientStreams: true, ServerStreams: true}
	}
	boom := func(_ any, _ grpc.ServerStream) error { panic("kaboom") }
	return []*grpc.ServiceDesc{
		{
			ServiceName: describedService,
			HandlerType: (*any)(nil),
			Streams:     []grpc.StreamDesc{bidi("Echo", echoStreamHandler), bidi("Boom", boom)},
		},
		{
			ServiceName: bareService,
			HandlerType: (*any)(nil),
			Streams:     []grpc.StreamDesc{bidi("Echo", echoStreamHandler)},
		},
	}
}

// serveGRPC serves the server's GRPC server on a loopback listener, which
// exercises the real interceptor chain built by the builder.
func serveGRPC(t *testing.T, s *Server) *grpc.ClientConn {
	t.Helper()
	var lc net.ListenConfig
	lis, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go func() { _ = s.grpcServer.Serve(lis) }()
	t.Cleanup(s.grpcServer.Stop)

	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	return conn
}

func echoOnce(ctx context.Context, conn *grpc.ClientConn, method, msg string) (string, error) {
	cs, err := conn.NewStream(ctx, &grpc.StreamDesc{ClientStreams: true, ServerStreams: true}, method)
	if err != nil {
		return "", err
	}
	if err := cs.SendMsg(wrapperspb.String(msg)); err != nil {
		return "", err
	}
	_ = cs.CloseSend()
	out := &wrapperspb.StringValue{}
	if err := cs.RecvMsg(out); err != nil {
		return "", err
	}
	return out.GetValue(), nil
}

func appendOrder(ctx context.Context, step string) context.Context {
	prev, _ := ctx.Value(testCtxKey("order")).(string)
	return context.WithValue(ctx, testCtxKey("order"), prev+step)
}

func orderStreamInterceptor(step string) grpc.StreamServerInterceptor {
	return func(srv any, ss grpc.ServerStream, _ *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		return handler(srv, &ctxStream{ServerStream: ss, ctx: appendOrder(ss.Context(), step)})
	}
}

type ctxStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s *ctxStream) Context() context.Context { return s.ctx }

func TestStreamInterceptorChain(t *testing.T) {
	logs := newRecLogger()
	ctx := logging.With(context.Background(), logs)

	var sawInjected string
	guard := func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		// Config injectors must have run before plugin interceptors.
		sawInjected, _ = ss.Context().Value(testCtxKey("injected")).(string)
		md, _ := metadata.FromIncomingContext(ss.Context())
		if len(md.Get("x-deny")) > 0 {
			return status.Error(codes.PermissionDenied, "denied by stream interceptor")
		}
		return handler(srv, &ctxStream{ServerStream: ss, ctx: appendOrder(ss.Context(), "A")})
	}

	opts := []ServerOption{
		WithContext(ctx),
		WithRequestConfig(func(ctx context.Context) context.Context {
			// serveGRPC bypasses Server.Start, which is what normally puts the
			// logger into every request context.
			ctx = logging.With(ctx, logs)
			return context.WithValue(ctx, testCtxKey("injected"), "from-injector")
		}),
		WithGRPCStreamInterceptor(guard),
		WithGRPCInterceptors(
			func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
				return handler(ctx, req)
			},
			orderStreamInterceptor("B"),
		),
		WithGRPCStreamInterceptor(orderStreamInterceptor("C")),
	}
	for _, desc := range streamServiceDescs() {
		opts = append(opts, WithGRPCService(desc, struct{}{}))
	}
	s := New(opts...)
	conn := serveGRPC(t, s)

	for _, service := range []string{describedService, bareService} {
		t.Run(service, func(t *testing.T) {
			method := "/" + service + "/Echo"

			t.Run("config is injected and interceptors run in registration order", func(t *testing.T) {
				got, err := echoOnce(t.Context(), conn, method, "hi")
				require.NoError(t, err)
				assert.Equal(t, "from-injector|ABC|hi", got)
				assert.Equal(t, "from-injector", sawInjected)
			})

			t.Run("a stream interceptor can reject before the handler runs", func(t *testing.T) {
				_, err := echoOnce(metadata.AppendToOutgoingContext(t.Context(), "x-deny", "1"), conn, method, "hi")
				assert.Equal(t, codes.PermissionDenied, status.Code(err))
			})

			t.Run("the call is logged with its own scope and tracked fields", func(t *testing.T) {
				logs.reset()
				_, err := echoOnce(t.Context(), conn, method, "track-me")
				require.NoError(t, err)
				require.Eventually(t, func() bool {
					return logs.any(func(e recEntry) bool {
						return e.name == method && e.fields["test.tracked"] == "track-me"
					})
				}, 2*time.Second, 10*time.Millisecond, "expected a log entry named %s carrying the tracked field", method)
			})

			t.Run("CSRF is enforced for browser-style non-GET stream requests", func(t *testing.T) {
				post := metadata.AppendToOutgoingContext(t.Context(), serverutil.MetadataHTTPPrefix+"method", "POST")
				_, err := echoOnce(post, conn, method, "hi")
				assert.Equal(t, codes.FailedPrecondition, status.Code(err), "got %v", err)

				get := metadata.AppendToOutgoingContext(t.Context(), serverutil.MetadataHTTPPrefix+"method", "GET")
				_, err = echoOnce(get, conn, method, "hi")
				assert.NoError(t, err)
			})
		})
	}

	t.Run("a panic in a stream handler is recovered, logged, and the server keeps serving", func(t *testing.T) {
		logs.reset()
		_, err := echoOnce(t.Context(), conn, "/"+describedService+"/Boom", "hi")
		require.Error(t, err)
		assert.NotEqual(t, codes.OK, status.Code(err))

		require.Eventually(t, func() bool {
			return logs.any(func(e recEntry) bool { return e.fields["error.panic"] == true })
		}, 2*time.Second, 10*time.Millisecond, "expected the panic to be tracked in the call log")

		got, err := echoOnce(t.Context(), conn, "/"+describedService+"/Echo", "again")
		require.NoError(t, err)
		assert.Equal(t, "from-injector|ABC|again", got)
	})
}

// fakeServerStream is a ServerStream with a settable context, for testing
// interceptors without a transport.
type fakeServerStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (f *fakeServerStream) Context() context.Context { return f.ctx }

// The unary and stream CSRF interceptors share enforceCSRF. Every case runs
// against both so they cannot drift (and so that a bad merge of enforceCSRF
// with another change to "auto" mode is caught).
func TestCSRFInterceptors_UnaryAndStream(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	streamInterceptor := csrfStreamInterceptor(key)
	unaryInterceptor := csrfInterceptor(key)
	token := generateCSRFToken(key)

	withMD := func(kv ...string) context.Context {
		return metadata.NewIncomingContext(logging.With(t.Context(), logging.NewDevLogger()), metadata.Pairs(kv...))
	}
	method := serverutil.MetadataHTTPPrefix + "method"
	xhr := serverutil.MetadataHeaderPrefix + csrfHeader
	cookie := "grpcgateway-cookie"

	tests := []struct {
		name    string
		rpc     string
		ctx     context.Context
		wantErr bool
	}{
		{"auto: direct gRPC client (no HTTP method) is not checked", "Auto", withMD(), false},
		{"auto: GET is not checked (SSE streams are always GET)", "Auto", withMD(method, "GET"), false},
		{"auto: POST without a token is rejected", "Auto", withMD(method, "POST"), true},
		{"auto: POST with the XHR header passes", "Auto", withMD(method, "POST", xhr, "1"), false},
		{"auto: POST with double-submit token passes", "Auto", withMD(method, "POST", csrfParam, token, cookie, csrfCookie+"="+token), false},
		{"auto: POST with mismatched double-submit token is rejected", "Auto", withMD(method, "POST", csrfParam, token, cookie, csrfCookie+"=other"), true},
		{"on: direct gRPC client is checked", "On", withMD(), true},
		{"on: GET is checked", "On", withMD(method, "GET"), true},
		{"on: GET with double-submit token passes (usable from EventSource)", "On", withMD(method, "GET", csrfParam, token, cookie, csrfCookie+"="+token), false},
		{"off: POST is not checked", "Off", withMD(method, "POST"), false},
		{"no descriptor: behaves as auto, POST rejected", "/" + bareService + "/Echo", withMD(method, "POST"), true},
		{"no descriptor: behaves as auto, GET allowed", "/" + bareService + "/Echo", withMD(method, "GET"), false},
		{"no descriptor: behaves as auto, direct gRPC client is not checked", "/" + bareService + "/Echo", withMD(), false},

		// "auto" skips verification only when the HTTP method metadata is absent
		// or is exactly one of GET, HEAD, OPTIONS. Anything else is enforced.
		{"auto: HEAD is not checked", "Auto", withMD(method, "HEAD"), false},
		{"auto: OPTIONS is not checked", "Auto", withMD(method, "OPTIONS"), false},
		{"auto: duplicated method POST+GET is enforced", "Auto", withMD(method, "POST", method, "GET"), true},
		{"auto: duplicated method GET+POST is enforced", "Auto", withMD(method, "GET", method, "POST"), true},
		{"auto: duplicated method GET+GET is enforced", "Auto", withMD(method, "GET", method, "GET"), true},
		{"auto: empty method value is enforced", "Auto", withMD(method, ""), true},
		{"auto: unknown method value is enforced", "Auto", withMD(method, "FROB"), true},
		{"auto: lower-case method value is enforced", "Auto", withMD(method, "get"), true},
		{"auto: padded method value is enforced", "Auto", withMD(method, " GET"), true},
		{"auto: duplicated method with the XHR header passes", "Auto", withMD(method, "POST", method, "GET", xhr, "1"), false},
		{"auto: empty method with double-submit token passes", "Auto", withMD(method, "", csrfParam, token, cookie, csrfCookie+"="+token), false},
		{"no descriptor: duplicated method is enforced", "/" + bareService + "/Echo", withMD(method, "POST", method, "GET"), true},
		{"no descriptor: empty method is enforced", "/" + bareService + "/Echo", withMD(method, ""), true},
		{"no descriptor: unknown method is enforced", "/" + bareService + "/Echo", withMD(method, "FROB"), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			full := tt.rpc
			if !strings.HasPrefix(full, "/") {
				full = "/" + describedService + "/" + tt.rpc
			}
			check := func(t *testing.T, called bool, err error) {
				t.Helper()
				if tt.wantErr {
					require.Error(t, err)
					assert.Equal(t, codes.FailedPrecondition, status.Code(err))
					assert.False(t, called, "handler must not run")
				} else {
					require.NoError(t, err)
					assert.True(t, called)
				}
			}
			t.Run("stream", func(t *testing.T) {
				called := false
				err := streamInterceptor(nil, &fakeServerStream{ctx: tt.ctx}, &grpc.StreamServerInfo{FullMethod: full},
					func(any, grpc.ServerStream) error {
						called = true
						return nil
					})
				check(t, called, err)
			})
			t.Run("unary", func(t *testing.T) {
				// The option lookup is by method name, so the same (streaming)
				// test methods serve for the unary interceptor. A method without a
				// descriptor used to panic here.
				called := false
				var err error
				require.NotPanics(t, func() {
					_, err = unaryInterceptor(tt.ctx, nil, &grpc.UnaryServerInfo{FullMethod: full},
						func(context.Context, any) (any, error) {
							called = true
							return struct{}{}, nil
						})
				})
				check(t, called, err)
			})
		})
	}
}

func TestWithGRPCInterceptorsRequiresBoth(t *testing.T) {
	unary := func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		return handler(ctx, req)
	}
	assert.Panics(t, func() { WithGRPCInterceptors(unary, nil) })
	assert.Panics(t, func() { WithGRPCInterceptors(nil, StreamPassthrough) })
	assert.Panics(t, func() { WithGRPCStreamInterceptor(nil) })
	assert.NotPanics(t, func() { WithGRPCInterceptors(unary, StreamPassthrough) })
}

func TestWarnOnUnprotectedStreams(t *testing.T) {
	unary := func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		return handler(ctx, req)
	}
	build := func(opts ...ServerOption) *recLogger {
		logs := newRecLogger()
		ctx := logging.With(context.Background(), logs)
		s := New(append([]ServerOption{WithContext(ctx)}, opts...)...)
		logs.reset()
		s.warnOnUnprotectedStreams()
		return logs
	}
	warned := func(logs *recLogger) bool {
		return logs.any(func(e recEntry) bool {
			return strings.Contains(e.msg, "do not run for the streaming method") &&
				strings.Contains(e.msg, "/"+bareService+"/Echo")
		})
	}
	streams := WithGRPCService(streamServiceDescs()[1], struct{}{})

	assert.True(t, warned(build(WithGRPCInterceptor(unary), streams)),
		"unary-only interceptor plus streaming methods must warn")
	assert.False(t, warned(build(WithGRPCInterceptor(unary))), "no streaming methods, nothing to warn about")
	assert.False(t, warned(build(WithGRPCInterceptors(unary, StreamPassthrough), streams)),
		"paired interceptors must not warn")
	assert.False(t, warned(build(streams)))

	t.Run("the warning names each interceptor, its plugin, and the streaming methods", func(t *testing.T) {
		logs := build(
			WithGRPCInterceptor(namedTestUnaryInterceptor),
			WithPlugin(&unaryOnlyPlugin{}),
			WithGRPCInterceptors(unary, StreamPassthrough),
			WithGRPCService(streamServiceDescs()[0], struct{}{}),
			streams,
		)
		var msg string
		logs.any(func(e recEntry) bool {
			if strings.Contains(e.msg, "do not run for the streaming method") {
				msg = e.msg
			}
			return false
		})
		require.NotEmpty(t, msg)
		assert.Contains(t, msg, "2 unary interceptor(s)")
		assert.Contains(t, msg, "prefab.namedTestUnaryInterceptor")
		assert.Contains(t, msg, `plugin "unary-only-test": github.com/dpup/prefab.(*unaryOnlyPlugin).intercept`)
		assert.NotContains(t, msg, "-fm")
		for _, m := range []string{"/" + describedService + "/Echo", "/" + describedService + "/Boom", "/" + bareService + "/Echo"} {
			assert.Contains(t, msg, m)
		}
	})
}

func namedTestUnaryInterceptor(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
	return handler(ctx, req)
}

type unaryOnlyPlugin struct{}

func (p *unaryOnlyPlugin) Name() string { return "unary-only-test" }

func (p *unaryOnlyPlugin) ServerOptions() []ServerOption {
	return []ServerOption{WithGRPCInterceptor(p.intercept)}
}

func (p *unaryOnlyPlugin) intercept(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
	return handler(ctx, req)
}

func TestSSEErrorResponse(t *testing.T) {
	tests := []struct {
		name       string
		err        error
		wantStatus int
		wantText   string
	}{
		{"permission denied keeps its user-presentable message", status.Error(codes.PermissionDenied, "Access denied: no roles assigned"), http.StatusForbidden, "Access denied: no roles assigned"},
		{"unauthenticated", status.Error(codes.Unauthenticated, "login required"), http.StatusUnauthorized, "login required"},
		{"prefab error uses the user-presentable message, not the internal one",
			errors.NewC("sql: no rows for tenant 42", codes.NotFound).WithUserPresentableMessage("Document not found"),
			http.StatusNotFound, "Document not found"},
		{"internal errors are replaced", status.Error(codes.Internal, "panic: nil pointer at db.go:42"), http.StatusInternalServerError, "Internal Server Error"},
		{"unknown errors are replaced", status.Error(codes.Unknown, "pq: password authentication failed"), http.StatusInternalServerError, "Internal Server Error"},
		{"transport errors are replaced", status.Error(codes.Unavailable, "connection error: dial tcp 10.0.0.7:8000: refused"), http.StatusServiceUnavailable, "Service Unavailable"},
		{"plain Go errors are replaced", io.ErrUnexpectedEOF, http.StatusInternalServerError, "Internal Server Error"},
		{"newlines cannot inject SSE fields", status.Error(codes.InvalidArgument, "bad\n\ndata: {\"forged\":true}\r\nevent: x"), http.StatusBadRequest, `bad data: {"forged":true} event: x`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, text := sseErrorResponse(tt.err)
			assert.Equal(t, tt.wantStatus, code)
			assert.Equal(t, tt.wantText, text)
			assert.NotContains(t, text, "\n")
		})
	}
}

// errAfterStream yields its messages and then fails.
type errAfterStream struct {
	mockClientStream
	err error
}

func (m *errAfterStream) Recv() (*wrapperspb.StringValue, error) {
	msg, err := m.mockClientStream.Recv()
	if errors.Is(err, io.EOF) {
		return nil, m.err
	}
	return msg, err
}

func TestStreamMessagesErrorHandling(t *testing.T) {
	ctx := logging.With(t.Context(), logging.NewDevLogger())
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/events", nil)
	leaky := status.Error(codes.Internal, "secret: db password is hunter2")

	t.Run("error before the first event is an HTTP error, not an event stream", func(t *testing.T) {
		rec := httptest.NewRecorder()
		stream := &errAfterStream{err: status.Error(codes.PermissionDenied, "Access denied: no roles assigned")}
		streamMessages[*wrapperspb.StringValue](ctx, stream, req, rec, rec)
		assert.Equal(t, http.StatusForbidden, rec.Code)
		assert.NotEqual(t, "text/event-stream", rec.Header().Get("Content-Type"))
		assert.Contains(t, rec.Body.String(), "Access denied")
		assert.NotContains(t, rec.Body.String(), "data:")
	})

	t.Run("internal error before the first event does not leak", func(t *testing.T) {
		rec := httptest.NewRecorder()
		streamMessages[*wrapperspb.StringValue](ctx, &errAfterStream{err: leaky}, req, rec, rec)
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.NotContains(t, rec.Body.String(), "hunter2")
	})

	t.Run("error after events is a sanitized SSE comment", func(t *testing.T) {
		rec := httptest.NewRecorder()
		stream := &errAfterStream{
			mockClientStream: mockClientStream{messages: []*wrapperspb.StringValue{wrapperspb.String("one")}},
			err:              leaky,
		}
		streamMessages[*wrapperspb.StringValue](ctx, stream, req, rec, rec)
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "text/event-stream", rec.Header().Get("Content-Type"))
		body := rec.Body.String()
		assert.Contains(t, body, `data: "one"`)
		assert.Contains(t, body, ": error: Internal Server Error\n\n")
		assert.NotContains(t, body, "hunter2")
	})

	t.Run("an empty stream is an empty event stream", func(t *testing.T) {
		rec := httptest.NewRecorder()
		streamMessages[*wrapperspb.StringValue](ctx, &mockClientStream{}, req, rec, rec)
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "text/event-stream", rec.Header().Get("Content-Type"))
		assert.Empty(t, rec.Body.String())
	})
}
