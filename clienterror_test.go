package prefab

import (
	"context"
	"encoding/json"
	stderrors "errors"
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
	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/emptypb"
)

// Stands in for a driver error whose text must never reach a client.
const leakText = `pq: duplicate key value violates unique constraint "users_pkey" (table "prefab_users")`

var errLeakDriver = stderrors.New(leakText)

var errLeakSentinel = errors.NewC("record not found", codes.NotFound)

type errorCase struct {
	name     string
	make     func() error // nil means panic
	wantCode codes.Code   // ignored for the panic case
	wantMsg  string
}

// errorCases are returned by a gRPC handler, a streaming gRPC handler and a
// JSON handler of a real server. Every one of them carries leakText somewhere
// that used to be sent to clients.
var errorCases = []errorCase{
	{"wrapped-internal", func() error {
		return errors.WrapPrefix(errLeakDriver, "storage error", 0).WithCode(codes.Internal)
	}, codes.Internal, "internal error"},
	{"wrapped-unknown", func() error { return errors.Wrap(errLeakDriver, 0) }, codes.Unknown, "internal error"},
	{"authored-internal", func() error { return errors.NewC(leakText, codes.Internal) }, codes.Internal, "internal error"},
	{"codef-internal", func() error {
		return errors.Codef(codes.Internal, "google: token exchange failed: %s", errLeakDriver)
	}, codes.Internal, "internal error"},
	{"wrapped-notfound", func() error { return errors.Wrap(errLeakDriver, 0).WithCode(codes.NotFound) }, codes.NotFound, "not found"},
	{"prefixed-notfound", func() error {
		return errors.WrapPrefix(errLeakDriver, "users_pkey lookup", 0).WithCode(codes.NotFound)
	}, codes.NotFound, "not found"},
	{"recoded-then-prefixed", func() error {
		return errors.WrapPrefix(errors.Wrap(errLeakDriver, 0).WithCode(codes.NotFound), "user lookup", 0)
	}, codes.NotFound, "user lookup"},
	// The shape of plugins/auth's identity validator path: an application
	// error with no code is decorated and given a client-facing code.
	{"recode-inner", func() error {
		inner := errors.Errorf("user lookup failed: %v", errLeakDriver)
		return errors.Wrap(inner, 0).Append("target identity validation failed").WithCode(codes.InvalidArgument)
	}, codes.InvalidArgument, "invalid argument"},
	{"recode-inner-internal", func() error {
		return errors.WithCode(errors.NewC("pool exhausted: "+leakText, codes.Internal), codes.FailedPrecondition)
	}, codes.FailedPrecondition, "failed precondition"},
	{"newc-inner", func() error {
		return errors.NewC(errors.New("pool exhausted: "+leakText), codes.NotFound)
	}, codes.NotFound, "not found"},
	{"ctx-deadline", func() error { return context.DeadlineExceeded }, codes.DeadlineExceeded, "deadline exceeded"},
	{"ctx-canceled", func() error { return context.Canceled }, codes.Canceled, "request canceled"},
	{"ctx-deadline-wrapped", func() error {
		return fmt.Errorf("query %s: %w", leakText, context.DeadlineExceeded)
	}, codes.DeadlineExceeded, "deadline exceeded"},
	{"ctx-canceled-wrapped", func() error {
		return fmt.Errorf("query %s: %w", leakText, context.Canceled)
	}, codes.Canceled, "request canceled"},
	{"typed-nil", func() error {
		var e *errors.Error
		return e
	}, codes.Unknown, "internal error"},
	{"http-200", func() error {
		return errors.Wrap(errLeakDriver, 0).WithCode(codes.NotFound).WithHTTPStatusCode(http.StatusOK)
	}, codes.NotFound, "not found"},
	{"http-302", func() error {
		return errors.Wrap(errLeakDriver, 0).WithHTTPStatusCode(http.StatusFound)
	}, codes.Unknown, "internal error"},
	{"status-client-debug-details", func() error {
		st, _ := status.New(codes.PermissionDenied, "denied").WithDetails(&errdetails.DebugInfo{Detail: leakText, StackEntries: []string{"clienterror_test.go:1"}})
		return st.Err()
	}, codes.PermissionDenied, "denied"},
	{"prefab-debug-details", func() error {
		return errors.NewC("denied", codes.PermissionDenied).WithDetails(&errdetails.DebugInfo{Detail: leakText})
	}, codes.PermissionDenied, "denied"},
	{"presentable-unavailable", func() error {
		return errors.Wrap(errLeakDriver, 0).WithCode(codes.Unavailable).WithUserPresentableMessage("Back in 5 minutes")
	}, codes.Unavailable, "Back in 5 minutes"},
	{"newc-cause", func() error { return errors.NewC(errLeakDriver, codes.AlreadyExists) }, codes.AlreadyExists, "already exists"},
	{"codef-w", func() error { return errors.Codef(codes.NotFound, "no user: %w", errLeakDriver) }, codes.NotFound, "not found"},
	{"appended", func() error { return errors.Mark(errLeakSentinel, 0).Append(leakText) }, codes.NotFound, "record not found"},
	{"authored", func() error { return errors.NewC("upload: too many files", codes.InvalidArgument) }, codes.InvalidArgument, "upload: too many files"},
	{"codef-authored", func() error { return errors.Codef(codes.PermissionDenied, "no access to %q", "doc-1") }, codes.PermissionDenied, `no access to "doc-1"`},
	{"presentable", func() error {
		return errors.Wrap(errLeakDriver, 0).WithCode(codes.Internal).WithUserPresentableMessage("Please try again later")
	}, codes.Internal, "Please try again later"},
	{"plain", func() error { return errLeakDriver }, codes.Unknown, "internal error"},
	{"fmt-wrapped-prefab", func() error {
		return fmt.Errorf("ctx %s: %w", leakText, errors.NewC("bad id", codes.InvalidArgument))
	}, codes.InvalidArgument, "bad id"},
	{"status-client", func() error { return status.Error(codes.NotFound, "no such widget") }, codes.NotFound, "no such widget"},
	{"status-server", func() error { return status.Error(codes.Internal, leakText) }, codes.Internal, "internal error"},
	{"status-wrapped", func() error {
		return fmt.Errorf("%s: %w", leakText, status.Error(codes.NotFound, "no such widget"))
	}, codes.NotFound, "no such widget"},
	{"status-debug-details", func() error {
		st, _ := status.New(codes.Unavailable, leakText).WithDetails(&errdetails.DebugInfo{Detail: leakText})
		return st.Err()
	}, codes.Unavailable, "service unavailable"},
	{"ok-code", func() error { return errors.Codef(codes.OK, "boom: %s", leakText) }, codes.Unknown, "internal error"},
	{"log-fields", func() error {
		return errors.Wrap(errLeakDriver, 0).WithCode(codes.Aborted).WithLogField("dsn", leakText)
	}, codes.Aborted, "aborted"},
	// Recovered by the logging interceptors, which report logging.PanicMessage.
	{"panic", nil, codes.Internal, logging.PanicMessage},
}

func (c errorCase) run() error {
	if c.make == nil {
		panic(leakText)
	}
	return c.make()
}

// fullTextIsLogged reports whether the case's error carries the internal text
// in its message, which must then appear in the server log exactly once.
// (Text in details is not logged.)
func (c errorCase) fullTextIsLogged() bool {
	return c.make == nil || strings.Contains(c.make().Error(), "users_pkey")
}

func errorCaseByName(name string) (errorCase, bool) {
	for _, c := range errorCases {
		if c.name == name {
			return c, true
		}
	}
	return errorCase{}, false
}

// recordingLogger captures log entries so that tests can check that errors
// are logged in full, exactly once.
type recordingLogger struct {
	sink   *logSink
	fields string
}

type logSink struct {
	mu      sync.Mutex
	entries []string
}

func newRecordingLogger() *recordingLogger { return &recordingLogger{sink: &logSink{}} }

func (l *recordingLogger) record(level string, parts ...any) {
	l.sink.mu.Lock()
	defer l.sink.mu.Unlock()
	l.sink.entries = append(l.sink.entries, level+" "+fmt.Sprint(parts...)+" "+l.fields)
}

// containing returns the entries that contain all of the given strings.
func (l *recordingLogger) containing(subs ...string) []string {
	l.sink.mu.Lock()
	defer l.sink.mu.Unlock()
	var out []string
entries:
	for _, e := range l.sink.entries {
		for _, s := range subs {
			if !strings.Contains(e, s) {
				continue entries
			}
		}
		out = append(out, e)
	}
	return out
}

func (l *recordingLogger) reset() {
	l.sink.mu.Lock()
	defer l.sink.mu.Unlock()
	l.sink.entries = nil
}

func (l *recordingLogger) Debug(a ...any)             { l.record("DEBUG", a...) }
func (l *recordingLogger) Debugw(m string, kv ...any) { l.record("DEBUG", m, kv) }
func (l *recordingLogger) Debugf(m string, a ...any)  { l.record("DEBUG", fmt.Sprintf(m, a...)) }
func (l *recordingLogger) Info(a ...any)              { l.record("INFO", a...) }
func (l *recordingLogger) Infow(m string, kv ...any)  { l.record("INFO", m, kv) }
func (l *recordingLogger) Infof(m string, a ...any)   { l.record("INFO", fmt.Sprintf(m, a...)) }
func (l *recordingLogger) Warn(a ...any)              { l.record("WARN", a...) }
func (l *recordingLogger) Warnw(m string, kv ...any)  { l.record("WARN", m, kv) }
func (l *recordingLogger) Warnf(m string, a ...any)   { l.record("WARN", fmt.Sprintf(m, a...)) }
func (l *recordingLogger) Error(a ...any)             { l.record("ERROR", a...) }
func (l *recordingLogger) Errorw(m string, kv ...any) { l.record("ERROR", m, kv) }
func (l *recordingLogger) Errorf(m string, a ...any)  { l.record("ERROR", fmt.Sprintf(m, a...)) }
func (l *recordingLogger) Panic(a ...any)             { l.record("PANIC", a...) }
func (l *recordingLogger) Panicw(m string, kv ...any) { l.record("PANIC", m, kv) }
func (l *recordingLogger) Panicf(m string, a ...any)  { l.record("PANIC", fmt.Sprintf(m, a...)) }
func (l *recordingLogger) Fatal(a ...any)             { l.record("FATAL", a...) }
func (l *recordingLogger) Fatalw(m string, kv ...any) { l.record("FATAL", m, kv) }
func (l *recordingLogger) Fatalf(m string, a ...any)  { l.record("FATAL", fmt.Sprintf(m, a...)) }
func (l *recordingLogger) Named(string) logging.Logger {
	return &recordingLogger{sink: l.sink, fields: l.fields}
}
func (l *recordingLogger) With(field string, value any) logging.Logger {
	return &recordingLogger{sink: l.sink, fields: l.fields + fmt.Sprintf(" %s=%v", field, value)}
}

// A hand-written streaming service, so that streaming calls are covered
// without generating code.
type errorStreamServer interface {
	fail(name string) error
}

type errorStreamImpl struct{}

func (errorStreamImpl) fail(name string) error {
	c, ok := errorCaseByName(name)
	if !ok {
		return status.Error(codes.InvalidArgument, "unknown case")
	}
	return c.run()
}

var errorStreamDesc = grpc.ServiceDesc{
	ServiceName: "prefabtest.ErrorStream",
	HandlerType: (*errorStreamServer)(nil),
	Streams: []grpc.StreamDesc{{
		StreamName:    "Fail",
		ServerStreams: true,
		Handler: func(srv any, stream grpc.ServerStream) error {
			md, _ := metadata.FromIncomingContext(stream.Context())
			name := strings.Join(md.Get("x-error-case"), "")
			return srv.(errorStreamServer).fail(name)
		},
	}},
}

type errorTestServer struct {
	baseURL string
	conn    *grpc.ClientConn
	logs    *recordingLogger
}

// startErrorTestServer runs a real server whose MetaService calls fail with
// the error case named by the x-error-case header, and which has a JSON
// handler and a streaming method that do the same.
func startErrorTestServer(t *testing.T, opts ...ServerOption) *errorTestServer {
	t.Helper()

	var lc net.ListenConfig
	l, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := l.Addr().(*net.TCPAddr).Port
	require.NoError(t, l.Close())

	logs := newRecordingLogger()
	opts = append([]ServerOption{
		WithHost("127.0.0.1"),
		WithPort(port),
		WithLogger(logs),
		// The gateway no longer forwards arbitrary Grpc-Metadata-* headers.
		WithIncomingHeaders("Grpc-Metadata-X-Error-Case"),
		WithGRPCGateway(registerTestGatewayHandlers),
		WithGRPCInterceptor(func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
			md, _ := metadata.FromIncomingContext(ctx)
			if c, ok := errorCaseByName(strings.Join(md.Get("x-error-case"), "")); ok {
				return nil, c.run()
			}
			return handler(ctx, req)
		}),
		WithGRPCService(&errorStreamDesc, errorStreamImpl{}),
		WithJSONHandler("/errjson", func(r *http.Request) (any, error) {
			c, ok := errorCaseByName(r.URL.Query().Get("case"))
			if !ok {
				return map[string]string{"ok": "true"}, nil
			}
			if c.make == nil {
				// Panics in HTTP handlers are handled by net/http.
				return nil, status.Error(codes.InvalidArgument, "panic is not covered for JSON handlers")
			}
			return nil, c.run()
		}),
	}, opts...)

	s := New(opts...)
	go func() { _ = s.Start() }()
	t.Cleanup(func() { _ = s.Shutdown() })

	addr := fmt.Sprintf("127.0.0.1:%d", port)
	require.Eventually(t, func() bool {
		var d net.Dialer
		c, derr := d.DialContext(t.Context(), "tcp", addr)
		if derr != nil {
			return false
		}
		_ = c.Close()
		return true
	}, 5*time.Second, 10*time.Millisecond)

	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	return &errorTestServer{baseURL: "http://" + addr, conn: conn, logs: logs}
}

// registerTestGatewayHandlers adds two hand-written gateway routes, written
// the way protoc-gen-grpc-gateway writes them:
//
//   - GET /api/errstream calls the server-streaming ErrorStream.Fail method. As
//     in generated code, an error that arrives before the first message is
//     reported without the response trailers.
//   - GET /api/dead-backend calls a backend that refuses connections, which is
//     how a status that never went through the interceptors reaches the
//     gateway's error handler. GET /api/dead-stream does the same with a
//     streaming call.
func registerTestGatewayHandlers(_ context.Context, mux *runtime.ServeMux, endpoint string, opts []grpc.DialOption) error {
	conn, err := grpc.NewClient(endpoint, opts...)
	if err != nil {
		return err
	}
	// Reserve a port and close it again, so that nothing is listening on it.
	var lc net.ListenConfig
	l, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	deadAddr := l.Addr().String()
	if err := l.Close(); err != nil {
		return err
	}
	dead, err := grpc.NewClient(deadAddr, opts...)
	if err != nil {
		return err
	}
	marshaler := &runtime.JSONPb{}

	streamVia := func(conn *grpc.ClientConn) runtime.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request, _ map[string]string) {
			ctx, err := runtime.AnnotateContext(r.Context(), mux, r, "/prefabtest.ErrorStream/Fail")
			if err != nil {
				runtime.HTTPError(r.Context(), mux, marshaler, w, r, err)
				return
			}
			var md runtime.ServerMetadata
			fail := func(err error) {
				runtime.HTTPError(runtime.NewServerMetadataContext(ctx, md), mux, marshaler, w, r, err)
			}
			stream, err := conn.NewStream(ctx, &grpc.StreamDesc{ServerStreams: true}, "/prefabtest.ErrorStream/Fail")
			if err != nil {
				fail(err)
				return
			}
			if err := stream.SendMsg(&emptypb.Empty{}); err != nil {
				fail(err)
				return
			}
			if err := stream.CloseSend(); err != nil {
				fail(err)
				return
			}
			header, err := stream.Header()
			if err != nil {
				fail(err)
				return
			}
			md.HeaderMD = header
			runtime.ForwardResponseStream(runtime.NewServerMetadataContext(ctx, md), mux, marshaler, w, r, func() (proto.Message, error) {
				m := &emptypb.Empty{}
				err := stream.RecvMsg(m)
				return m, err
			})
		}
	}
	if err := mux.HandlePath(http.MethodGet, "/api/errstream", streamVia(conn)); err != nil {
		return err
	}
	if err := mux.HandlePath(http.MethodGet, "/api/dead-stream", streamVia(dead)); err != nil {
		return err
	}

	return mux.HandlePath(http.MethodGet, "/api/dead-backend", func(w http.ResponseWriter, r *http.Request, _ map[string]string) {
		ctx, err := runtime.AnnotateContext(r.Context(), mux, r, "/prefab.MetaService/ClientConfig")
		if err != nil {
			runtime.HTTPError(r.Context(), mux, marshaler, w, r, err)
			return
		}
		var md runtime.ServerMetadata
		err = dead.Invoke(ctx, "/prefab.MetaService/ClientConfig", &ClientConfigRequest{}, &ClientConfigResponse{},
			grpc.Header(&md.HeaderMD), grpc.Trailer(&md.TrailerMD))
		if err == nil {
			err = stderrors.New("expected the dead backend to refuse the connection")
		}
		runtime.HTTPError(runtime.NewServerMetadataContext(ctx, md), mux, marshaler, w, r, err)
	})
}

type errorResponse struct {
	httpStatus int
	header     http.Header
	raw        string
	Code       int32             `json:"code"`
	CodeName   string            `json:"codeName"`
	Message    string            `json:"message"`
	Details    []json.RawMessage `json:"details"`

	// The gateway reports the error of a streaming method as a chunk of the
	// response stream: {"error": {"code": ..., "message": ...}}.
	StreamError *struct {
		Code    int32             `json:"code"`
		Message string            `json:"message"`
		Details []json.RawMessage `json:"details"`
	} `json:"error"`
}

func (s *errorTestServer) get(t *testing.T, path, errorCase string, headers ...string) errorResponse {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, s.baseURL+path, nil)
	require.NoError(t, err)
	if errorCase != "" {
		req.Header.Set("Grpc-Metadata-X-Error-Case", errorCase)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	out := errorResponse{httpStatus: resp.StatusCode, header: resp.Header, raw: string(body)}
	require.NoError(t, json.Unmarshal(body, &out), "body: %s", body)
	if out.StreamError != nil {
		out.Code, out.Message, out.Details = out.StreamError.Code, out.StreamError.Message, out.StreamError.Details
	}
	return out
}

func (s *errorTestServer) unary(t *testing.T, errorCase string) error {
	t.Helper()
	ctx := metadata.AppendToOutgoingContext(t.Context(), "x-error-case", errorCase)
	_, err := NewMetaServiceClient(s.conn).ClientConfig(ctx, &ClientConfigRequest{})
	return err
}

func (s *errorTestServer) stream(t *testing.T, errorCase string) error {
	t.Helper()
	ctx := metadata.AppendToOutgoingContext(t.Context(), "x-error-case", errorCase)
	stream, err := s.conn.NewStream(ctx, &grpc.StreamDesc{ServerStreams: true}, "/prefabtest.ErrorStream/Fail")
	require.NoError(t, err)
	require.NoError(t, stream.SendMsg(&emptypb.Empty{}))
	require.NoError(t, stream.CloseSend())
	return stream.RecvMsg(&emptypb.Empty{})
}

// assertNoLeak fails if any part of what a client received contains internal
// error text.
func assertNoLeak(t *testing.T, received ...any) {
	t.Helper()
	for _, r := range received {
		s := fmt.Sprintf("%+v", r)
		assert.NotContains(t, s, "pq:")
		assert.NotContains(t, s, "users_pkey")
		assert.NotContains(t, s, "clienterror_test.go", "stack traces must not be sent to clients")
	}
}

func isPanicCase(c errorCase) bool { return c.make == nil }

func TestErrorPresentation_gateway(t *testing.T) {
	s := startErrorTestServer(t)

	for _, c := range errorCases {
		t.Run(c.name, func(t *testing.T) {
			s.logs.reset()
			resp := s.get(t, "/api/meta/config", c.name)

			assert.Equal(t, c.wantMsg, resp.Message)
			assert.Equal(t, int32(c.wantCode), resp.Code)
			assert.Equal(t, runtime.HTTPStatusFromCode(c.wantCode), resp.httpStatus)
			assert.Empty(t, resp.Details)
			assertNoLeak(t, resp.raw, resp.header)
			assert.Empty(t, resp.header.Get("Grpc-Trailer-"+errorPresentedTrailer))
			assert.NotContains(t, strings.ToLower(fmt.Sprint(resp.header)), errorPresentedTrailer)

			// The detail that was withheld is in the server log, once.
			if c.fullTextIsLogged() {
				assert.Len(t, s.logs.containing("users_pkey"), 1, "full error should be logged exactly once")
			}
		})
	}
}

func TestErrorPresentation_jsonHandler(t *testing.T) {
	s := startErrorTestServer(t)

	for _, c := range errorCases {
		if isPanicCase(c) {
			continue
		}
		t.Run(c.name, func(t *testing.T) {
			s.logs.reset()
			resp := s.get(t, "/errjson?case="+c.name, "")

			assert.Equal(t, c.wantMsg, resp.Message)
			assert.Equal(t, int32(c.wantCode), resp.Code)
			assert.GreaterOrEqual(t, resp.httpStatus, 400, "an error is never a success or a redirect")
			assert.Less(t, resp.httpStatus, 600)
			assert.Empty(t, resp.Details)
			assert.Equal(t, "application/json", resp.header.Get("Content-Type"))
			assertNoLeak(t, resp.raw, resp.header)

			assert.Len(t, s.logs.containing("JSON handler error"), 1)
			if c.fullTextIsLogged() {
				assert.Len(t, s.logs.containing("users_pkey"), 1, "full error should be logged exactly once")
			}
		})
	}

	t.Run("status errors map to their HTTP status", func(t *testing.T) {
		assert.Equal(t, http.StatusNotFound, s.get(t, "/errjson?case=status-client", "").httpStatus)
		assert.Equal(t, http.StatusInternalServerError, s.get(t, "/errjson?case=ok-code", "").httpStatus)
	})
}

func TestErrorPresentation_nativeGRPC(t *testing.T) {
	s := startErrorTestServer(t)

	for _, c := range errorCases {
		t.Run("unary/"+c.name, func(t *testing.T) {
			s.logs.reset()
			err := s.unary(t, c.name)
			require.Error(t, err)

			st := status.Convert(err)
			assert.Equal(t, c.wantMsg, st.Message())
			assert.Equal(t, c.wantCode, st.Code())
			assert.Empty(t, st.Details())
			assertNoLeak(t, err.Error(), st.Proto())

			if c.fullTextIsLogged() {
				assert.Len(t, s.logs.containing("users_pkey"), 1, "full error should be logged exactly once")
			}
		})

		t.Run("stream/"+c.name, func(t *testing.T) {
			s.logs.reset()
			err := s.stream(t, c.name)
			require.Error(t, err)

			st := status.Convert(err)
			assert.Equal(t, c.wantMsg, st.Message())
			assert.Equal(t, c.wantCode, st.Code())
			assert.Empty(t, st.Details())
			assertNoLeak(t, err.Error(), st.Proto())

			if c.fullTextIsLogged() {
				assert.Len(t, s.logs.containing("users_pkey"), 1, "full error should be logged exactly once")
			}
		})
	}
}

// Details that a handler attaches deliberately still reach clients on every
// path.
func TestErrorPresentation_explicitDetails(t *testing.T) {
	withDetails := func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		md, _ := metadata.FromIncomingContext(ctx)
		if strings.Join(md.Get("x-error-case"), "") == "details" {
			return nil, errors.Wrap(errLeakDriver, 0).WithCode(codes.Internal).
				WithDetails(&errdetails.ErrorInfo{Reason: "QUOTA_CHECK"})
		}
		return handler(ctx, req)
	}
	s := startErrorTestServer(t, WithGRPCInterceptor(withDetails))

	resp := s.get(t, "/api/meta/config", "details")
	assert.Equal(t, "internal error", resp.Message)
	require.Len(t, resp.Details, 1)
	assert.Contains(t, string(resp.Details[0]), "QUOTA_CHECK")
	assertNoLeak(t, resp.raw)

	st := status.Convert(s.unary(t, "details"))
	require.Len(t, st.Details(), 1)
	assert.Equal(t, "QUOTA_CHECK", st.Details()[0].(*errdetails.ErrorInfo).GetReason())
}

func TestErrorPresentation_exposeErrorDetails(t *testing.T) {
	check := func(t *testing.T, s *errorTestServer) {
		t.Helper()
		assert.Len(t, s.logs.containing("WARN", "server.exposeErrorDetails"), 1, "startup warning")

		want := "storage error: " + leakText
		gw := s.get(t, "/api/meta/config", "wrapped-internal")
		assert.Equal(t, want, gw.Message)
		assert.Equal(t, int32(codes.Internal), gw.Code)

		js := s.get(t, "/errjson?case=wrapped-internal", "")
		assert.Equal(t, want, js.Message)
		assert.Equal(t, int32(codes.Internal), js.Code)

		st := status.Convert(s.unary(t, "wrapped-internal"))
		assert.Equal(t, want, st.Message())
		assert.Equal(t, codes.Internal, st.Code())

		st = status.Convert(s.stream(t, "wrapped-internal"))
		assert.Equal(t, want, st.Message())

		// DebugInfo details are only ever sent with the switch on.
		dbg := s.get(t, "/api/meta/config", "status-client-debug-details")
		require.Len(t, dbg.Details, 1)
		assert.Contains(t, string(dbg.Details[0]), "users_pkey")
		dbg = s.get(t, "/api/meta/config", "prefab-debug-details")
		require.Len(t, dbg.Details, 1)
		assert.Contains(t, string(dbg.Details[0]), "users_pkey")
		assert.Equal(t, "<nil>", s.get(t, "/api/meta/config", "typed-nil").Message)

		// Codes are unaffected by the switch.
		assert.Equal(t, int32(codes.Unknown), s.get(t, "/errjson?case=ok-code", "").Code)
		assert.Contains(t, s.get(t, "/api/meta/config", "plain").Message, "users_pkey")
		// An explicit message is replaced by the full text too.
		assert.Contains(t, s.get(t, "/api/meta/config", "presentable").Message, "users_pkey")
	}

	t.Run("option", func(t *testing.T) {
		check(t, startErrorTestServer(t, WithExposeErrorDetails(true)))
	})

	t.Run("config", func(t *testing.T) {
		LoadConfigDefaults(map[string]any{"server.exposeErrorDetails": true})
		defer LoadConfigDefaults(map[string]any{"server.exposeErrorDetails": false})
		check(t, startErrorTestServer(t))
	})

	t.Run("off by default", func(t *testing.T) {
		assert.False(t, Config.Bool("server.exposeErrorDetails"))
		s := startErrorTestServer(t)
		assert.Empty(t, s.logs.containing("server.exposeErrorDetails"))
		assertNoLeak(t, s.get(t, "/api/meta/config", "wrapped-internal").raw)
	})
}

// Errors that never reach the gRPC interceptors, because they are produced by
// the gateway or its connection to the gRPC server, are presented by the
// gateway error handler.
func TestGatewayErrorHandler_gatewayOriginatedErrors(t *testing.T) {
	const dialErr = `connection error: desc = "transport: Error while dialing: dial tcp 10.1.2.3:8000: connect: connection refused"`

	serve := func(t *testing.T, p errorPresenter, ctx context.Context, err error) (*httptest.ResponseRecorder, errorResponse) {
		t.Helper()
		mux := runtime.NewServeMux()
		rr := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/thing", nil)
		p.gatewayErrorHandler(ctx, mux, &runtime.JSONPb{}, rr, req, err)
		var out errorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &out), rr.Body.String())
		return rr, out
	}

	t.Run("transport error is generic and logged", func(t *testing.T) {
		logs := newRecordingLogger()
		ctx := logging.With(t.Context(), logs)
		rr, out := serve(t, errorPresenter{}, ctx, status.Error(codes.Unavailable, dialErr))
		assert.Equal(t, http.StatusServiceUnavailable, rr.Code)
		assert.Equal(t, "service unavailable", out.Message)
		assert.NotContains(t, rr.Body.String(), "10.1.2.3")
		assert.Len(t, logs.containing("10.1.2.3"), 1)
	})

	t.Run("without a logger", func(t *testing.T) {
		_, out := serve(t, errorPresenter{}, t.Context(), status.Error(codes.Unavailable, dialErr))
		assert.Equal(t, "service unavailable", out.Message)
	})

	t.Run("plain error", func(t *testing.T) {
		rr, out := serve(t, errorPresenter{}, t.Context(), stderrors.New(dialErr))
		assert.Equal(t, http.StatusInternalServerError, rr.Code)
		assert.Equal(t, "internal error", out.Message)
	})

	t.Run("client fault from the gateway passes through unlogged", func(t *testing.T) {
		logs := newRecordingLogger()
		ctx := logging.With(t.Context(), logs)
		rr, out := serve(t, errorPresenter{}, ctx, status.Error(codes.InvalidArgument, "invalid character 'x'"))
		assert.Equal(t, http.StatusBadRequest, rr.Code)
		assert.Equal(t, "invalid character 'x'", out.Message)
		assert.Empty(t, logs.containing(""))
	})

	t.Run("routing errors keep their HTTP status", func(t *testing.T) {
		rr, out := serve(t, errorPresenter{}, t.Context(), &runtime.HTTPStatusError{
			HTTPStatus: http.StatusMethodNotAllowed,
			Err:        status.Error(codes.Unimplemented, "Method Not Allowed"),
		})
		assert.Equal(t, http.StatusMethodNotAllowed, rr.Code)
		assert.Equal(t, "Method Not Allowed", out.Message)

		rr, out = serve(t, errorPresenter{}, t.Context(), &runtime.HTTPStatusError{
			HTTPStatus: http.StatusTeapot,
			Err:        status.Error(codes.Internal, dialErr),
		})
		assert.Equal(t, http.StatusTeapot, rr.Code)
		assert.Equal(t, "internal error", out.Message)
	})

	t.Run("prefab errors from in-process handlers", func(t *testing.T) {
		_, out := serve(t, errorPresenter{}, t.Context(),
			errors.Wrap(errLeakDriver, 0).WithCode(codes.Internal).WithUserPresentableMessage("Please try again later"))
		assert.Equal(t, "Please try again later", out.Message)

		rr, out := serve(t, errorPresenter{}, t.Context(),
			fmt.Errorf("%s: %w", leakText, errors.NewC("bad id", codes.InvalidArgument)))
		assert.Equal(t, "bad id", out.Message)
		assertNoLeak(t, rr.Body.String())

		rr, out = serve(t, errorPresenter{}, t.Context(), errors.Wrap(errLeakDriver, 0).WithCode(codes.NotFound))
		assert.Equal(t, "not found", out.Message)
		assertNoLeak(t, rr.Body.String())
	})

	t.Run("already presented statuses are trusted", func(t *testing.T) {
		md := runtime.ServerMetadata{TrailerMD: metadata.Pairs(errorPresentedTrailer, "1")}
		ctx := runtime.NewServerMetadataContext(t.Context(), md)
		rr, out := serve(t, errorPresenter{}, ctx, status.Error(codes.Internal, "Please try again later"))
		assert.Equal(t, "Please try again later", out.Message)
		assert.Empty(t, md.TrailerMD.Get(errorPresentedTrailer), "marker must not be forwarded")
		assert.NotContains(t, strings.ToLower(fmt.Sprint(rr.Header())), errorPresentedTrailer)
	})

	t.Run("expose details", func(t *testing.T) {
		_, out := serve(t, errorPresenter{exposeDetails: true}, t.Context(), status.Error(codes.Unavailable, dialErr))
		assert.Equal(t, dialErr, out.Message)
	})
}

func TestErrorPresentation_gatewayRoutingErrors(t *testing.T) {
	s := startErrorTestServer(t)

	resp := s.get(t, "/api/does/not/exist", "")
	assert.Equal(t, http.StatusNotFound, resp.httpStatus)
	assert.Equal(t, int32(codes.NotFound), resp.Code)
	assert.Equal(t, "NOT_FOUND", resp.CodeName)
}

// The gateway trusts a status only if the gRPC response carried the marker
// trailer. Here a status that never went through the interceptors (the backend
// refused the connection, so the message holds its address) reaches the
// gateway's error handler on a real server, while the client tries every way
// it has of supplying the marker itself.
func TestErrorPresentation_markerCannotBeForged(t *testing.T) {
	var checkPath func(t *testing.T, s *errorTestServer, path string, headers ...string)
	forged := []string{
		"Grpc-Metadata-" + errorPresentedTrailer, "1",
		"Grpc-Trailer-" + errorPresentedTrailer, "1",
		errorPresentedTrailer, "1",
		"Trailer", errorPresentedTrailer,
		"Te", "trailers",
	}

	check := func(t *testing.T, s *errorTestServer, headers ...string) {
		t.Helper()
		checkPath(t, s, "/api/dead-backend", headers...)
		checkPath(t, s, "/api/dead-stream", headers...)
	}
	checkPath = func(t *testing.T, s *errorTestServer, path string, headers ...string) {
		t.Helper()
		s.logs.reset()
		resp := s.get(t, path, "", headers...)

		assert.Equal(t, http.StatusServiceUnavailable, resp.httpStatus)
		assert.Equal(t, int32(codes.Unavailable), resp.Code)
		assert.Equal(t, "service unavailable", resp.Message, "the transport error must be presented, not passed through")
		for _, internal := range []string{"127.0.0.1", "dial", "connection refused", "transport"} {
			assert.NotContains(t, resp.raw, internal)
		}
		assert.NotContains(t, strings.ToLower(fmt.Sprint(resp.header)), errorPresentedTrailer)

		// Nothing else logs an error that originates in the gateway.
		logged := s.logs.containing("gRPC gateway error", "connection refused")
		require.Len(t, logged, 1)
		assert.Contains(t, logged[0], "error.client_message")
		assert.Contains(t, logged[0], "service unavailable")
	}

	t.Run("without the marker", func(t *testing.T) {
		check(t, startErrorTestServer(t))
	})

	t.Run("marker in request headers, which the gateway drops", func(t *testing.T) {
		check(t, startErrorTestServer(t), forged...)
	})

	t.Run("marker forwarded as request metadata", func(t *testing.T) {
		// Even when an application allow-lists the header, so that it reaches
		// the gRPC server as request metadata, it is not a response trailer.
		s := startErrorTestServer(t, WithIncomingHeaders("Grpc-Metadata-"+errorPresentedTrailer, errorPresentedTrailer))
		check(t, s, forged...)

		// The same request against a handler that fails: presented once, by
		// the interceptor, with the marker stripped from the response.
		s.logs.reset()
		resp := s.get(t, "/api/meta/config", "status-server", forged...)
		assert.Equal(t, "internal error", resp.Message)
		assertNoLeak(t, resp.raw, resp.header)
		assert.NotContains(t, strings.ToLower(fmt.Sprint(resp.header)), errorPresentedTrailer)
		assert.Empty(t, s.logs.containing("gRPC gateway error"))
	})

	t.Run("marker in the metadata of the request context", func(t *testing.T) {
		// Directly against the handler: incoming and outgoing request metadata
		// carry the marker, the response metadata does not.
		md := metadata.Pairs(errorPresentedTrailer, "1")
		ctx := metadata.NewIncomingContext(t.Context(), md)
		ctx = metadata.NewOutgoingContext(ctx, md)
		ctx = runtime.NewServerMetadataContext(ctx, runtime.ServerMetadata{HeaderMD: md.Copy()})

		rr := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/thing", nil)
		req.Header.Set("Grpc-Metadata-"+errorPresentedTrailer, "1")
		errorPresenter{}.gatewayErrorHandler(ctx, runtime.NewServeMux(), &runtime.JSONPb{}, rr, req,
			status.Error(codes.Internal, leakText))
		assert.Contains(t, rr.Body.String(), "internal error")
		assertNoLeak(t, rr.Body.String())
	})
}

// The gateway reports the error of a streaming method without the response
// trailers. The status the stream interceptor presented must still be
// recognised: an explicit message on a server-fault code is kept, and the
// error is not logged a second time.
func TestErrorPresentation_gatewayStream(t *testing.T) {
	s := startErrorTestServer(t)

	t.Run("presentable message on a server-fault code survives", func(t *testing.T) {
		s.logs.reset()
		resp := s.get(t, "/api/errstream", "presentable-unavailable")
		assert.Equal(t, http.StatusServiceUnavailable, resp.httpStatus)
		assert.Equal(t, int32(codes.Unavailable), resp.Code)
		assert.Equal(t, "Back in 5 minutes", resp.Message)
		assertNoLeak(t, resp.raw, resp.header)
		assert.NotContains(t, strings.ToLower(fmt.Sprint(resp.header)), errorPresentedTrailer)

		assert.Len(t, s.logs.containing("users_pkey"), 1, "logged once, by the logging stream interceptor")
		assert.Empty(t, s.logs.containing("gRPC gateway error"))
	})

	for _, c := range errorCases {
		t.Run(c.name, func(t *testing.T) {
			s.logs.reset()
			resp := s.get(t, "/api/errstream", c.name)
			assert.Equal(t, c.wantMsg, resp.Message)
			assert.GreaterOrEqual(t, resp.httpStatus, 400)
			assertNoLeak(t, resp.raw, resp.header)
			assert.Empty(t, s.logs.containing("gRPC gateway error"))
			if c.fullTextIsLogged() {
				assert.Len(t, s.logs.containing("users_pkey"), 1, "full error should be logged exactly once")
			}
		})
	}
}

// Native gRPC clients see the marker trailer on unary and streaming errors.
func TestErrorPresentation_markerTrailer(t *testing.T) {
	s := startErrorTestServer(t)
	ctx := metadata.AppendToOutgoingContext(t.Context(), "x-error-case", "presentable")

	var unaryTrailer metadata.MD
	_, err := NewMetaServiceClient(s.conn).ClientConfig(ctx, &ClientConfigRequest{}, grpc.Trailer(&unaryTrailer))
	require.Error(t, err)
	assert.Equal(t, []string{"1"}, unaryTrailer.Get(errorPresentedTrailer))

	stream, err := s.conn.NewStream(ctx, &grpc.StreamDesc{ServerStreams: true}, "/prefabtest.ErrorStream/Fail")
	require.NoError(t, err)
	require.NoError(t, stream.SendMsg(&emptypb.Empty{}))
	require.NoError(t, stream.CloseSend())
	require.Error(t, stream.RecvMsg(&emptypb.Empty{}))
	assert.Equal(t, []string{"1"}, stream.Trailer().Get(errorPresentedTrailer))
}

// gRPC does not recover panics in streaming handlers: without recovery this
// test ends the test binary. Handler panics are recovered by the logging
// stream interceptor; see TestErrorPresentation_streamPanicOutsideLogging for
// the presenter's own recovery.
func TestErrorPresentation_streamPanicIsRecovered(t *testing.T) {
	s := startErrorTestServer(t)

	for range 3 {
		s.logs.reset()
		err := s.stream(t, "panic")
		st := status.Convert(err)
		assert.Equal(t, codes.Internal, st.Code())
		assert.Equal(t, logging.PanicMessage, st.Message())
		assertNoLeak(t, err.Error(), st.Proto())

		logged := s.logs.containing("ERROR", "users_pkey")
		require.Len(t, logged, 1, "the panic is logged once, at error level")
		assert.Contains(t, logged[0], "error.panic")
		assert.Contains(t, logged[0], "clienterror_test.go", "with the stack of the panic")
	}

	// The server is still serving.
	require.NoError(t, func() error {
		_, err := NewMetaServiceClient(s.conn).ClientConfig(t.Context(), &ClientConfigRequest{})
		return err
	}())
}

// The level of the stream log entry follows the code the client is sent.
func TestErrorPresentation_streamLogLevel(t *testing.T) {
	s := startErrorTestServer(t)
	for name, level := range map[string]string{
		"ok-code":          "ERROR", // sent as Unknown
		"typed-nil":        "ERROR",
		"wrapped-internal": "ERROR",
		"ctx-deadline":     "ERROR",
		"authored":         "INFO",
		"wrapped-notfound": "INFO",
		"status-client":    "INFO",
	} {
		s.logs.reset()
		require.Error(t, s.stream(t, name), name)
		assert.Len(t, s.logs.containing(level, "finished call"), 1, "%s should be logged at %s", name, level)
	}
}

// When the client is sent something other than the error's own text, the one
// log entry for the error also records what the client received.
func TestErrorPresentation_clientMessageIsLogged(t *testing.T) {
	s := startErrorTestServer(t)

	paths := map[string]func(name string){
		"gateway": func(name string) { s.get(t, "/api/meta/config", name) },
		"json":    func(name string) { s.get(t, "/errjson?case="+name, "") },
		"unary":   func(name string) { _ = s.unary(t, name) },
		"stream":  func(name string) { _ = s.stream(t, name) },
	}
	for path, call := range paths {
		t.Run(path+"/withheld", func(t *testing.T) {
			s.logs.reset()
			call("recode-inner")
			entries := s.logs.containing("users_pkey")
			require.Len(t, entries, 1)
			assert.Contains(t, entries[0], "error.client_message")
			assert.Contains(t, entries[0], "invalid argument")
		})
		t.Run(path+"/shown", func(t *testing.T) {
			s.logs.reset()
			call("authored")
			assert.NotEmpty(t, s.logs.containing("upload: too many files"))
			assert.Empty(t, s.logs.containing("error.client_message"), "nothing was withheld")
		})
	}
}

// Errors of streaming methods reach clients through the gateway's stream
// error handler, not its error handler.
func TestGatewayStreamErrorHandler(t *testing.T) {
	const dialErr = `connection error: desc = "transport: Error while dialing: dial tcp 10.1.2.3:8000: connect: connection refused"`

	t.Run("transport error is generic and logged", func(t *testing.T) {
		logs := newRecordingLogger()
		st := errorPresenter{}.gatewayStreamErrorHandler(logging.With(t.Context(), logs), status.Error(codes.Unavailable, dialErr))
		assert.Equal(t, codes.Unavailable, st.Code())
		assert.Equal(t, "service unavailable", st.Message())
		logged := logs.containing("gRPC gateway error", "10.1.2.3")
		require.Len(t, logged, 1)
		assert.Contains(t, logged[0], "error.client_message")
	})

	t.Run("plain error, no logger", func(t *testing.T) {
		st := errorPresenter{}.gatewayStreamErrorHandler(t.Context(), stderrors.New(dialErr))
		assert.Equal(t, codes.Unknown, st.Code())
		assert.Equal(t, "internal error", st.Message())
	})

	t.Run("client fault passes through unlogged, without DebugInfo", func(t *testing.T) {
		logs := newRecordingLogger()
		in, err := status.New(codes.ResourceExhausted, "message too large").WithDetails(&errdetails.DebugInfo{Detail: leakText})
		require.NoError(t, err)
		st := errorPresenter{}.gatewayStreamErrorHandler(logging.With(t.Context(), logs), in.Err())
		assert.Equal(t, "message too large", st.Message())
		assert.Empty(t, st.Details())
		assert.Empty(t, logs.containing(""))
	})

	t.Run("a status marked by the stream interceptor is trusted", func(t *testing.T) {
		logs := newRecordingLogger()
		st := errorPresenter{}.gatewayStreamErrorHandler(logging.With(t.Context(), logs),
			presentedStreamError{status.Error(codes.Unavailable, "Back in 5 minutes")})
		assert.Equal(t, codes.Unavailable, st.Code())
		assert.Equal(t, "Back in 5 minutes", st.Message())
		assert.Empty(t, logs.containing(""))
	})

	t.Run("the marker is not something an error can claim by its text or metadata", func(t *testing.T) {
		md := metadata.Pairs(errorPresentedTrailer, "1")
		ctx := metadata.NewOutgoingContext(metadata.NewIncomingContext(t.Context(), md), md)
		ctx = runtime.NewServerMetadataContext(ctx, runtime.ServerMetadata{HeaderMD: md.Copy()})
		st := errorPresenter{}.gatewayStreamErrorHandler(ctx, status.Error(codes.Internal, errorPresentedTrailer+": "+leakText))
		assert.Equal(t, "internal error", st.Message())
	})

	t.Run("expose details", func(t *testing.T) {
		st := errorPresenter{exposeDetails: true}.gatewayStreamErrorHandler(t.Context(), status.Error(codes.Unavailable, dialErr))
		assert.Equal(t, dialErr, st.Message())
	})
}

// trailerStream is a ServerStream that records the trailers set on it.
type trailerStream struct {
	grpc.ServerStream
	ctx     context.Context
	trailer metadata.MD
}

func (f *trailerStream) Context() context.Context  { return f.ctx }
func (f *trailerStream) SetTrailer(md metadata.MD) { f.trailer = metadata.Join(f.trailer, md) }

// The presenter is the outermost stream interceptor. A panic that escapes the
// logging interceptor's recovery (raised by an interceptor that runs outside
// it) must still not end the process.
func TestErrorPresentation_streamPanicOutsideLogging(t *testing.T) {
	info := &grpc.StreamServerInfo{FullMethod: "/prefabtest.ErrorStream/Fail"}
	panics := func(any, grpc.ServerStream) error { panic(leakText) }

	t.Run("recovered, logged and presented", func(t *testing.T) {
		logs := newRecordingLogger()
		ss := &trailerStream{ctx: logging.With(t.Context(), logs)}
		err := errorPresenter{}.streamInterceptor(nil, ss, info, panics)

		st := status.Convert(err)
		assert.Equal(t, codes.Internal, st.Code())
		assert.Equal(t, logging.PanicMessage, st.Message())
		assertNoLeak(t, err.Error(), st.Proto())
		assert.Equal(t, []string{"1"}, ss.trailer.Get(errorPresentedTrailer))

		logged := logs.containing("ERROR", "gRPC stream panic", "users_pkey")
		require.Len(t, logged, 1)
		assert.Contains(t, logged[0], "error.panic")
		assert.Contains(t, logged[0], "clienterror_test.go", "with the stack of the panic")
		assert.Contains(t, logged[0], info.FullMethod)
	})

	t.Run("without a logger", func(t *testing.T) {
		ss := &trailerStream{ctx: t.Context()}
		err := errorPresenter{}.streamInterceptor(nil, ss, info, panics)
		assert.Equal(t, codes.Internal, status.Code(err))
	})

	t.Run("a nil panic value", func(t *testing.T) {
		ss := &trailerStream{ctx: t.Context()}
		err := errorPresenter{}.streamInterceptor(nil, ss, info, func(any, grpc.ServerStream) error { panic(nil) }) //nolint:govet // deliberately panics with nil
		assert.Equal(t, codes.Internal, status.Code(err))
	})

	t.Run("no error, no trailer", func(t *testing.T) {
		ss := &trailerStream{ctx: t.Context()}
		require.NoError(t, errorPresenter{}.streamInterceptor(nil, ss, info, func(any, grpc.ServerStream) error { return nil }))
		assert.Empty(t, ss.trailer)
	})

	t.Run("expose details", func(t *testing.T) {
		ss := &trailerStream{ctx: t.Context()}
		err := errorPresenter{exposeDetails: true}.streamInterceptor(nil, ss, info, panics)
		assert.Contains(t, status.Convert(err).Message(), "users_pkey")
	})
}
