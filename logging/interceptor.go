package logging

import (
	"context"
	"reflect"

	"github.com/dpup/prefab/errors"
	grpc_middleware "github.com/grpc-ecosystem/go-grpc-middleware"
	grpc_logging "github.com/grpc-ecosystem/go-grpc-middleware/v2/interceptors/logging"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
)

const stackSize = 5

// Interceptor returns a GRPC Logging interceptor configured to log using
// the prefab logging adapter.
func Interceptor() grpc.UnaryServerInterceptor {
	return grpc_middleware.ChainUnaryServer(scopingInterceptor, grpcLoggingInterceptor, errorInterceptor)
}

// StreamInterceptor returns a GRPC Logging interceptor for streaming RPCs. It
// is the counterpart of Interceptor: it creates a logging scope for the stream
// (so logging.Track works in stream handlers), logs the call, recovers from
// panics in the handler and tracks error details.
func StreamInterceptor() grpc.StreamServerInterceptor {
	return grpc_middleware.ChainStreamServer(scopingStreamInterceptor, grpcLoggingStreamInterceptor, errorStreamInterceptor)
}

// Stream counterpart of scopingInterceptor.
func scopingStreamInterceptor(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
	wrapped := grpc_middleware.WrapServerStream(ss)
	wrapped.WrappedContext = With(ss.Context(), FromContext(ss.Context()).Named(info.FullMethod))
	return handler(srv, wrapped)
}

// Stream counterpart of errorInterceptor.
func errorStreamInterceptor(srv any, ss grpc.ServerStream, _ *grpc.StreamServerInfo, handler grpc.StreamHandler) (err error) {
	ctx := ss.Context()
	defer func() {
		// Recover from panics. The panic value and a clean stack are tracked for
		// the call log; the client only ever sees a generic Internal error.
		if r := recover(); r != nil {
			Track(ctx, "error.panic", true)
			trackError(ctx, errors.Wrap(r, 3).WithUserPresentableMessage(PanicMessage))
			err = errPanic()
			return
		}

		// Track error information for use in logging interceptor.
		if err != nil {
			trackError(ctx, err)
		}
	}()

	err = handler(srv, ss)
	return
}

// PanicMessage is the only text a client receives when a handler or
// interceptor panics. The panic value and stack trace are internal details:
// they are written to the server log (error.message, error.stack_trace, with
// error.panic=true) and never sent over gRPC, the Gateway or SSE.
const PanicMessage = "internal server error"

// errPanic returns the error sent to the client in place of a recovered panic.
func errPanic() error {
	// Marked as presentable: clients are otherwise sent a generic message for
	// errors with the Internal code, see errors.ClientStatus.
	return errors.NewC(PanicMessage, codes.Internal).WithUserPresentableMessage(PanicMessage)
}

// Creates a new logging scope for each request, adding the RPC method name as
// the logger name. This ensures logging.Track works as expected.
func scopingInterceptor(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
	return handler(With(ctx, FromContext(ctx).Named(info.FullMethod)), req)
}

// Adds extra error fields to the logging context.
func errorInterceptor(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (resp any, err error) {
	defer func() {
		// Recover from panics. The panic value and a clean stack are tracked for
		// the call log; the client only ever sees a generic Internal error.
		if r := recover(); r != nil {
			Track(ctx, "error.panic", true)
			trackError(ctx, errors.Wrap(r, 3).WithUserPresentableMessage(PanicMessage))
			err = errPanic()
			resp = nil
			return
		}

		// Track error information for use in logging interceptor.
		if err != nil {
			trackError(ctx, err)
		}
	}()

	resp, err = handler(ctx, req)
	return
}

func trackError(ctx context.Context, err error) {
	Track(ctx, "error.type", reflect.TypeOf(err))
	Track(ctx, "error.http_status", errors.HTTPStatusCode(err))
	Track(ctx, "error.message", err.Error())
	if msg := errors.ClientStatus(err).Message(); msg != err.Error() {
		// The client is not sent the error's own text; record what it does get.
		Track(ctx, "error.client_message", msg)
	}

	// Add a minimalist stack trace to the log.
	var prefabErr *errors.Error
	if errors.As(err, &prefabErr) && prefabErr != nil {
		Track(ctx, "error.stack_trace", prefabErr.MinimalStack(0, stackSize))
		Track(ctx, "error.original_type", prefabErr.TypeName())

		// Unpack custom log fields attached to the error.
		if logFields := prefabErr.LogFields(); logFields != nil {
			for k, v := range logFields {
				Track(ctx, k, v)
			}
		}
	}
}

// Standard interceptors from the GRPC Logging middleware.
var (
	grpcLoggingInterceptor       = grpc_logging.UnaryServerInterceptor(grpcLogger)
	grpcLoggingStreamInterceptor = grpc_logging.StreamServerInterceptor(grpcLogger)
)

var grpcLogger = grpc_logging.LoggerFunc(func(ctx context.Context, lvl grpc_logging.Level, msg string, fields ...any) {
	logger := FromContext(ctx)

	if z, ok := logger.(*ZapLogger); ok {
		// Disable zap's stack trace for all but panic level, because it's not very
		// helpful to have the stacktrace of the logger interceptor. Errors that
		// have stack traces will be added as fields, by the errorInterceptor.
		z.z = z.z.Desugar().WithOptions(
			zap.AddStacktrace(zapcore.PanicLevel),
		).Sugar()
	}

	for i := 0; i < len(fields); i += 2 {
		key, _ := fields[i].(string)
		value := fields[i+1]
		logger = logger.With(key, value)
	}

	switch lvl {
	case grpc_logging.LevelDebug:
		logger.Debug(msg)
	case grpc_logging.LevelInfo:
		logger.Info(msg)
	case grpc_logging.LevelWarn:
		logger.Warn(msg)
	case grpc_logging.LevelError:
		logger.Error(msg)
	default:
		logger.Panicf("unknown log level %v", lvl)
	}
})
