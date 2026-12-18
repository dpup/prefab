package prefab

import (
	"context"
	"io"
	"net/http"

	"github.com/dpup/prefab/errors"
	"github.com/dpup/prefab/logging"
	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/anypb"
)

// errorPresentedTrailer is set by the unary and stream gRPC interceptors on
// every error they return, to tell the gRPC Gateway that the status has
// already been through errorPresenter. Statuses that arrive at the gateway
// without it were produced by the gateway or the gRPC transport (for example a
// failure to reach the backend, whose message contains its address), and are
// presented there.
//
// The gateway reads it from the trailers of the gRPC response only. Nothing a
// client sends can set it: request headers and request metadata never become
// response trailers.
const errorPresentedTrailer = "prefab-error-presented"

// errorPresenter decides what clients are told about an error. Every path
// that turns an error into a response uses it: the gRPC interceptors (and so
// native gRPC clients and the gRPC Gateway), the gateway's own error handler
// and JSON handlers.
type errorPresenter struct {
	// exposeDetails sends the full error text to clients. Development only.
	exposeDetails bool
}

// status returns the gRPC status to send to the client for err. See
// errors.ClientStatus for the rules.
func (p errorPresenter) status(err error) *status.Status {
	st := errors.ClientStatus(err)
	if p.exposeDetails && err != nil {
		pb := st.Proto()
		pb.Message = err.Error()
		if details, ok := allDetails(err); ok {
			pb.Details = details
		}
		return status.FromProto(pb)
	}
	return st
}

// allDetails returns every detail attached to err, including those that
// errors.ClientStatus removes. Only used when exposeDetails is on.
func allDetails(err error) ([]*anypb.Any, bool) {
	var pe *errors.Error
	if errors.As(err, &pe) {
		if pe == nil || len(pe.Details()) == 0 {
			return nil, false
		}
		st, derr := status.New(codes.Unknown, "").WithDetails(pe.Details()...)
		if derr != nil {
			return nil, false
		}
		return st.Proto().GetDetails(), true
	}
	var gs interface{ GRPCStatus() *status.Status }
	if errors.As(err, &gs) {
		if st := gs.GRPCStatus(); st != nil {
			return st.Proto().GetDetails(), true
		}
	}
	return nil, false
}

// warnIfExposing logs a startup warning when full error text is returned to
// clients.
func (p errorPresenter) warnIfExposing(ctx context.Context) {
	if p.exposeDetails {
		logging.Warn(ctx, "⚠️  Full error text is being returned to clients (server.exposeErrorDetails). "+
			"This discloses internal details such as database errors and file paths. Do not use in production.")
	}
}

// unaryInterceptor replaces the error returned by a handler, or by any other
// interceptor, with the status that clients may see. It must be the outermost
// interceptor so that the logging interceptor still sees the original error.
func (p errorPresenter) unaryInterceptor(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
	resp, err := handler(ctx, req)
	if err != nil {
		_ = grpc.SetTrailer(ctx, metadata.Pairs(errorPresentedTrailer, "1"))
		return nil, p.status(err).Err()
	}
	return resp, nil
}

// streamInterceptor is the streaming equivalent of unaryInterceptor.
//
// The logging stream interceptor, which runs inside this one, logs the
// original error and recovers panics in handlers. This interceptor recovers
// whatever escapes that (a panic in an interceptor that runs outside the
// logging one): gRPC does not recover panics in streams, so it would otherwise
// end the process. Such a panic is logged here, with its stack, and reported
// to the client like any other.
func (p errorPresenter) streamInterceptor(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) (err error) {
	defer func() {
		if r := recover(); r != nil {
			// Skip the runtime's panic frames and this closure, so the stack
			// starts where the panic was raised.
			cause := errors.Wrap(r, 2).WithCode(codes.Internal)
			if ctx := ss.Context(); logging.FromContext(ctx) != nil {
				logging.Errorw(ctx, "gRPC stream panic",
					p.errorLogFields(cause, "grpc.method", info.FullMethod, "error.panic", true)...)
			}
			err = cause.WithUserPresentableMessage(logging.PanicMessage)
		}
		if err == nil {
			return
		}
		ss.SetTrailer(metadata.Pairs(errorPresentedTrailer, "1"))
		err = p.status(err).Err()
	}()
	return handler(srv, ss)
}

// gatewayErrorHandler overrides the default error handling, to update the
// structure of the error response. The default error handler handles writing of
// headers and other tasks, so we intercept at the marshaling step.
//
// Errors returned by the gRPC server have already been through the presenter
// (see unaryInterceptor). Errors that originate in the gateway itself, or in
// its connection to the gRPC server, have not and are presented here.
//
// Default error handler: https://github.com/grpc-ecosystem/grpc-gateway/blob/0e7b2ebe117212ae651f0370d2753f237799afdf/runtime/errors.go#L93
// Proto representation of GRPC status which is returned by default: https://pkg.go.dev/google.golang.org/genproto/googleapis/rpc/status
func (p errorPresenter) gatewayErrorHandler(ctx context.Context, mux *runtime.ServeMux, marshaler runtime.Marshaler, w http.ResponseWriter, r *http.Request, err error) {
	presented := false
	if md, ok := runtime.ServerMetadataFromContext(ctx); ok {
		presented = len(md.TrailerMD.Get(errorPresentedTrailer)) > 0
		// The marker is internal, don't forward it to HTTP clients.
		md.TrailerMD.Delete(errorPresentedTrailer)
	}
	var pse presentedStreamError
	if errors.As(err, &pse) {
		// From a streaming call, see gatewayStreamInterceptor.
		presented = true
		err = pse.error
	}
	if !presented && !p.exposeDetails {
		err = p.presentGatewayError(ctx, r, err)
	}
	m := &monkeypatcher{Marshaler: marshaler}
	runtime.DefaultHTTPErrorHandler(ctx, mux, m, w, r, err)
}

// gatewayStreamErrorHandler is the equivalent of gatewayErrorHandler for the
// errors of streaming methods, which the gateway writes as an "error" chunk
// of the response stream without calling the error handler. Statuses that the
// stream interceptor presented pass through; anything else was produced by
// the gateway or the gRPC transport and is presented, and logged, here.
func (p errorPresenter) gatewayStreamErrorHandler(ctx context.Context, err error) *status.Status {
	var pse presentedStreamError
	if errors.As(err, &pse) {
		return status.Convert(pse.error)
	}
	if p.exposeDetails {
		return status.Convert(err)
	}
	st := p.status(err)
	if orig := status.Convert(err); st.Code() != orig.Code() || st.Message() != orig.Message() {
		if logging.FromContext(ctx) != nil {
			logging.Errorw(ctx, "gRPC gateway error", "error", err, "error.client_message", st.Message())
		}
	}
	return st
}

// presentedStreamError marks an error received from a streaming call whose
// response carried errorPresentedTrailer.
type presentedStreamError struct{ error }

func (e presentedStreamError) Unwrap() error { return e.error }

// GRPCStatus keeps the error usable as a status by code that does not know
// about the marker.
func (e presentedStreamError) GRPCStatus() *status.Status { return status.Convert(e.error) }

// gatewayStreamInterceptor is installed on the gateway's connection to the
// gRPC server. The gateway's handlers for streaming methods do not pass the
// response trailers to the error handlers, so errorPresentedTrailer would be
// lost. This carries it on the error instead.
func gatewayStreamInterceptor(ctx context.Context, desc *grpc.StreamDesc, cc *grpc.ClientConn, method string, streamer grpc.Streamer, opts ...grpc.CallOption) (grpc.ClientStream, error) {
	cs, err := streamer(ctx, desc, cc, method, opts...)
	if err != nil {
		return nil, err
	}
	return &gatewayClientStream{ClientStream: cs}, nil
}

type gatewayClientStream struct{ grpc.ClientStream }

func (s *gatewayClientStream) RecvMsg(m any) error {
	err := s.ClientStream.RecvMsg(m)
	// The trailers are available once RecvMsg has failed.
	if err != nil && !errors.Is(err, io.EOF) && len(s.Trailer().Get(errorPresentedTrailer)) > 0 {
		err = presentedStreamError{err}
	}
	return err
}

// presentGatewayError applies the presenter to an error produced by the
// gateway or the gRPC transport. If that hides the error's message it is
// logged, since nothing else will have logged it.
func (p errorPresenter) presentGatewayError(ctx context.Context, r *http.Request, err error) error {
	// Routing errors (404, 405) wrap a status in an explicit HTTP status,
	// which is kept.
	var hse *runtime.HTTPStatusError
	inner := err
	if errors.As(err, &hse) {
		inner = hse.Err
	}

	st := p.status(inner)
	if orig, ok := status.FromError(inner); ok && st.Code() == orig.Code() && st.Message() == orig.Message() {
		return err
	}
	if logging.FromContext(ctx) != nil {
		logging.Errorw(ctx, "gRPC gateway error", "error", inner,
			"error.client_message", st.Message(),
			"req.method", r.Method, "req.url", r.URL.String())
	}
	if hse != nil {
		return &runtime.HTTPStatusError{HTTPStatus: hse.HTTPStatus, Err: st.Err()}
	}
	return st.Err()
}

// errorLogFields returns the fields logged for an error by the paths that have
// no logging interceptor, mirroring those tracked for unary gRPC calls.
//
// When the client is sent something other than the error's own text, the
// message it does receive is logged as error.client_message, so that the
// entry shows both sides.
func (p errorPresenter) errorLogFields(err error, fields ...any) []any {
	fields = append(fields,
		"error", err,
		"error.code", errors.Code(err).String(),
		"error.http_status", errors.HTTPStatusCode(err),
	)
	if msg := p.status(err).Message(); msg != err.Error() {
		fields = append(fields, "error.client_message", msg)
	}
	var pe *errors.Error
	if errors.As(err, &pe) && pe != nil {
		fields = append(fields,
			"error.stack_trace", pe.MinimalStack(0, errorStackSize),
			"error.original_type", pe.TypeName(),
		)
		for k, v := range pe.LogFields() {
			fields = append(fields, k, v)
		}
	}
	return fields
}

const errorStackSize = 5
