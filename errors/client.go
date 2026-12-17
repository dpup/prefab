package errors

import (
	"context"
	baseErrors "errors"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/anypb"
)

// IsServerFault reports whether a status code describes a failure of the
// server rather than a problem with the request: Unknown, Internal, DataLoss,
// Unavailable and DeadlineExceeded.
//
// Errors with these codes are reported to clients with a generic message (see
// [GenericMessage]) unless a message was set with WithUserPresentableMessage,
// because their text usually describes the server's internals: driver errors,
// file paths, upstream responses.
//
// Every other code is client-facing: it tells the caller what was wrong with
// the request (InvalidArgument, NotFound, AlreadyExists, PermissionDenied,
// Unauthenticated, FailedPrecondition, ResourceExhausted, OutOfRange, Aborted,
// Canceled) or that the operation does not exist (Unimplemented, which gRPC
// itself already reports with the method name for unknown methods). For those
// codes the message authored by the developer is shown.
func IsServerFault(code codes.Code) bool {
	switch code {
	case codes.Unknown, codes.Internal, codes.DataLoss, codes.Unavailable, codes.DeadlineExceeded:
		return true
	case codes.OK, codes.Canceled, codes.InvalidArgument, codes.NotFound, codes.AlreadyExists,
		codes.PermissionDenied, codes.ResourceExhausted, codes.FailedPrecondition, codes.Aborted,
		codes.OutOfRange, codes.Unimplemented, codes.Unauthenticated:
		return false
	}
	// Codes that gRPC does not define say nothing a client can act on.
	return true
}

// clientFacing reports whether text written for an error with this code is
// written for the client: any code other than OK and the server-fault codes.
func clientFacing(code codes.Code) bool {
	return code != codes.OK && !IsServerFault(code)
}

// GenericMessage returns the fixed message that clients receive for a status
// code when an error has no message that is safe to show them.
func GenericMessage(code codes.Code) string {
	switch code {
	case codes.OK:
		return "ok"
	case codes.Canceled:
		return "request canceled"
	case codes.InvalidArgument:
		return "invalid argument"
	case codes.DeadlineExceeded:
		return "deadline exceeded"
	case codes.NotFound:
		return "not found"
	case codes.AlreadyExists:
		return "already exists"
	case codes.PermissionDenied:
		return "permission denied"
	case codes.ResourceExhausted:
		return "resource exhausted"
	case codes.FailedPrecondition:
		return "failed precondition"
	case codes.Aborted:
		return "aborted"
	case codes.OutOfRange:
		return "out of range"
	case codes.Unimplemented:
		return "not implemented"
	case codes.Unavailable:
		return "service unavailable"
	case codes.Unauthenticated:
		return "unauthenticated"
	case codes.Unknown, codes.Internal, codes.DataLoss:
		return "internal error"
	}
	return "internal error"
}

// ClientStatus converts any error into the gRPC status that may be sent to a
// client. It is the single place where Prefab decides what a client learns
// about an error: the gRPC interceptors, the gRPC Gateway error handler and
// JSON handlers all use it, so native gRPC and HTTP clients see the same code
// and message.
//
// The rules, in order:
//
//   - nil is the OK status.
//   - An *Error, or an error that wraps one (for example with fmt.Errorf and
//     %w), has the code of that *Error, the message returned by
//     [Error.UserPresentableMessage] and the details added with WithDetails.
//     Text added by whatever wraps the *Error is not shown.
//   - A gRPC status error that is not an *Error (one made by a handler with
//     status.Error, or returned by a gRPC client the handler called) is passed
//     through, with its message and details, when its code is client-facing.
//     When its code is a server-fault code (see [IsServerFault]) it is replaced
//     by the generic message for the code and its details are dropped.
//   - Any other error, including plain Go errors and errors of unknown types,
//     is reported with the generic message for its code: the code returned by
//     its Code() method if it has one; DeadlineExceeded or Canceled if it is
//     or wraps context.DeadlineExceeded or context.Canceled; otherwise Unknown.
//
// A non-nil error whose code is OK is reported as Unknown, so that a mistaken
// code can never turn a failure into a successful response. A nil *Error
// stored in an error value is a non-nil error, and is reported as Unknown.
//
// Details of type google.rpc.DebugInfo, which exist to carry stack traces and
// internal error text, are removed from every status.
//
// ClientStatus does not log. The caller is expected to log the original error,
// which is the only place its full text and stack trace are recorded.
func ClientStatus(err error) *status.Status {
	if err == nil {
		return status.New(codes.OK, "")
	}

	var pe *Error
	if As(err, &pe) {
		if pe == nil {
			return status.New(codes.Unknown, GenericMessage(codes.Unknown))
		}
		return pe.clientStatus(notOK(pe.code))
	}

	if st := foreignStatus(err); st != nil {
		if clientFacing(st.Code()) {
			return withoutDebugInfo(st)
		}
		code := notOK(st.Code())
		return status.New(code, GenericMessage(code))
	}

	code := notOK(Code(err))
	return status.New(code, GenericMessage(code))
}

// foreignStatus returns the gRPC status carried by an error that is, or
// wraps, a gRPC status error. It returns nil if there is none.
//
// Unlike status.FromError, the message of the returned status is never
// replaced by the text of the errors that wrap it.
func foreignStatus(err error) *status.Status {
	var gs interface{ GRPCStatus() *status.Status }
	if As(err, &gs) {
		return gs.GRPCStatus()
	}
	return nil
}

// contextCode returns the code for an error that is, or wraps, one of the
// context package's errors, as gRPC itself does for errors that carry no
// status (see status.FromContextError).
func contextCode(err error) (codes.Code, bool) {
	switch {
	case baseErrors.Is(err, context.DeadlineExceeded):
		return codes.DeadlineExceeded, true
	case baseErrors.Is(err, context.Canceled):
		return codes.Canceled, true
	}
	return codes.Unknown, false
}

// withoutDebugInfo returns st without its google.rpc.DebugInfo details. Those
// carry stack traces and internal error text, which clients must not receive
// whatever the code of the status.
func withoutDebugInfo(st *status.Status) *status.Status {
	isDebugInfo := func(d *anypb.Any) bool { return d.MessageName() == "google.rpc.DebugInfo" }
	pb := st.Proto()
	found := false
	for _, d := range pb.GetDetails() {
		found = found || isDebugInfo(d)
	}
	if !found {
		return st
	}
	// st.Proto() returned a copy, so it can be edited in place.
	kept := pb.Details[:0]
	for _, d := range pb.GetDetails() {
		if !isDebugInfo(d) {
			kept = append(kept, d)
		}
	}
	pb.Details = kept
	return status.FromProto(pb)
}

func notOK(code codes.Code) codes.Code {
	if code == codes.OK {
		return codes.Unknown
	}
	return code
}
