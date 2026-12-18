package errors

import (
	"context"
	baseErrors "errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/runtime/protoiface"
)

// Stands in for a driver error whose text must never reach a client.
const internalText = `pq: duplicate key value violates unique constraint "users_pkey" (table "prefab_users")`

var errDriver = baseErrors.New(internalText)

type customHTTPError struct{ status int }

func (e customHTTPError) Error() string       { return internalText }
func (e customHTTPError) HTTPStatusCode() int { return e.status }

type customCodedError struct{ code codes.Code }

func (e customCodedError) Error() string    { return internalText }
func (e customCodedError) Code() codes.Code { return e.code }

func TestClientStatus(t *testing.T) {
	sentinel := NewC("record not found", codes.NotFound)
	presentable := NewC("quota check failed: "+internalText, codes.Internal).
		WithUserPresentableMessage("Please try again later")

	tests := []struct {
		name     string
		err      error
		wantCode codes.Code
		wantMsg  string
	}{
		// Server-fault codes are always generic.
		{"plain error", errDriver, codes.Unknown, "internal error"},
		{"fmt wrapped plain error", fmt.Errorf("lookup: %w", errDriver), codes.Unknown, "internal error"},
		{"joined plain errors", baseErrors.Join(errDriver, errDriver), codes.Unknown, "internal error"},
		{"New", New(internalText), codes.Unknown, "internal error"},
		{"Errorf", Errorf("failed: %s", internalText), codes.Unknown, "internal error"},
		{"Wrap", Wrap(errDriver, 0), codes.Unknown, "internal error"},
		{"WrapPrefix internal", WrapPrefix(errDriver, "storage error", 0).WithCode(codes.Internal), codes.Internal, "internal error"},
		{"NewC internal authored", NewC("pool exhausted on db-7", codes.Internal), codes.Internal, "internal error"},
		{"Codef internal", Codef(codes.Internal, "google: token exchange failed: %s", errDriver), codes.Internal, "internal error"},
		{"data loss", NewC(internalText, codes.DataLoss), codes.DataLoss, "internal error"},
		{"unavailable", NewC("db-7.internal:5432 unreachable", codes.Unavailable), codes.Unavailable, "service unavailable"},
		{"deadline exceeded", NewC("query timed out: "+internalText, codes.DeadlineExceeded), codes.DeadlineExceeded, "deadline exceeded"},
		{"undefined code", NewC(internalText, codes.Code(99)), codes.Code(99), "internal error"},

		// Client-facing codes show what the developer authored...
		{"NewC authored", NewC("upload: too many files", codes.InvalidArgument), codes.InvalidArgument, "upload: too many files"},
		{"Codef authored", Codef(codes.NotFound, "no user %q", "42"), codes.NotFound, `no user "42"`},
		{"unimplemented authored", NewC("upload: method not allowed", codes.Unimplemented), codes.Unimplemented, "upload: method not allowed"},
		{"WrapPrefix of authored", WrapPrefix(NewC("bad id", codes.InvalidArgument), "request", 0), codes.InvalidArgument, "request: bad id"},
		{"nested WrapPrefix", WrapPrefix(WrapPrefix(NewC("bad id", codes.InvalidArgument), "inner", 0), "outer", 0), codes.InvalidArgument, "outer: inner: bad id"},
		{"Mark sentinel", Mark(sentinel, 0), codes.NotFound, "record not found"},
		{"Mark of prefixed", Mark(WrapPrefix(NewC("bad id", codes.InvalidArgument), "request", 0), 0), codes.InvalidArgument, "request: bad id"},
		{"Mark of prefixed cause", Mark(WrapPrefix(WithCode(errDriver, codes.NotFound), "lookup", 0), 0), codes.NotFound, "lookup"},
		{"WrapPrefix of recoded cause", WrapPrefix(Wrap(errDriver, 0).WithCode(codes.NotFound), "user lookup", 0), codes.NotFound, "user lookup"},
		{"nested WrapPrefix of recoded cause", WrapPrefix(WrapPrefix(WithCode(errDriver, codes.NotFound), "inner", 0), "outer", 0), codes.NotFound, "outer: inner"},
		{"WrapPrefix of recoded non-error value", WrapPrefix(Wrap(internalText, 0).WithCode(codes.NotFound), "lookup", 0), codes.NotFound, "lookup"},
		{"canceled authored", NewC("stream closed by peer", codes.Canceled), codes.Canceled, "stream closed by peer"},
		{"Wrap sentinel", Wrap(sentinel, 0), codes.NotFound, "record not found"},
		{"NewC recode of sentinel", NewC(sentinel, codes.FailedPrecondition), codes.FailedPrecondition, "record not found"},
		{"fmt wrapped authored", fmt.Errorf("ctx %s: %w", internalText, NewC("bad id", codes.InvalidArgument)), codes.InvalidArgument, "bad id"},

		// ...but never the text of a wrapped cause.
		{"Wrap WithCode", Wrap(errDriver, 0).WithCode(codes.NotFound), codes.NotFound, "not found"},
		{"WithCode func", WithCode(errDriver, codes.PermissionDenied), codes.PermissionDenied, "permission denied"},
		{"NewC of cause", NewC(errDriver, codes.AlreadyExists), codes.AlreadyExists, "already exists"},
		{"NewC of fmt error", NewC(fmt.Errorf("x: %w", errDriver), codes.InvalidArgument), codes.InvalidArgument, "invalid argument"},
		{"Codef with %w", Codef(codes.NotFound, "no user: %w", errDriver), codes.NotFound, "not found"},
		{"Codef with two %w", Codef(codes.NotFound, "%w and %w", errDriver, errDriver), codes.NotFound, "not found"},
		{"Errorf with %w then WithCode", WithCode(Errorf("no user: %w", errDriver), codes.NotFound), codes.NotFound, "not found"},
		{"Wrap of non-error value", Wrap(internalText, 0).WithCode(codes.NotFound), codes.NotFound, "not found"},
		{"Append", Mark(sentinel, 0).Append(internalText), codes.NotFound, "record not found"},
		{"Append on cause", Wrap(errDriver, 0).Append(internalText).WithCode(codes.Unauthenticated), codes.Unauthenticated, "unauthenticated"},
		{"Mark of cause", Mark(errDriver, 0).WithCode(codes.NotFound), codes.NotFound, "not found"},
		{"WithDetails func on cause", WithDetails(errDriver).WithCode(codes.NotFound), codes.NotFound, "not found"},
		{"WithHTTPStatusCode func on cause", WithHTTPStatusCode(errDriver, 404).WithCode(codes.NotFound), codes.NotFound, "not found"},
		{"WithLogField func on cause", WithLogField(errDriver, "k", "v").WithCode(codes.NotFound), codes.NotFound, "not found"},
		{"empty authored message", NewC("", codes.NotFound), codes.NotFound, "not found"},

		// Text written while the error had a server-fault code, or no code,
		// describes the server. Moving the error to a client-facing code
		// afterwards does not make it presentable.
		{"New then WithCode", New("pool exhausted at db-7").WithCode(codes.NotFound), codes.NotFound, "not found"},
		{"Errorf then WithCode", WithCode(Errorf("load failed on db-7: %v", errDriver), codes.NotFound), codes.NotFound, "not found"},
		{"NewC internal then WithCode", NewC("pool exhausted at db-7", codes.Internal).WithCode(codes.NotFound), codes.NotFound, "not found"},
		{"Codef unavailable then WithCode", WithCode(Codef(codes.Unavailable, "db-7 down"), codes.InvalidArgument), codes.InvalidArgument, "invalid argument"},
		{"NewC OK then WithCode", NewC("db-7", codes.OK).WithCode(codes.NotFound), codes.NotFound, "not found"},
		{"NewC of uncoded prefab error", NewC(New("pool exhausted at db-7"), codes.NotFound), codes.NotFound, "not found"},
		{"NewC of internal prefab error", NewC(NewC("inner dsn=db-7", codes.Internal), codes.NotFound), codes.NotFound, "not found"},
		{"Wrap Append WithCode of uncoded prefab error", Wrap(Errorf("user lookup failed: %v", errDriver), 0).Append("target identity validation failed").WithCode(codes.InvalidArgument), codes.InvalidArgument, "invalid argument"},
		{"Mark of uncoded then WithCode", Mark(New("db-7"), 0).WithCode(codes.NotFound), codes.NotFound, "not found"},
		{"fmt wrapped uncoded then WithCode", WithCode(fmt.Errorf("x: %w", New("db-7")), codes.NotFound), codes.NotFound, "not found"},
		{"WrapPrefix of cause then WithCode", WrapPrefix(errDriver, "db-7 lookup", 0).WithCode(codes.NotFound), codes.NotFound, "not found"},
		{"nested WrapPrefix of cause then WithCode", WrapPrefix(WrapPrefix(errDriver, "db-7", 0), "db-7 outer", 0).WithCode(codes.NotFound), codes.NotFound, "not found"},
		{"WrapPrefix of internal then WithCode", WrapPrefix(NewC("inner dsn=db-7", codes.Internal), "db-7 lookup", 0).WithCode(codes.NotFound), codes.NotFound, "not found"},
		{"WrapPrefix of non-error value then WithCode", WrapPrefix(internalText, "db-7 lookup", 0).WithCode(codes.NotFound), codes.NotFound, "not found"},
		{"inner prefix hidden, later prefix shown", WrapPrefix(WrapPrefix(errDriver, "db-7", 0).WithCode(codes.NotFound), "user lookup", 0), codes.NotFound, "user lookup"},
		{"internal message hidden, later prefix shown", WrapPrefix(NewC("inner dsn=db-7", codes.Internal).WithCode(codes.NotFound), "user lookup", 0), codes.NotFound, "user lookup"},
		{"prefix written under internal stays hidden", WrapPrefix(NewC("bad id", codes.InvalidArgument).WithCode(codes.Internal), "db-7", 0).WithCode(codes.InvalidArgument), codes.InvalidArgument, "bad id"},
		{"recoded and presentable", New("db-7").WithCode(codes.NotFound).WithUserPresentableMessage("No such user"), codes.NotFound, "No such user"},
		{"presentable before recoding", New("db-7").WithUserPresentableMessage("No such user").WithCode(codes.NotFound), codes.NotFound, "No such user"},

		// Text written for clients survives a detour through a server-fault
		// code, but is not shown while the error has one.
		{"client message recoded to internal", NewC("bad id", codes.InvalidArgument).WithCode(codes.Internal), codes.Internal, "internal error"},
		{"client message recoded to internal and back", NewC("bad id", codes.InvalidArgument).WithCode(codes.Internal).WithCode(codes.NotFound), codes.NotFound, "bad id"},
		{"client message wrapped by internal NewC", NewC(NewC("bad id", codes.InvalidArgument), codes.Internal), codes.Internal, "internal error"},
		{"client message between client codes", NewC(NewC("bad id", codes.InvalidArgument), codes.NotFound), codes.NotFound, "bad id"},

		// Context errors carry their own code, as they do in gRPC itself.
		{"context deadline", context.DeadlineExceeded, codes.DeadlineExceeded, "deadline exceeded"},
		{"context canceled", context.Canceled, codes.Canceled, "request canceled"},
		{"context deadline wrapped", fmt.Errorf("query %s: %w", internalText, context.DeadlineExceeded), codes.DeadlineExceeded, "deadline exceeded"},
		{"context canceled wrapped", fmt.Errorf("query %s: %w", internalText, context.Canceled), codes.Canceled, "request canceled"},
		{"context deadline joined", baseErrors.Join(errDriver, context.DeadlineExceeded), codes.DeadlineExceeded, "deadline exceeded"},
		{"context deadline in prefab error keeps the explicit code", Wrap(context.DeadlineExceeded, 0), codes.Unknown, "internal error"},
		{"context canceled recoded", WithCode(context.Canceled, codes.Internal), codes.Internal, "internal error"},

		// An explicit presentable message always wins, and survives wrapping.
		{"presentable internal", presentable, codes.Internal, "Please try again later"},
		{"presentable func", WithUserPresentableMessage(errDriver, "Sorry %s", "Bob"), codes.Unknown, "Sorry Bob"},
		{"presentable through Mark", Mark(presentable, 0), codes.Internal, "Please try again later"},
		{"presentable through WrapPrefix", WrapPrefix(presentable, "ctx", 0), codes.Internal, "Please try again later"},
		{"presentable through NewC", NewC(presentable, codes.Unavailable), codes.Unavailable, "Please try again later"},
		{"presentable through fmt", fmt.Errorf("%s: %w", internalText, presentable), codes.Internal, "Please try again later"},

		// A non-nil error can never be reported as OK.
		{"OK code", Codef(codes.OK, "boom: %s", internalText), codes.Unknown, "internal error"},
		{"OK status", status.Error(codes.OK, internalText), codes.OK, ""}, // status.Error(OK) is nil
		{"custom OK", customCodedError{codes.OK}, codes.Unknown, "internal error"},

		// Statuses created outside this package.
		{"status client fault", status.Error(codes.NotFound, "no such widget"), codes.NotFound, "no such widget"},
		{"status server fault", status.Error(codes.Internal, internalText), codes.Internal, "internal error"},
		{"status unknown", status.Error(codes.Unknown, internalText), codes.Unknown, "internal error"},
		{"status unavailable", status.Error(codes.Unavailable, "dial tcp 10.0.0.7:5432"), codes.Unavailable, "service unavailable"},
		{"status wrapped by fmt", fmt.Errorf("%s: %w", internalText, status.Error(codes.NotFound, "no such widget")), codes.NotFound, "no such widget"},
		{"status wrapped by Wrap", Wrap(status.Error(codes.NotFound, internalText), 0), codes.Unknown, "internal error"},
		{"status recoded", WithCode(status.Error(codes.Internal, internalText), codes.NotFound), codes.NotFound, "not found"},

		// Unknown error types only contribute a code.
		{"custom coded client fault", customCodedError{codes.NotFound}, codes.NotFound, "not found"},
		{"custom coded server fault", customCodedError{codes.Internal}, codes.Internal, "internal error"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			st := ClientStatus(tt.err)
			assert.Equal(t, tt.wantCode, st.Code())
			assert.Equal(t, tt.wantMsg, st.Message())
			assert.NotContains(t, st.String(), "pq:", "client status must not contain wrapped error text")
			assert.NotContains(t, st.String(), "db-7")
			assert.NotContains(t, st.String(), "10.0.0.7")

			// An *Error's own GRPCStatus and UserPresentableMessage agree with
			// ClientStatus, so gRPC's default conversion is safe as well.
			var pe *Error
			if As(tt.err, &pe) {
				assert.Equal(t, tt.wantMsg, pe.GRPCStatus().Message())
				assert.Equal(t, tt.wantCode, pe.GRPCStatus().Code())
				if pe.Code() != codes.OK {
					assert.Equal(t, tt.wantMsg, pe.UserPresentableMessage())
				}
			}
			if tt.err != nil {
				assert.Equal(t, tt.wantCode, notOK(Code(tt.err)), "errors.Code agrees with ClientStatus")
			}
		})
	}
}

func TestClientStatus_nil(t *testing.T) {
	st := ClientStatus(nil)
	assert.Equal(t, codes.OK, st.Code())
	require.NoError(t, st.Err())
}

// The full text stays available to the server: only what clients are sent
// changes.
func TestClientStatus_doesNotChangeError(t *testing.T) {
	err := WrapPrefix(errDriver, "storage error", 0).WithCode(codes.Internal).Append("extra")
	_ = ClientStatus(err)
	assert.Equal(t, "storage error: "+internalText+": extra", err.Error())
	require.ErrorIs(t, err, errDriver)
	assert.NotEmpty(t, err.MinimalStack(0, 5))
}

func TestClientStatus_details(t *testing.T) {
	info := &errdetails.ErrorInfo{Reason: "QUOTA", Domain: "example.com"}

	t.Run("prefab error keeps explicit details", func(t *testing.T) {
		st := ClientStatus(Wrap(errDriver, 0).WithCode(codes.Internal).WithDetails(info))
		assert.Equal(t, "internal error", st.Message())
		require.Len(t, st.Details(), 1)
		assert.Equal(t, "QUOTA", st.Details()[0].(*errdetails.ErrorInfo).GetReason())
	})

	t.Run("client fault status keeps details", func(t *testing.T) {
		in, err := status.New(codes.InvalidArgument, "bad").WithDetails(info)
		require.NoError(t, err)
		st := ClientStatus(in.Err())
		require.Len(t, st.Details(), 1)
	})

	t.Run("server fault status drops details", func(t *testing.T) {
		in, err := status.New(codes.Internal, internalText).WithDetails(&errdetails.DebugInfo{
			StackEntries: []string{"secret/path/file.go:12"},
			Detail:       internalText,
		})
		require.NoError(t, err)
		st := ClientStatus(in.Err())
		assert.Equal(t, "internal error", st.Message())
		assert.Empty(t, st.Details())
		assert.NotContains(t, st.String(), "secret/path")
	})

	t.Run("no stack or log fields are attached", func(t *testing.T) {
		err := Wrap(errDriver, 0).WithCode(codes.NotFound).WithLogField("dsn", "postgres://secret")
		st := ClientStatus(err)
		assert.Empty(t, st.Details())
		assert.NotContains(t, st.String(), "postgres://")
		assert.NotContains(t, st.String(), "client_test.go")
	})

	t.Run("unmarshalable details do not fall back to the full text", func(t *testing.T) {
		var bad protoiface.MessageV1 // nil detail cannot be marshaled
		err := Wrap(errDriver, 0).WithCode(codes.NotFound).WithDetails(bad)
		st := err.GRPCStatus()
		require.NotNil(t, st)
		assert.Equal(t, "not found", st.Message())

		// This is what the gRPC server does with a handler's error.
		conv, _ := status.FromError(err)
		assert.NotContains(t, conv.Message(), "pq:")
	})
}

// google.rpc.DebugInfo exists to carry stack traces and internal text. It is
// removed from every status, whoever attached it and whatever the code.
func TestClientStatus_stripsDebugInfo(t *testing.T) {
	debug := &errdetails.DebugInfo{Detail: internalText, StackEntries: []string{"secret/path/file.go:12"}}
	info := &errdetails.ErrorInfo{Reason: "QUOTA"}

	foreign, err := status.New(codes.PermissionDenied, "denied").WithDetails(debug, info, debug)
	require.NoError(t, err)

	for name, in := range map[string]error{
		"foreign client-coded status":        foreign.Err(),
		"foreign status wrapped by fmt":      fmt.Errorf("x: %w", foreign.Err()),
		"prefab client error WithDetails":    NewC("denied", codes.PermissionDenied).WithDetails(debug, info, debug),
		"prefab internal error WithDetails":  Wrap(errDriver, 0).WithCode(codes.Internal).WithDetails(info, debug),
		"prefab error, package WithDetails":  WithDetails(NewC("denied", codes.PermissionDenied), debug, info),
		"prefab error wrapped by fmt":        fmt.Errorf("x: %w", NewC("denied", codes.PermissionDenied).WithDetails(debug, info)),
		"prefab error through Mark and NewC": NewC(Mark(NewC("denied", codes.PermissionDenied).WithDetails(debug, info), 0), codes.NotFound).WithDetails(debug, info),
	} {
		t.Run(name, func(t *testing.T) {
			st := ClientStatus(in)
			require.Len(t, st.Details(), 1, "only the ErrorInfo is kept")
			assert.Equal(t, "QUOTA", st.Details()[0].(*errdetails.ErrorInfo).GetReason()) //nolint:errcheck,forcetypeassert // test
			assert.NotContains(t, st.String(), "pq:")
			assert.NotContains(t, st.String(), "secret/path")

			var pe *Error
			if As(in, &pe) {
				assert.NotContains(t, pe.GRPCStatus().String(), "secret/path", "gRPC's own conversion is safe too")
			}
		})
	}

	t.Run("the input status is not modified", func(t *testing.T) {
		_ = ClientStatus(foreign.Err())
		assert.Len(t, foreign.Details(), 3)
	})

	t.Run("a status without DebugInfo is returned as is", func(t *testing.T) {
		in, err := status.New(codes.InvalidArgument, "bad").WithDetails(info)
		require.NoError(t, err)
		st := ClientStatus(in.Err())
		assert.Equal(t, "bad", st.Message())
		require.Len(t, st.Details(), 1)
	})
}

// A nil *Error stored in an error value is the classic Go mistake. It is a
// non-nil error, and must be reported as one without crashing.
func TestTypedNilError(t *testing.T) {
	var typedNil *Error
	var err error = typedNil
	require.Error(t, err, "the interface value is non-nil")

	st := ClientStatus(err)
	assert.Equal(t, codes.Unknown, st.Code())
	assert.Equal(t, "internal error", st.Message())
	assert.Equal(t, codes.Unknown, Code(err))
	assert.Equal(t, http.StatusInternalServerError, HTTPStatusCode(err))
	assert.Equal(t, "<nil>", err.Error())
	assert.Equal(t, codes.Unknown, typedNil.GRPCStatus().Code())
	assert.Equal(t, codes.Unknown, status.Convert(err).Code(), "what gRPC and its middleware see")
	require.NoError(t, baseErrors.Unwrap(err))
	require.NotErrorIs(t, err, errDriver)

	wrapped := fmt.Errorf("handler: %w", err)
	assert.Equal(t, codes.Unknown, ClientStatus(wrapped).Code())
	assert.Equal(t, http.StatusInternalServerError, HTTPStatusCode(wrapped))
}

// Whatever WithHTTPStatusCode or the gRPC code say, the HTTP status of an
// error is an error status.
func TestHTTPStatusCode_neverSuccess(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want int
	}{
		{"explicit 200", NewC("x", codes.NotFound).WithHTTPStatusCode(200), 404},
		{"explicit 204", NewC("x", codes.InvalidArgument).WithHTTPStatusCode(204), 400},
		{"explicit 302", NewC("x", codes.PermissionDenied).WithHTTPStatusCode(302), 403},
		{"explicit 304", New("x").WithHTTPStatusCode(304), 500},
		{"explicit 101", New("x").WithHTTPStatusCode(101), 500},
		{"explicit 0 means unset", NewC("x", codes.NotFound).WithHTTPStatusCode(0), 404},
		{"negative", NewC("x", codes.NotFound).WithHTTPStatusCode(-1), 404},
		{"out of range", NewC("x", codes.NotFound).WithHTTPStatusCode(700), 404},
		{"package function", WithHTTPStatusCode(errDriver, 200), 500},
		{"OK code", NewC("x", codes.OK), 500},
		{"OK code with explicit 200", NewC("x", codes.OK).WithHTTPStatusCode(200), 500},
		{"OK code wrapped by fmt", fmt.Errorf("x: %w", NewC("x", codes.OK)), 500},
		{"custom OK", customCodedError{codes.OK}, 500},
		{"custom http error 200", customHTTPError{200}, 500},
		{"custom http error 418", customHTTPError{418}, 418},
		{"explicit 418 is kept", NewC("x", codes.NotFound).WithHTTPStatusCode(418), 418},
		{"explicit 503 is kept", New("x").WithHTTPStatusCode(503), 503},
		{"explicit 599 is kept", New("x").WithHTTPStatusCode(599), 599},
		{"context deadline", context.DeadlineExceeded, 504},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, HTTPStatusCode(tt.err))
		})
	}
	assert.Equal(t, 200, HTTPStatusCode(nil))
}

// An OK-coded *Error must not convert to a nil gRPC error.
func TestGRPCStatus_neverOK(t *testing.T) {
	st := NewC("boom", codes.OK).GRPCStatus()
	assert.Equal(t, codes.Unknown, st.Code())
	require.Error(t, st.Err())
	assert.Equal(t, "internal error", st.Message())
}

func TestCode_contextErrors(t *testing.T) {
	assert.Equal(t, codes.DeadlineExceeded, Code(context.DeadlineExceeded))
	assert.Equal(t, codes.Canceled, Code(context.Canceled))
	assert.Equal(t, codes.DeadlineExceeded, Code(fmt.Errorf("q: %w", context.DeadlineExceeded)))
	assert.Equal(t, http.StatusGatewayTimeout, HTTPStatusCode(context.DeadlineExceeded))

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	assert.Equal(t, codes.Canceled, Code(ctx.Err()))
	assert.Equal(t, codes.Canceled, Code(context.Cause(ctx)))

	// An explicit code wins.
	assert.Equal(t, codes.NotFound, Code(NewC(context.Canceled, codes.NotFound)))
	assert.Equal(t, codes.NotFound, Code(fmt.Errorf("%w: %w", context.Canceled, status.Error(codes.NotFound, "x"))))
}

func TestIsServerFault(t *testing.T) {
	server := map[codes.Code]bool{
		codes.Unknown: true, codes.Internal: true, codes.DataLoss: true,
		codes.Unavailable: true, codes.DeadlineExceeded: true,
	}
	for c := codes.OK; c <= codes.Unauthenticated; c++ {
		assert.Equal(t, server[c], IsServerFault(c), c.String())
		assert.NotEmpty(t, GenericMessage(c), c.String())
	}
	assert.True(t, IsServerFault(codes.Code(1234)))
	assert.Equal(t, "internal error", GenericMessage(codes.Code(1234)))
}

func TestCode_statusErrors(t *testing.T) {
	err := status.Error(codes.NotFound, "nope")
	assert.Equal(t, codes.NotFound, Code(err))
	assert.Equal(t, http.StatusNotFound, HTTPStatusCode(err))

	wrapped := fmt.Errorf("ctx: %w", err)
	assert.Equal(t, codes.NotFound, Code(wrapped))
	assert.Equal(t, http.StatusNotFound, HTTPStatusCode(wrapped))

	assert.Equal(t, codes.Unknown, Code(errDriver))
	assert.Equal(t, http.StatusInternalServerError, HTTPStatusCode(errDriver))
}

// Codef and NewC report the same stack: the caller's frame is first.
func TestConstructorStacks(t *testing.T) {
	for name, err := range map[string]error{
		"New":   New("x"),
		"NewC":  NewC("x", codes.Internal),
		"Codef": Codef(codes.Internal, "x"),
	} {
		var pe *Error
		require.ErrorAs(t, err, &pe)
		assert.Contains(t, pe.StackFrames()[0].File, "client_test.go", name)
	}
}
