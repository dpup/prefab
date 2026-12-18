// Package errors is a fork of `github.com/go-errors/errors` that adds support
// for gRPC status codes, public messages, as well as stack-traces.
//
// This is particularly useful when you want to understand the
// state of execution when an error was returned unexpectedly.
//
// It provides the type *Error which implements the standard
// golang error interface, so you can use this library interchangably
// with code that is expecting a normal error return.
//
// For example:
//
//	package crashy
//
//	import "github.com/go-errors/errors"
//
//	var Crashed = errors.Errorf("something really bad just happened")
//
//	func Crash() error {
//	    return errors.NewC(Crashed, codes.Internal).
//				WithUserPresentableMessage("An unknown error occurred")
//	}
//
// This can be called as follows:
//
//	package main
//
//	import (
//	    "crashy"
//	    "fmt"
//	    "github.com/go-errors/errors"
//	)
//
//	func main() {
//	    err := crashy.Crash()
//	    if err != nil {
//	        if errors.Is(err, crashy.Crashed) {
//	            fmt.Println(err.(*errors.Error).ErrorStack())
//	        } else {
//	            panic(err)
//	        }
//	    }
//	}
//
// # Immutability
//
// An *Error does not change after it has been constructed. Wrap, WrapPrefix
// and every With.../Append method return a modified copy and leave the error
// they were called on untouched, so package-level sentinel errors can be
// decorated per request without affecting other requests:
//
//	var ErrNotFound = errors.NewC("not found", codes.NotFound)
//
//	func load(id string) error {
//	    // ErrNotFound itself is not modified.
//	    return errors.Wrap(ErrNotFound, 0).Append("id=" + id)
//	}
//
// The result of a With.../Append call must therefore be used: calling
// err.WithCode(c) as a statement has no effect. A copy keeps the identity of
// the error it was derived from, so errors.Is(copy, ErrNotFound) (this
// package's Is and the standard library's) is true however many calls were
// chained.
package errors

import (
	"bytes"
	"fmt"
	"maps"
	"net/http"
	"reflect"
	"runtime"
	"slices"
	"sync"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/runtime/protoiface"
)

// The maximum number of stackframes on any error.
var MaxStackDepth = 15

// Error is an error with an attached stacktrace. It can be used
// wherever the builtin error interface is expected.
//
// An Error is immutable once constructed: the With... methods and Append
// return a modified copy and never write to their receiver, so an *Error may
// be shared between goroutines and stored in package-level variables. Do not
// assign to Err after construction.
type Error struct {
	Err    error
	stack  *stackTrace
	prefix string

	// origin is the Error this one was copied from (transitively), or nil if
	// it was constructed directly. Copies made by Wrap, WrapPrefix and the
	// With.../Append methods share the identity of their origin, see Is.
	origin *Error

	// gRPC status code to associate with an error response.
	code codes.Code

	// Error details which gRPC returns the client
	details []protoiface.MessageV1

	// HTTP status code to associate with an error response.
	httpStatusCode int

	// Error message to return to client,
	userPresentableMessage string

	// Log fields to be unpacked when logging this error
	logFields map[string]interface{}
}

// stackTrace is a captured call stack with its lazily resolved frames. It is
// shared by pointer between an Error and its copies, so the frames are
// resolved at most once and the cache is safe for concurrent use.
type stackTrace struct {
	pcs    []uintptr
	once   sync.Once
	frames []StackFrame
}

// capture records the stack of the caller, skipping skip frames above the
// function that called capture.
//
// capture and the constructors that call it are not inlined, so that the
// program counters returned by Callers begin at a real call site.
//
//go:noinline
func capture(skip int) *stackTrace {
	pcs := make([]uintptr, MaxStackDepth)
	length := runtime.Callers(2+skip, pcs)
	return &stackTrace{pcs: pcs[:length]}
}

// resolvedStack returns a stackTrace for frames that were not captured from
// the running program (for example, parsed from panic output).
func resolvedStack(frames []StackFrame) *stackTrace {
	s := &stackTrace{frames: frames}
	s.once.Do(func() {})
	return s
}

func (s *stackTrace) callers() []uintptr {
	if s == nil {
		return nil
	}
	return s.pcs
}

func (s *stackTrace) stackFrames() []StackFrame {
	if s == nil {
		return []StackFrame{}
	}
	s.once.Do(func() {
		s.frames = make([]StackFrame, 0, len(s.pcs))
		if len(s.pcs) == 0 {
			return
		}
		// CallersFrames, unlike FuncForPC, gives the right answer for frames
		// that the compiler inlined.
		frames := runtime.CallersFrames(s.pcs)
		for {
			f, more := frames.Next()
			if f.PC != 0 {
				s.frames = append(s.frames, newStackFrame(f))
			}
			if !more {
				break
			}
		}
	})
	return s.frames
}

// clone returns a copy of err that shares its identity (see Is) and stack
// trace. Slices and maps are copied so that changes to the clone, which is
// not yet visible to anyone else, cannot reach err.
func (err *Error) clone() *Error {
	c := *err
	c.origin = err.root()
	c.details = slices.Clone(err.details)
	c.logFields = maps.Clone(err.logFields)
	return &c
}

// root returns the Error that err was originally copied from, or err itself.
func (err *Error) root() *Error {
	if err.origin != nil {
		return err.origin
	}
	return err
}

// Is reports whether target is an *Error with the same identity as err: the
// same error, the error err was copied from, or another copy of it. It makes
// errors.Is(derived, sentinel) true for an error derived from a sentinel with
// Wrap, WrapPrefix, Append or any With... method, even though each of those
// returns a new *Error. Errors that are constructed separately never match,
// whatever their message.
func (err *Error) Is(target error) bool {
	t, ok := target.(*Error)
	if !ok || t == nil || err == nil {
		return false
	}
	return t.root() == err.root()
}

// New makes an Error from the given value. If that value is already an
// error then it will be used directly, if not, it will be passed to
// fmt.Errorf("%v"). The stacktrace will point to the line of code that
// called New.
//
//go:noinline
func New(e interface{}) *Error {
	return newC(e, codes.Unknown, 1)
}

// NewC makes an Error with a status code defined.
//
//go:noinline
func NewC(e interface{}, code codes.Code) *Error {
	return newC(e, code, 1)
}

// newC implements New and NewC. skip is the number of callers above newC to
// leave out of the stack trace.
//
//go:noinline
func newC(e interface{}, code codes.Code, skip int) *Error {
	var err error

	switch e := e.(type) {
	case error:
		err = e
	default:
		err = fmt.Errorf("%v", e)
	}

	return &Error{
		Err:   err,
		stack: capture(1 + skip),
		code:  code,
	}
}

// Wrap makes an Error from the given value. If that value is already an
// error then it will be used directly, if not, it will be passed to
// fmt.Errorf("%v"). The skip parameter indicates how far up the stack
// to start the stacktrace. 0 is from the current call, 1 from its caller, etc.
//
// If the value is already an *Error, Wrap returns a copy of it, never the
// same pointer, so the result can be decorated with Append and the With...
// methods without affecting the original. The copy keeps the original's
// identity (errors.Is(copy, original) is true), code, messages, details, log
// fields and stack trace: the stack still points at where the error was first
// created, which is usually the more useful location. Use Mark to record a
// new stack trace instead.
//
//go:noinline
func Wrap(e interface{}, skip int) *Error {
	var err error

	switch e := e.(type) {
	case *Error:
		return e.clone()
	case error:
		err = e
	default:
		err = fmt.Errorf("%v", e)
	}

	return &Error{
		Err:   err,
		stack: capture(1 + skip),
		code:  codes.Unknown,
	}
}

// MaybeWrap makes an Error from the given value. Nil is passed through safely
// to avoid nil pointer problems with the Error struct.
func MaybeWrap(e interface{}, skip int) error {
	if e == nil {
		return nil
	}
	return Wrap(e, skip+1)
}

// WrapPrefix makes an Error from the given value. If that value is already an
// error then it will be used directly, if not, it will be passed to
// fmt.Errorf("%v"). The prefix parameter is used to add a prefix to the
// error message when calling Error(). The skip parameter indicates how far
// up the stack to start the stacktrace. 0 is from the current call,
// 1 from its caller, etc.
func WrapPrefix(e interface{}, prefix string, skip int) *Error {
	err := Wrap(e, 1+skip)

	// Wrap returned a new Error or a copy that nothing else can see yet.
	if err.prefix != "" {
		prefix = fmt.Sprintf("%s: %s", prefix, err.prefix)
	}
	err.prefix = prefix
	return err
}

// Mark takes an error and sets the stack trace from the point it was called,
// overriding any previous stack trace that may have been set. The skip parameter
// indicates how far up the stack to start the stacktrace. 0 is from the current
// call, 1 from its caller, etc.
//
// Marking an *Error returns a new Error that wraps it (Unwrap returns the
// original) and carries the same code, messages, details and log fields.
//
//go:noinline
func Mark(e interface{}, skip int) *Error {
	if err, ok := e.(*Error); ok {
		return &Error{
			// The original is wrapped whole, so its prefix is already part of
			// Err.Error() and must not be copied (it would be printed twice).
			Err:                    err,
			stack:                  capture(1 + skip),
			code:                   err.code,
			details:                slices.Clone(err.details),
			httpStatusCode:         err.httpStatusCode,
			userPresentableMessage: err.userPresentableMessage,
			logFields:              maps.Clone(err.logFields),
		}
	}

	// If the error is not an `Error`, we can just use wrap.
	return Wrap(e, 1+skip)
}

// WithUserPresentableMessage takes an error message and adds a public message
// to it. If the error is not already an `Error`, it will be wrapped in one. The
// user presentable message is what Prefab will return to the client.
func WithUserPresentableMessage(err error, userPresentableMessage string, args ...any) *Error {
	return Wrap(err, 1).WithUserPresentableMessage(userPresentableMessage, args...)
}

// WithCode takes an error and adds a gRPC status code to it. If the error is
// not already an `Error`, it will be wrapped in one.
func WithCode(err error, code codes.Code) *Error {
	return Wrap(err, 1).WithCode(code)
}

// WithHTTPStatusCode takes an error and adds an explicit HTTP status code to
// it, overriding the HTTP status mapped from the gRPC code.
func WithHTTPStatusCode(err error, code int) *Error {
	return Wrap(err, 1).WithHTTPStatusCode(code)
}

// WithDetails takes an error and adds gRPC details to it. If the error is
// not already an `Error`, it will be wrapped in one.
func WithDetails(err error, details ...protoiface.MessageV1) *Error {
	return Wrap(err, 1).WithDetails(details...)
}

// WithLogField takes an error and adds a log field to it. If the error is
// not already an `Error`, it will be wrapped in one. The field will be unpacked
// by the logging middleware when this error is logged.
func WithLogField(err error, key string, value interface{}) *Error {
	return Wrap(err, 1).WithLogField(key, value)
}

// WithLogFields takes an error and adds multiple log fields to it. If the error
// is not already an `Error`, it will be wrapped in one. The fields will be
// unpacked by the logging middleware when this error is logged.
func WithLogFields(err error, fields map[string]interface{}) *Error {
	return Wrap(err, 1).WithLogFields(fields)
}

// Errorf creates a new error with the given message. You can use it
// as a drop-in replacement for fmt.Errorf() to provide descriptive
// errors in return values.
func Errorf(format string, a ...interface{}) error {
	return Wrap(fmt.Errorf(format, a...), 1)
}

// Codef creates a new error with the given message and status code.
func Codef(code codes.Code, format string, a ...interface{}) error {
	return newC(fmt.Errorf(format, a...), code, 1)
}

// Error returns the underlying error's message.
func (err *Error) Error() string {
	msg := err.Err.Error()
	if err.prefix != "" {
		msg = fmt.Sprintf("%s: %s", err.prefix, msg)
	}
	return msg
}

// Stack returns the callstack formatted the same way that go does
// in runtime/debug.Stack().
func (err *Error) Stack() []byte {
	buf := bytes.Buffer{}

	for _, frame := range err.StackFrames() {
		buf.WriteString(frame.String())
	}

	return buf.Bytes()
}

// Callers satisfies the bugsnag ErrorWithCallerS() interface
// so that the stack can be read out.
func (err *Error) Callers() []uintptr {
	return err.stack.callers()
}

// ErrorStack returns a string that contains both the
// error message and the callstack.
func (err *Error) ErrorStack() string {
	return err.TypeName() + " " + err.Error() + "\n" + string(err.Stack())
}

// StackFrames returns an array of frames containing information about the
// stack. The frames are resolved on first use and cached; it is safe to call
// from multiple goroutines. The returned slice must not be modified.
func (err *Error) StackFrames() []StackFrame {
	return err.stack.stackFrames()
}

// MinimalStack returns a minimal stack trace suitable for printing in logs.
func (err *Error) MinimalStack(skip, length int) []string {
	frames := err.StackFrames()
	trace := []string{}
	for i := skip; i < len(frames) && i < skip+length; i++ {
		trace = append(trace, fmt.Sprintf("%s:%d", frames[i].File, frames[i].LineNumber))
	}
	return trace
}

// TypeName returns the type this error. e.g. *errors.stringError.
func (err *Error) TypeName() string {
	var up uncaughtPanicError
	if As(err, &up) {
		return "panic"
	}
	return reflect.TypeOf(err.Err).String()
}

// Unwrap the error (implements api for As function).
func (err *Error) Unwrap() error {
	return err.Err
}

// Code returns the gRPC status code associated with the error.
func (err *Error) Code() codes.Code {
	return err.code
}

// Append returns a copy of the error with a message appended to the wrapped
// error. The receiver is not modified.
func (err *Error) Append(str string) *Error {
	c := err.clone()
	c.Err = fmt.Errorf("%w: %s", err.Err, str)
	return c
}

// WithCode returns a copy of the error with the gRPC status code set. The
// receiver is not modified.
func (err *Error) WithCode(code codes.Code) *Error {
	c := err.clone()
	c.code = code
	return c
}

// Details returns the gRPC details associated with the error. The slice is a
// copy; the messages in it are shared and must not be modified.
func (err *Error) Details() []protoiface.MessageV1 {
	return slices.Clone(err.details)
}

// WithDetails returns a copy of the error with the gRPC details added. The
// receiver is not modified.
func (err *Error) WithDetails(details ...protoiface.MessageV1) *Error {
	c := err.clone()
	c.details = append(c.details, details...)
	return c
}

// HTTPStatusCode returns the HTTP status code that should be returned to the
// client. If a code is set, it will be used, otherwise a default will be
// returned based on the gRPC code.
func (err *Error) HTTPStatusCode() int {
	if err.httpStatusCode != 0 {
		return err.httpStatusCode
	}
	switch err.code {
	case codes.OK:
		return http.StatusOK
	case codes.InvalidArgument, codes.OutOfRange:
		return http.StatusBadRequest
	case codes.DeadlineExceeded:
		return http.StatusGatewayTimeout
	case codes.NotFound:
		return http.StatusNotFound
	case codes.AlreadyExists:
		return http.StatusConflict
	case codes.PermissionDenied:
		return http.StatusForbidden
	case codes.Unauthenticated:
		return http.StatusUnauthorized
	case codes.ResourceExhausted:
		return http.StatusTooManyRequests
	case codes.FailedPrecondition:
		return http.StatusPreconditionFailed
	case codes.Unimplemented:
		return http.StatusNotImplemented
	case codes.Unavailable:
		return http.StatusServiceUnavailable

	case codes.Canceled, codes.Unknown, codes.Aborted, codes.Internal, codes.DataLoss:
		return http.StatusInternalServerError
	}

	return http.StatusInternalServerError
}

// WithHTTPStatusCode returns a copy of the error with the HTTP status code
// that should be returned to the client. The receiver is not modified.
func (err *Error) WithHTTPStatusCode(code int) *Error {
	c := err.clone()
	c.httpStatusCode = code
	return c
}

// UserPresentableMessage returns the error string that should be returned to
// the client.
func (err *Error) UserPresentableMessage() string {
	if err.userPresentableMessage != "" {
		return err.userPresentableMessage
	}
	return err.Error()
}

// WithUserPresentableMessage returns a copy of the error with the error string
// that should be returned to the client. The receiver is not modified.
func (err *Error) WithUserPresentableMessage(userPresentableMessage string, args ...any) *Error {
	c := err.clone()
	c.userPresentableMessage = fmt.Sprintf(userPresentableMessage, args...)
	return c
}

// GRPCStatus returns a gRPC status object for the error.
func (err *Error) GRPCStatus() *status.Status {
	st := status.New(err.Code(), err.UserPresentableMessage())
	if len(err.details) > 0 {
		st, _ = st.WithDetails(err.details...)
	}
	return st
}

// WithLogField returns a copy of the error with a log field added, which will
// be unpacked by the logging middleware when the error is logged. The field
// will be added to structured logs alongside the standard error fields
// (error.type, error.message, etc.). The receiver is not modified.
func (err *Error) WithLogField(key string, value interface{}) *Error {
	c := err.clone()
	if c.logFields == nil {
		c.logFields = make(map[string]interface{})
	}
	c.logFields[key] = value
	return c
}

// WithLogFields returns a copy of the error with multiple log fields added,
// which will be unpacked by the logging middleware when the error is logged.
// The receiver is not modified.
func (err *Error) WithLogFields(fields map[string]interface{}) *Error {
	c := err.clone()
	if c.logFields == nil {
		c.logFields = make(map[string]interface{}, len(fields))
	}
	maps.Copy(c.logFields, fields)
	return c
}

// LogFields returns the log fields attached to this error. Returns nil if no
// fields have been added. The map is a copy.
func (err *Error) LogFields() map[string]interface{} {
	return maps.Clone(err.logFields)
}

// Code returns a gRPC status code for an error. If the error is nil, it returns
// codes.OK. If error exposes a `Code()` method, it is returned. Otherwise
// codes.Internal is returned.
func Code(err error) codes.Code {
	if err == nil {
		return codes.OK
	}
	var e *Error
	if ok := As(err, &e); ok {
		return e.Code()
	}
	if e, ok := err.(codedError); ok {
		return e.Code()
	}
	return codes.Unknown
}

// HTTPStatusCode returns an HTTP status code for an error. If the error is nil,
// it returns http.StatusOK. If error exposes a `HTTPStatusCode()` method, it is
// returned. Otherwise http.StatusInternalServerError is returned.
func HTTPStatusCode(err error) int {
	if err == nil {
		return http.StatusOK
	}
	var e *Error
	if ok := As(err, &e); ok {
		return e.HTTPStatusCode()
	}
	if e, ok := err.(httpError); ok {
		return e.HTTPStatusCode()
	}
	return http.StatusInternalServerError
}

type codedError interface {
	Code() codes.Code
}

type httpError interface {
	HTTPStatusCode() int
}
