package errors

import (
	stderrors "errors"
	"fmt"
	"io"
	"runtime"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/runtime/protoiface"
)

// snapshot records everything observable about an error, so a test can assert
// that an operation on a derived error left the original untouched.
type snapshot struct {
	msg, presentable string
	code             codes.Code
	http             int
	details          int
	logFields        map[string]any
	inner            error
}

func snap(e *Error) snapshot {
	return snapshot{
		msg:         e.Error(),
		presentable: e.UserPresentableMessage(),
		code:        e.Code(),
		http:        e.HTTPStatusCode(),
		details:     len(e.Details()),
		logFields:   e.LogFields(),
		inner:       e.Err,
	}
}

// mutators lists every way of deriving an error from another one. Each must
// return a new *Error and leave its input unchanged.
var mutators = map[string]func(*Error) *Error{
	"Wrap":                       func(e *Error) *Error { return Wrap(e, 0) },
	"WrapPrefix":                 func(e *Error) *Error { return WrapPrefix(e, "prefix", 0) },
	"Mark":                       func(e *Error) *Error { return Mark(e, 0) },
	"Append":                     func(e *Error) *Error { return e.Append("appended") },
	"WithCode":                   func(e *Error) *Error { return e.WithCode(codes.Internal) },
	"WithDetails":                func(e *Error) *Error { return e.WithDetails(&errdetails.ErrorInfo{Reason: "r"}) },
	"WithHTTPStatusCode":         func(e *Error) *Error { return e.WithHTTPStatusCode(418) },
	"WithUserPresentableMessage": func(e *Error) *Error { return e.WithUserPresentableMessage("alice may not read %d", 991) },
	"WithLogField":               func(e *Error) *Error { return e.WithLogField("user", "alice") },
	"WithLogFields":              func(e *Error) *Error { return e.WithLogFields(map[string]any{"user": "alice"}) },
	"pkg WithCode":               func(e *Error) *Error { return WithCode(e, codes.Internal) },
	"pkg WithDetails":            func(e *Error) *Error { return WithDetails(e, &errdetails.ErrorInfo{Reason: "r"}) },
	"pkg WithHTTPStatusCode":     func(e *Error) *Error { return WithHTTPStatusCode(e, 418) },
	"pkg WithUserPresentable":    func(e *Error) *Error { return WithUserPresentableMessage(e, "alice may not read 991") },
	"pkg WithLogField":           func(e *Error) *Error { return WithLogField(e, "user", "alice") },
	"pkg WithLogFields":          func(e *Error) *Error { return WithLogFields(e, map[string]any{"user": "alice"}) },
	"MaybeWrap": func(e *Error) *Error {
		var pe *Error
		_ = stderrors.As(MaybeWrap(e, 0), &pe)
		return pe
	},
	"NewC":                         func(e *Error) *Error { return NewC(e, codes.Internal) },
	"chain of everything":          chainAll,
	"chain of everything, twice":   func(e *Error) *Error { return chainAll(chainAll(e)) },
	"Wrap, Append, WithCode (hot)": func(e *Error) *Error { return Wrap(e, 0).Append("x").WithCode(codes.Unauthenticated) },
}

func chainAll(e *Error) *Error {
	return WrapPrefix(Wrap(e, 0), "p", 0).
		Append("a").
		WithCode(codes.DataLoss).
		WithDetails(&errdetails.ErrorInfo{Reason: "r"}).
		WithHTTPStatusCode(418).
		WithUserPresentableMessage("presentable").
		WithLogField("k", "v").
		WithLogFields(map[string]any{"k2": "v2"})
}

// sentinels returns fresh sentinel-like errors, some of which already carry
// details, log fields and a prefix (so that slices and maps exist to be
// shared by a careless copy).
func sentinels() map[string]*Error {
	return map[string]*Error{
		"plain": NewC("record not found", codes.NotFound),
		"decorated": WrapPrefix(io.ErrUnexpectedEOF, "sentinel", 0).
			WithCode(codes.PermissionDenied).
			WithDetails(&errdetails.ErrorInfo{Reason: "one"}, &errdetails.ErrorInfo{Reason: "two"}).
			WithLogField("origin", "sentinel").
			WithUserPresentableMessage("forbidden").
			WithHTTPStatusCode(451),
	}
}

func TestMutatorsCopy(t *testing.T) {
	for sname, s := range sentinels() {
		for mname, mutate := range mutators {
			t.Run(sname+"/"+mname, func(t *testing.T) {
				before := snap(s)

				a := mutate(s)
				b := mutate(s)

				assert.NotSame(t, s, a, "must return a new *Error, not the receiver")
				assert.NotSame(t, a, b, "each call must return a distinct *Error")
				assert.Equal(t, before, snap(s), "the original must be unchanged")
				assert.Equal(t, a.Error(), b.Error(), "repeating the operation must give the same message, not a longer one")

				require.ErrorIs(t, a, s, "stdlib errors.Is(derived, sentinel)")
				assert.True(t, Is(a, s), "errors.Is(derived, sentinel)")
				var target *Error
				require.ErrorAs(t, a, &target, "errors.As")
				assert.Same(t, a, target)
			})
		}
	}
}

// A slice with spare capacity or a shared map is the classic way for a copy to
// write through to the original. Derive twice from the same parent and check
// the siblings do not see each other's additions.
func TestSiblingCopiesDoNotShareState(t *testing.T) {
	parent := NewC("x", codes.NotFound).
		WithDetails(&errdetails.ErrorInfo{Reason: "base"}).
		WithLogField("base", 1)
	// Give the details slice spare capacity, as append would after growth.
	parent.details = append(make([]protoiface.MessageV1, 0, 8), parent.details...)

	a := parent.WithDetails(&errdetails.ErrorInfo{Reason: "a"}).WithLogField("who", "a")
	b := parent.WithDetails(&errdetails.ErrorInfo{Reason: "b"}).WithLogField("who", "b")

	require.Len(t, a.Details(), 2)
	require.Len(t, b.Details(), 2)
	assert.Equal(t, "a", a.Details()[1].(*errdetails.ErrorInfo).Reason) //nolint:errcheck,forcetypeassert // test
	assert.Equal(t, "b", b.Details()[1].(*errdetails.ErrorInfo).Reason) //nolint:errcheck,forcetypeassert // test
	assert.Equal(t, "a", a.LogFields()["who"])
	assert.Equal(t, "b", b.LogFields()["who"])
	assert.Len(t, parent.Details(), 1)
	assert.Equal(t, map[string]any{"base": 1}, parent.LogFields())
}

// The accessors hand out copies, so a caller cannot edit a sentinel through
// them either.
func TestAccessorsReturnCopies(t *testing.T) {
	s := NewC("x", codes.NotFound).
		WithDetails(&errdetails.ErrorInfo{Reason: "base"}).
		WithLogField("base", 1)

	s.LogFields()["injected"] = true
	s.Details()[0] = &errdetails.ErrorInfo{Reason: "replaced"}

	assert.Equal(t, map[string]any{"base": 1}, s.LogFields())
	assert.Equal(t, "base", s.Details()[0].(*errdetails.ErrorInfo).Reason) //nolint:errcheck,forcetypeassert // test

	// The map passed to WithLogFields is not retained.
	in := map[string]any{"a": 1}
	e := New("y").WithLogFields(in)
	in["a"] = 2
	in["b"] = 3
	assert.Equal(t, map[string]any{"a": 1}, e.LogFields())
}

// The finding: Wrap(sentinel, 0).Append(...) used to edit the sentinel, so its
// message grew with every failed request.
func TestWrapAppendDoesNotGrowSentinel(t *testing.T) {
	s := NewC("invalid_client", codes.Unauthenticated)
	seen := map[*Error]bool{s: true}
	for range 1000 {
		e := Wrap(s, 0).Append("client_id is required")
		require.False(t, seen[e], "Wrap().Append() returned a pointer it had returned before")
		seen[e] = true
		require.Equal(t, "invalid_client: client_id is required", e.Error())
		require.ErrorIs(t, e, s)
	}
	assert.Equal(t, "invalid_client", s.Error())
	require.NoError(t, stderrors.Unwrap(s.Err), "nothing was wrapped around the sentinel's inner error")
}

// The reviewer's lost-update stress: with in-place mutation the goroutines
// raced on the sentinel's Err field. Without -race, the observable property is
// that the sentinel is never written: it is byte-for-byte what it was.
func TestConcurrentDerivationLeavesSentinelUntouched(t *testing.T) {
	s := NewC("invalid_client", codes.Unauthenticated).WithLogField("base", 1)
	shallow := *s
	before := snap(s)

	const goroutines, iterations = 8, 300
	var wg sync.WaitGroup
	results := make([][]*Error, goroutines)
	for g := range goroutines {
		wg.Go(func() {
			for i := range iterations {
				e := Wrap(s, 0).
					Append("x").
					WithCode(codes.Internal).
					WithLogField("g", g).
					WithUserPresentableMessage("goroutine %d", g).
					WithDetails(&errdetails.ErrorInfo{Reason: "r"}).
					WithHTTPStatusCode(500 + g)
				_ = e.StackFrames()
				_ = s.StackFrames()
				_ = i
				results[g] = append(results[g], e)
			}
		})
	}
	wg.Wait()

	assert.Equal(t, shallow, *s, "no field of the sentinel may have been written")
	assert.Equal(t, before, snap(s))
	depth := 0
	for e := s.Err; e != nil; e = stderrors.Unwrap(e) {
		depth++
	}
	assert.Equal(t, 1, depth, "sentinel's inner error must not have been wrapped")

	for g, errs := range results {
		require.Len(t, errs, iterations)
		for _, e := range errs {
			require.Equal(t, "invalid_client: x", e.Error())
			require.Equal(t, fmt.Sprintf("goroutine %d", g), e.UserPresentableMessage())
			require.Equal(t, map[string]any{"base": 1, "g": g}, e.LogFields())
			require.Equal(t, 500+g, e.HTTPStatusCode())
			require.ErrorIs(t, e, s)
		}
	}
}

// One request must not be able to change what another request's error looks
// like by decorating a shared sentinel.
func TestSentinelPoisoning(t *testing.T) {
	t.Run("code", func(t *testing.T) {
		// Shape of a storage plugin returning Wrap(ErrNotFound, 0) and a caller
		// re-coding it as Internal.
		notFound := NewC("record not found", codes.NotFound)
		fromStore := Wrap(notFound, 0)
		_ = Wrap(fromStore, 0).Append("authorization check failed").WithCode(codes.Internal)
		_ = WithCode(notFound, codes.Internal)

		assert.Equal(t, codes.NotFound, notFound.Code())
		assert.Equal(t, codes.NotFound, fromStore.Code())
		assert.Equal(t, codes.NotFound, Code(Wrap(notFound, 0)), "a later request still gets NotFound")
		assert.Equal(t, "record not found", Wrap(notFound, 0).Error())
	})

	t.Run("user presentable message", func(t *testing.T) {
		forbidden := NewC("forbidden", codes.PermissionDenied)
		alice := WithUserPresentableMessage(forbidden, "alice@example.com may not read invoice 991")
		assert.Equal(t, "alice@example.com may not read invoice 991", alice.UserPresentableMessage())

		other := Mark(forbidden, 0)
		assert.NotContains(t, other.UserPresentableMessage(), "alice")
		assert.NotContains(t, other.GRPCStatus().Message(), "alice")
		assert.NotContains(t, forbidden.UserPresentableMessage(), "alice")
	})

	t.Run("log fields", func(t *testing.T) {
		s := NewC("x", codes.NotFound).WithLogField("a", 1)
		_ = Mark(s, 0).WithLogField("user", "alice")
		_ = Wrap(s, 0).WithLogField("user", "alice")
		_ = WithLogFields(s, map[string]any{"user": "alice"})
		_ = WrapPrefix(s, "p", 0).WithLogField("user", "alice")
		assert.Equal(t, map[string]any{"a": 1}, s.LogFields())
		assert.Equal(t, map[string]any{"a": 1}, Wrap(s, 0).LogFields())
	})

	t.Run("details", func(t *testing.T) {
		s := NewC("x", codes.NotFound)
		_ = Wrap(s, 0).WithDetails(&errdetails.ErrorInfo{Reason: "alice"})
		_ = WithDetails(s, &errdetails.ErrorInfo{Reason: "alice"})
		assert.Empty(t, s.Details())
		assert.Empty(t, s.GRPCStatus().Details())
	})

	t.Run("http status", func(t *testing.T) {
		s := NewC("x", codes.NotFound)
		_ = WithHTTPStatusCode(s, 500)
		assert.Equal(t, 404, s.HTTPStatusCode())
	})
}

// Memory held by a sentinel must not depend on how many requests failed with
// it (the reviewer measured 542 MiB after 5000 calls with in-place mutation).
func TestSentinelMemoryIsConstant(t *testing.T) {
	sentinel := NewC("identity not found", codes.Unauthenticated)
	var m0, m1 runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m0)
	for range 5000 {
		_ = Wrap(sentinel, 0).Append("authentication required to assume identity").WithCode(codes.Unauthenticated)
	}
	runtime.GC()
	runtime.ReadMemStats(&m1)

	assert.Equal(t, "identity not found", sentinel.Error())
	grew := int64(m1.HeapAlloc) - int64(m0.HeapAlloc)
	assert.Less(t, grew, int64(8<<20), "live heap grew by %d bytes after 5000 failures", grew)
	runtime.KeepAlive(sentinel)
}

func TestIdentity(t *testing.T) {
	a := NewC("not found", codes.NotFound)
	b := NewC("not found", codes.NotFound) // same text and code, different error
	fromA := chainAll(chainAll(a))
	fromB := chainAll(b)

	t.Run("derived matches its own sentinel only", func(t *testing.T) {
		require.ErrorIs(t, fromA, a)
		assert.True(t, Is(fromA, a))
		require.NotErrorIs(t, fromA, b, "same message, different sentinel")
		assert.False(t, Is(fromA, b))
		require.NotErrorIs(t, fromB, a)
		require.NotErrorIs(t, fromA, fromB)
		require.NotErrorIs(t, a, b)
	})

	t.Run("survives further wrapping", func(t *testing.T) {
		require.ErrorIs(t, fmt.Errorf("ctx: %w", fromA), a)
		require.ErrorIs(t, Mark(fromA, 0), a)
		require.ErrorIs(t, Mark(Mark(fromA, 0).Append("x"), 0).WithCode(codes.Internal), a)
		require.ErrorIs(t, NewC(fromA, codes.Internal), a)
		require.ErrorIs(t, stderrors.Join(io.EOF, fromA), a)
		require.NotErrorIs(t, fmt.Errorf("ctx: %w", fromA), b)
		require.NotErrorIs(t, Mark(fromA, 0), b)
	})

	t.Run("copies of one sentinel made by different requests match it", func(t *testing.T) {
		first := make(chan *Error, 1)
		go func() { first <- Wrap(a, 0).Append("request 1").WithLogField("req", 1) }()
		e1 := <-first
		e2 := Wrap(a, 0).Append("request 2").WithCode(codes.Internal)
		require.ErrorIs(t, e1, a)
		require.ErrorIs(t, e2, a)
		assert.NotSame(t, e1, e2)
		assert.NotEqual(t, e1.Error(), e2.Error())
	})

	t.Run("wrapped causes are still found", func(t *testing.T) {
		e := Wrap(io.ErrUnexpectedEOF, 0).Append("reading header").WithCode(codes.DataLoss)
		require.ErrorIs(t, e, io.ErrUnexpectedEOF)
		assert.Equal(t, io.ErrUnexpectedEOF, stderrors.Unwrap(stderrors.Unwrap(e)))
		require.NotErrorIs(t, e, io.EOF)

		var pe *Error
		require.ErrorAs(t, fmt.Errorf("outer: %w", e), &pe)
		assert.Same(t, e, pe)
		assert.Equal(t, codes.DataLoss, Code(fmt.Errorf("outer: %w", e)))
	})

	t.Run("non-Error and nil targets", func(t *testing.T) {
		var nilErr *Error
		assert.False(t, a.Is(nil))
		assert.False(t, a.Is(nilErr))
		assert.False(t, a.Is(io.EOF))
		require.NotErrorIs(t, fromA, nilErr)
		assert.True(t, a.Is(a))
	})

	t.Run("an Error built as a struct literal is its own identity", func(t *testing.T) {
		lit := &Error{Err: io.EOF}
		require.ErrorIs(t, lit.WithCode(codes.NotFound), lit)
		assert.Empty(t, lit.StackFrames())
		assert.Empty(t, lit.Callers())
		require.NotErrorIs(t, lit, a)
	})
}

func TestWrapKeepsOriginalStack(t *testing.T) {
	s := NewC("x", codes.NotFound)
	w := Wrap(s, 0).Append("y").WithCode(codes.Internal)
	assert.Equal(t, s.Callers(), w.Callers(), "copies keep the stack of the error they came from")
	assert.Equal(t, s.StackFrames(), w.StackFrames())

	m := Mark(s, 0)
	assert.NotEqual(t, s.Callers(), m.Callers(), "Mark records a new stack")
	assert.Contains(t, m.StackFrames()[0].File, "immutable_test.go")
	assert.Contains(t, New("z").StackFrames()[0].File, "immutable_test.go")
	assert.Contains(t, Wrap(io.EOF, 0).StackFrames()[0].File, "immutable_test.go")
	assert.Contains(t, WrapPrefix(io.EOF, "p", 0).StackFrames()[0].File, "immutable_test.go")
	assert.Contains(t, WithCode(io.EOF, codes.NotFound).StackFrames()[0].File, "immutable_test.go")
}

func TestStackFramesConcurrent(t *testing.T) {
	s := NewC("x", codes.NotFound)
	var wg sync.WaitGroup
	frames := make([][]StackFrame, 16)
	for i := range frames {
		wg.Go(func() { frames[i] = Wrap(s, 0).StackFrames() })
	}
	wg.Wait()
	for _, f := range frames {
		require.NotEmpty(t, f)
		assert.Equal(t, frames[0], f)
	}
}

func TestMarkDoesNotDuplicatePrefix(t *testing.T) {
	base := WrapPrefix(io.EOF, "p", 0)
	assert.Equal(t, "p: EOF", base.Error())
	assert.Equal(t, "p: EOF", Mark(base, 0).Error())
	assert.Equal(t, "p: EOF", Mark(Mark(base, 0), 0).Error())
	assert.Equal(t, "q: p: EOF", WrapPrefix(Mark(base, 0), "q", 0).Error())
	assert.Equal(t, "q: p: EOF", Mark(WrapPrefix(base, "q", 0), 0).Error())
	assert.Equal(t, "q: p: EOF: tail", Mark(WrapPrefix(base, "q", 0).Append("tail"), 0).Error())
}

func TestStackStartsAtCaller(t *testing.T) {
	for name, e := range map[string]error{
		"New":        New("x"),
		"NewC":       NewC("x", codes.NotFound),
		"Wrap":       Wrap(io.EOF, 0),
		"MaybeWrap":  MaybeWrap(io.EOF, 0),
		"WrapPrefix": WrapPrefix(io.EOF, "p", 0),
		"Mark":       Mark(New("x"), 0),
		"Mark plain": Mark(io.EOF, 0),
		"Errorf":     Errorf("x %d", 1),
		"Codef":      Codef(codes.NotFound, "x %d", 1),
		"WithCode":   WithCode(io.EOF, codes.NotFound),
	} {
		var pe *Error
		require.ErrorAs(t, e, &pe, name)
		top := pe.StackFrames()[0]
		assert.Contains(t, top.File, "immutable_test.go", name)
		assert.Equal(t, "TestStackStartsAtCaller", top.Name, name)
		assert.Equal(t, "github.com/dpup/prefab/errors", top.Package, name)
		assert.NotEmpty(t, pe.Callers(), name)
		assert.NotEmpty(t, pe.MinimalStack(0, 3), name)
	}
}
