package logging

import (
	"context"
	"testing"

	"github.com/dpup/prefab/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type testServerStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s *testServerStream) Context() context.Context { return s.ctx }

func TestScopingStreamInterceptor(t *testing.T) {
	logger, obs := newTestLogger()
	ss := &testServerStream{ctx: With(t.Context(), logger)}
	info := &grpc.StreamServerInfo{FullMethod: "/service.Example/Stream"}

	err := scopingStreamInterceptor(nil, ss, info, func(_ any, stream grpc.ServerStream) error {
		Track(stream.Context(), "tracked", "value")
		Info(stream.Context(), "handler called")
		return nil
	})
	require.NoError(t, err)

	require.Equal(t, 1, obs.Len())
	entry := obs.All()[0]
	assert.Equal(t, "/service.Example/Stream", entry.LoggerName)
	assert.Equal(t, "value", entry.ContextMap()["tracked"])

	// The scope is per stream: tracked fields do not leak to the parent logger.
	Info(ss.ctx, "outside")
	assert.NotContains(t, obs.All()[1].ContextMap(), "tracked")
}

func TestErrorStreamInterceptor(t *testing.T) {
	logger, obs := newTestLogger()
	newStream := func() *testServerStream {
		return &testServerStream{ctx: With(t.Context(), logger)}
	}
	fields := func(ss *testServerStream) map[string]any {
		obs.TakeAll()
		Info(ss.ctx, "probe")
		return obs.All()[0].ContextMap()
	}

	t.Run("error is returned and tracked", func(t *testing.T) {
		ss := newStream()
		testErr := errors.NewC("stream failed", codes.InvalidArgument)
		err := errorStreamInterceptor(nil, ss, nil, func(any, grpc.ServerStream) error { return testErr })
		assert.Equal(t, testErr, err)
		assert.Equal(t, "stream failed", fields(ss)["error.message"])
	})

	t.Run("panic is recovered, converted to an error and tracked", func(t *testing.T) {
		ss := newStream()
		var err error
		require.NotPanics(t, func() {
			err = errorStreamInterceptor(nil, ss, nil, func(any, grpc.ServerStream) error { panic("stream panic") })
		})
		require.Error(t, err)
		// The client gets a generic Internal error; the panic text and stack go
		// to the log only.
		assert.Equal(t, codes.Internal, errors.Code(err))
		assert.Equal(t, PanicMessage, status.Convert(err).Message())
		assert.NotContains(t, err.Error(), "stream panic")
		f := fields(ss)
		assert.Equal(t, true, f["error.panic"])
		assert.Contains(t, f["error.message"], "stream panic")
		assert.Contains(t, f, "error.stack_trace")
	})

	t.Run("success tracks nothing", func(t *testing.T) {
		ss := newStream()
		err := errorStreamInterceptor(nil, ss, nil, func(any, grpc.ServerStream) error { return nil })
		require.NoError(t, err)
		assert.NotContains(t, fields(ss), "error.message")
	})
}

func TestStreamInterceptorChain(t *testing.T) {
	logger, obs := newTestLogger()
	ss := &testServerStream{ctx: With(t.Context(), logger)}
	info := &grpc.StreamServerInfo{FullMethod: "/service.Example/Stream"}

	var err error
	require.NotPanics(t, func() {
		err = StreamInterceptor()(nil, ss, info, func(_ any, stream grpc.ServerStream) error {
			Track(stream.Context(), "request.thing", 42)
			panic("boom")
		})
	})
	require.Error(t, err)

	// The call log entry carries the method scope, the tracked field and the
	// panic marker.
	var found bool
	for _, e := range obs.All() {
		m := e.ContextMap()
		if e.LoggerName == info.FullMethod && m["error.panic"] == true && m["request.thing"] == int64(42) {
			found = true
		}
	}
	assert.True(t, found, "expected a call log entry with tracked fields, got %v", obs.All())
}
