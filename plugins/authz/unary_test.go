package authz_test

import (
	"context"
	"io"
	"net/http"
	"testing"

	"github.com/dpup/prefab"
	"github.com/dpup/prefab/logging"
	"github.com/dpup/prefab/plugins/auth"
	"github.com/dpup/prefab/plugins/authz"
	"github.com/dpup/prefab/plugins/authz/authztest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const panicSecret = "unary handler exploded: secret-internal-detail"

type panickingService struct {
	authztest.UnimplementedAuthzTestServiceServer
}

func (panickingService) NoPolicy(context.Context, *authztest.Request) (*authztest.Response, error) {
	panic(panicSecret)
}

// The text of a recovered panic is an internal detail. Neither gRPC clients
// nor Gateway clients may see it, for unary or streaming methods; they get a
// generic Internal error.
func TestPanicTextIsNotSentToClients(t *testing.T) {
	t.Run("unary", func(t *testing.T) {
		ts := startTestServer(t,
			prefab.WithPlugin(auth.Plugin()),
			prefab.WithGRPCService(&authztest.AuthzTestService_ServiceDesc, panickingService{}),
			prefab.WithGRPCGateway(authztest.RegisterAuthzTestServiceHandlerFromEndpoint),
		)

		t.Run("gRPC", func(t *testing.T) {
			_, err := authztest.NewAuthzTestServiceClient(ts.conn).NoPolicy(t.Context(), &authztest.Request{})
			require.Error(t, err)
			assert.Equal(t, codes.Internal, status.Code(err))
			assert.Equal(t, logging.PanicMessage, status.Convert(err).Message())
		})

		t.Run("gateway", func(t *testing.T) {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, ts.baseURL+"/api/no-policy", nil)
			require.NoError(t, err)
			res, err := http.DefaultClient.Do(req)
			require.NoError(t, err)
			defer res.Body.Close()
			body, err := io.ReadAll(res.Body)
			require.NoError(t, err)
			assert.Equal(t, http.StatusInternalServerError, res.StatusCode)
			assert.NotContains(t, string(body), "secret-internal-detail")
			assert.NotContains(t, string(body), "exploded")
			assert.Contains(t, string(body), logging.PanicMessage)
		})
	})

	t.Run("stream", func(t *testing.T) {
		f := startStreamServer(t,
			prefab.WithSSEStream("/sse/panic/{id}", watchStarter("Panic")),
		)

		t.Run("gRPC", func(t *testing.T) {
			_, err := f.call(t, t.Context(), "Panic", &authztest.Request{})
			require.Error(t, err)
			assert.Equal(t, codes.Internal, status.Code(err))
			assert.Equal(t, logging.PanicMessage, status.Convert(err).Message())
		})

		t.Run("gateway (SSE)", func(t *testing.T) {
			code, body, _ := sseGet(t, f.baseURL+"/sse/panic/1", nil)
			assert.Equal(t, http.StatusInternalServerError, code)
			assert.NotContains(t, body, "secret-internal-detail")
			assert.NotContains(t, body, "exploded")
		})
	})
}

// A unary method registered from a hand-written grpc.ServiceDesc has no proto
// descriptor. Looking up its options used to panic in the CSRF interceptor and
// in the authz interceptor on every call. Such a method has no options: CSRF
// runs in its default mode and authz treats it as unannotated, exactly as for
// streaming methods without a descriptor.
func TestUnaryMethodWithoutDescriptor(t *testing.T) {
	ran := 0
	desc := &grpc.ServiceDesc{
		ServiceName: "prefab.authz_test.NoDescriptor",
		HandlerType: (*any)(nil),
		Methods: []grpc.MethodDesc{{
			MethodName: "Do",
			Handler: func(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
				in := &authztest.Request{}
				if err := dec(in); err != nil {
					return nil, err
				}
				h := func(context.Context, any) (any, error) {
					ran++
					return &authztest.Response{}, nil
				}
				if interceptor == nil {
					return h(ctx, in)
				}
				return interceptor(ctx, in, &grpc.UnaryServerInfo{Server: srv, FullMethod: "/prefab.authz_test.NoDescriptor/Do"}, h)
			},
		}},
	}
	ts := startTestServer(t,
		prefab.WithPlugin(auth.Plugin()),
		prefab.WithPlugin(authz.Plugin()),
		prefab.WithGRPCService(desc, struct{}{}),
	)

	err := ts.conn.Invoke(t.Context(), "/prefab.authz_test.NoDescriptor/Do", &authztest.Request{}, &authztest.Response{})
	require.NoError(t, err, "a descriptor-less unary method must not panic in the interceptors")
	assert.Equal(t, 1, ran)

	// CSRF still applies in its default mode: a browser-style POST without a
	// token is rejected before the handler.
	browser := as(t.Context(), "")
	browser = metadataPairs(browser, "pf-http-method", "POST")
	err = ts.conn.Invoke(browser, "/prefab.authz_test.NoDescriptor/Do", &authztest.Request{}, &authztest.Response{})
	assert.Equal(t, codes.FailedPrecondition, status.Code(err), "got %v", err)
	assert.Equal(t, 1, ran)
}

func TestMethodOptions_NoDescriptor(t *testing.T) {
	require.NotPanics(t, func() {
		key, action, effect := authz.MethodOptions(&grpc.UnaryServerInfo{FullMethod: "/prefab.authz_test.NoDescriptor/Do"})
		assert.Equal(t, "*", key)
		assert.Empty(t, action)
		assert.Equal(t, authz.Deny, effect)
	})
}
