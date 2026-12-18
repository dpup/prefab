package authz_test

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/dpup/prefab"
	"github.com/dpup/prefab/logging"
	"github.com/dpup/prefab/plugins/auth"
	"github.com/dpup/prefab/plugins/auth/fakeauth"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
)

// testServer is a real prefab server listening on a loopback port, so tests
// exercise the same interceptor chain, plugin wiring and gateway as production.
type testServer struct {
	conn    *grpc.ClientConn
	baseURL string
}

// startTestServer builds a server from opts (plus fakeauth), starts it and
// returns a gRPC client connection to it.
func startTestServer(t *testing.T, opts ...prefab.ServerOption) *testServer {
	t.Helper()

	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := ln.Addr().(*net.TCPAddr).Port
	require.NoError(t, ln.Close())

	ctx := logging.With(context.Background(), logging.NewDevLogger())
	all := append([]prefab.ServerOption{
		prefab.WithContext(ctx),
		prefab.WithHost("127.0.0.1"),
		prefab.WithPort(port),
		prefab.WithPlugin(fakeauth.Plugin()),
	}, opts...)
	s := prefab.New(all...)

	errCh := make(chan error, 1)
	go func() { errCh <- s.Start() }()

	addr := fmt.Sprintf("127.0.0.1:%d", port)
	deadline := time.Now().Add(5 * time.Second)
	for {
		select {
		case err := <-errCh:
			t.Fatalf("server failed to start: %v", err)
		default:
		}
		d := net.Dialer{Timeout: 100 * time.Millisecond}
		c, err := d.DialContext(t.Context(), "tcp", addr)
		if err == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("server did not start listening on %s: %v", addr, err)
		}
		time.Sleep(10 * time.Millisecond)
	}

	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() {
		conn.Close()
		_ = s.Shutdown()
	})
	return &testServer{conn: conn, baseURL: "http://" + addr}
}

// login returns an identity token for the given subject, issued by fakeauth.
func (ts *testServer) login(t *testing.T, subject string) string {
	t.Helper()
	return fakeauth.MustLogin(t.Context(), auth.NewAuthServiceClient(ts.conn), fakeauth.FakeOptions{
		ID:    subject,
		Email: subject + "@example.com",
	})
}

// as returns an outgoing context that authenticates with the token. An empty
// token gives an unauthenticated context.
func as(ctx context.Context, token string) context.Context {
	if token == "" {
		return ctx
	}
	return metadata.AppendToOutgoingContext(ctx, "authorization", token)
}

// metadataPairs appends outgoing metadata to the context.
func metadataPairs(ctx context.Context, kv ...string) context.Context {
	return metadata.AppendToOutgoingContext(ctx, kv...)
}
