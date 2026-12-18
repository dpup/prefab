package prefab

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

func TestTLSInfo_names(t *testing.T) {
	hybrid := TLSInfo{Version: tls.VersionTLS13, Group: tls.X25519MLKEM768}
	assert.Equal(t, "1.3", hybrid.VersionName())
	assert.Equal(t, "X25519MLKEM768", hybrid.GroupName())
	assert.True(t, hybrid.HybridPostQuantum())
	assert.True(t, TLSInfo{Version: tls.VersionTLS13, Group: tls.SecP256r1MLKEM768}.HybridPostQuantum())
	assert.True(t, TLSInfo{Version: tls.VersionTLS13, Group: tls.SecP384r1MLKEM1024}.HybridPostQuantum())

	classical := TLSInfo{Version: tls.VersionTLS12, Group: tls.X25519}
	assert.Equal(t, "1.2", classical.VersionName())
	assert.Equal(t, "X25519", classical.GroupName())
	assert.False(t, classical.HybridPostQuantum())
	// The hybrid groups only exist in TLS 1.3: anything else is not a
	// handshake that happened, and is not vouched for.
	for _, g := range []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024} {
		assert.False(t, TLSInfo{Version: tls.VersionTLS12, Group: g}.HybridPostQuantum())
		assert.False(t, TLSInfo{Group: g}.HybridPostQuantum())
	}
	assert.False(t, TLSInfo{Version: tls.VersionTLS13, Group: tls.CurveP256}.HybridPostQuantum())

	// Legacy RSA key exchange, and the zero value.
	assert.Equal(t, "none", TLSInfo{Version: tls.VersionTLS12}.GroupName())
	assert.False(t, TLSInfo{}.HybridPostQuantum())

	_, ok := TLSInfoFromContext(context.Background())
	assert.False(t, ok)
}

func TestTLSForwarder_decode(t *testing.T) {
	f, other := newTLSForwarder(), newTLSForwarder()
	require.Len(t, f.token, 32)
	require.NotEqual(t, f.token, other.token)

	want := TLSInfo{Version: tls.VersionTLS13, Group: tls.X25519MLKEM768}
	ctx := context.WithValue(context.Background(), tlsInfoKey{}, want)
	got, ok := f.decode(f.encode(ctx))
	assert.True(t, ok)
	assert.Equal(t, want, got)

	// A context without TLS info is forwarded as "nothing to report".
	_, ok = f.decode(f.encode(context.Background()))
	assert.False(t, ok)

	for _, v := range []string{
		"",
		"772 4588",
		" 772 4588",
		other.token + " 772 4588",
		f.token[:31] + " 772 4588",
		f.token + "0 772 4588",
		strings.ToUpper(f.token) + "X 772 4588",
		f.token + " 772 4588 1",
		f.token + "  772 4588",
		f.token + "\t772\t4588",
		f.token,
		// The right token with values that do not parse.
		f.token + " x 4588", f.token + " 772 x", f.token + " 70000 1", f.token + " 772 70000", f.token + " -1 1", f.token + " 0 4588",
	} {
		_, ok = f.decode(v)
		assert.False(t, ok, "%q", v)
	}
}

// The Gateway's interceptors replace the key: a value that was already in the
// outgoing metadata does not travel next to the real one.
func TestTLSForwarder_outgoingContextReplacesKey(t *testing.T) {
	f := newTLSForwarder()
	want := TLSInfo{Version: tls.VersionTLS12, Group: tls.X25519}
	ctx := context.WithValue(context.Background(), tlsInfoKey{}, want)
	ctx = metadata.AppendToOutgoingContext(ctx, "prefab-gateway-tls", "x", "other", "kept", "Prefab-Gateway-Tls", "y")

	md, _ := metadata.FromOutgoingContext(f.outgoingContext(ctx))
	assert.Equal(t, []string{f.encode(ctx)}, md.Get(tlsForwardHeader))
	assert.Equal(t, []string{"kept"}, md.Get("other"))
	// The caller's context is not modified.
	orig, _ := metadata.FromOutgoingContext(ctx)
	assert.Equal(t, []string{"x", "y"}, orig.Get(tlsForwardHeader))

	// Without any outgoing metadata.
	md, _ = metadata.FromOutgoingContext(f.outgoingContext(context.Background()))
	assert.Len(t, md.Get(tlsForwardHeader), 1)
}

// The key cannot be allow-listed as a Grpc-Metadata-* header, which would let
// a client put a value under it on the Gateway's loopback connection.
func TestTLSInfo_forwardKeyCannotBeAllowListed(t *testing.T) {
	for _, h := range []string{"Grpc-Metadata-Prefab-Gateway-Tls", "grpc-metadata-prefab-gateway-tls", " Grpc-Metadata-PREFAB-GATEWAY-TLS "} {
		assert.Panics(t, func() { New(WithCSRFSigningKey(gwTestKey), WithIncomingHeaders(h)) }, h)
	}
	// As a plain header it is forwarded under another key (pf-header-*), and
	// is removed from the request before the Gateway sees it in any case.
	assert.NotPanics(t, func() { New(WithCSRFSigningKey(gwTestKey), WithIncomingHeaders("Prefab-Gateway-Tls")) })
}

// requestLogs returns the request logs ("finished call") for a method.
func requestLogs(l *recLogger, fullMethod string) []recEntry {
	l.sink.mu.Lock()
	defer l.sink.mu.Unlock()
	var out []recEntry
	for _, e := range l.sink.entries {
		if e.name == fullMethod && strings.Contains(e.msg, "finished call") {
			out = append(out, e)
		}
	}
	return out
}

// tlsSeen is what a handler observed for one request.
type tlsSeen struct {
	info      TLSInfo
	ok        bool
	forwarded []string // values of the internal header, as seen in metadata
}

type tlsRecorder struct {
	mu   sync.Mutex
	last map[string]tlsSeen // by full method
}

func (r *tlsRecorder) observe(ctx context.Context, method string) {
	seen := tlsSeen{}
	seen.info, seen.ok = TLSInfoFromContext(ctx)
	md, _ := metadata.FromIncomingContext(ctx)
	seen.forwarded = md.Get(tlsForwardHeader)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.last[method] = seen
}

// take returns and clears the observation for a method.
func (r *tlsRecorder) take(t *testing.T, method string) tlsSeen {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	seen, found := r.last[method]
	require.True(t, found, "no call to %s was observed", method)
	delete(r.last, method)
	return seen
}

func (r *tlsRecorder) unary(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
	r.observe(ctx, info.FullMethod)
	return handler(ctx, req)
}

func (r *tlsRecorder) stream(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
	r.observe(ss.Context(), info.FullMethod)
	return handler(srv, ss)
}

const (
	tlsTestUnary  = "/" + gwTestService + "/Off"
	tlsTestStream = "/prefabtest.TLSInfo/Watch"
)

var tlsTestStreamDesc = &grpc.ServiceDesc{
	ServiceName: "prefabtest.TLSInfo",
	HandlerType: (*any)(nil),
	Streams: []grpc.StreamDesc{{
		StreamName:    "Watch",
		ServerStreams: true,
		Handler: func(_ any, ss grpc.ServerStream) error {
			if err := ss.RecvMsg(new(emptypb.Empty)); err != nil {
				return err
			}
			return ss.SendMsg(wrapperspb.String("ok"))
		},
	}},
}

// tlsTestSSEStarter opens the Watch stream for an SSE endpoint, as generated
// client code would.
func tlsTestSSEStarter(ctx context.Context, _ map[string]string, cc grpc.ClientConnInterface) (ClientStream[*wrapperspb.StringValue], error) {
	cs, err := cc.NewStream(ctx, &grpc.StreamDesc{ServerStreams: true}, tlsTestStream)
	if err != nil {
		return nil, err
	}
	if err := cs.SendMsg(&emptypb.Empty{}); err != nil {
		return nil, err
	}
	if err := cs.CloseSend(); err != nil {
		return nil, err
	}
	return &tlsTestSSEStream{ClientStream: cs}, nil
}

type tlsTestSSEStream struct{ grpc.ClientStream }

func (s *tlsTestSSEStream) Recv() (*wrapperspb.StringValue, error) {
	out := new(wrapperspb.StringValue)
	if err := s.RecvMsg(out); err != nil {
		return nil, err
	}
	return out, nil
}

type tlsTestEnv struct {
	*gwTestEnv
	rec  *tlsRecorder
	logs *recLogger
	pool *x509.CertPool
}

func startTLSInfoServer(t *testing.T, opts ...ServerOption) *tlsTestEnv {
	t.Helper()
	rec := &tlsRecorder{last: map[string]tlsSeen{}}
	logger := newRecLogger()
	plain := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		info, ok := TLSInfoFromContext(r.Context())
		_, _ = fmt.Fprintf(w, "%v %s %s %d", ok, info.VersionName(), info.GroupName(), len(r.Header.Values(tlsForwardHeader)))
	})
	e := &tlsTestEnv{rec: rec, logs: logger}
	e.gwTestEnv = startGWTestServer(t, append([]ServerOption{
		WithLogger(logger),
		WithGRPCInterceptors(rec.unary, rec.stream),
		WithGRPCService(tlsTestStreamDesc, struct{}{}),
		WithHTTPHandler("/plain", plain),
		WithSSEStream("/sse/tls", tlsTestSSEStarter),
	}, opts...)...)
	if e.server.certFile != "" {
		pemBytes, err := os.ReadFile(e.server.certFile)
		require.NoError(t, err)
		e.pool = x509.NewCertPool()
		require.True(t, e.pool.AppendCertsFromPEM(pemBytes))
	}
	return e
}

// tlsConfig returns a client config that trusts the test server. A nil
// template is a default Go client.
func (e *tlsTestEnv) tlsConfig(tmpl *tls.Config) *tls.Config {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if tmpl != nil {
		cfg = tmpl.Clone()
	}
	cfg.RootCAs = e.pool
	return cfg
}

func (e *tlsTestEnv) get(t *testing.T, cfg *tls.Config, path string, headers map[string]string) string {
	t.Helper()
	client := &http.Client{Timeout: 5 * time.Second}
	if e.pool != nil {
		tr := &http.Transport{TLSClientConfig: e.tlsConfig(cfg), ForceAttemptHTTP2: true}
		defer tr.CloseIdleConnections()
		client.Transport = tr
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, e.base+path, nil)
	require.NoError(t, err)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode, "body: %s", body)
	return string(body)
}

// dial opens a direct gRPC connection, as a gRPC client of the server would.
func (e *tlsTestEnv) dial(t *testing.T, cfg *tls.Config) *grpc.ClientConn {
	t.Helper()
	creds := insecure.NewCredentials()
	if e.pool != nil {
		creds = credentials.NewTLS(e.tlsConfig(cfg))
	}
	conn, err := grpc.NewClient(e.addr, grpc.WithTransportCredentials(creds))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func callUnary(ctx context.Context, t *testing.T, conn *grpc.ClientConn) {
	t.Helper()
	require.NoError(t, conn.Invoke(ctx, tlsTestUnary, &emptypb.Empty{}, new(wrapperspb.StringValue)))
}

func callStream(ctx context.Context, t *testing.T, conn *grpc.ClientConn) {
	t.Helper()
	cs, err := conn.NewStream(ctx, &grpc.StreamDesc{ServerStreams: true}, tlsTestStream)
	require.NoError(t, err)
	require.NoError(t, cs.SendMsg(&emptypb.Empty{}))
	require.NoError(t, cs.CloseSend())
	out := new(wrapperspb.StringValue)
	require.NoError(t, cs.RecvMsg(out))
	require.ErrorIs(t, cs.RecvMsg(out), io.EOF)
}

func skipIfHybridDisabled(t *testing.T) {
	t.Helper()
	if g := os.Getenv("GODEBUG"); strings.Contains(g, "tlsmlkem=0") || strings.Contains(g, "fips140=only") {
		t.Skipf("hybrid key exchange disabled by GODEBUG=%s", g)
	}
}

// requireRequestLog checks the request log of the most recent call to method:
// one line, carrying the TLS fields (or none of them when want is nil).
func requireRequestLog(t *testing.T, logs *recLogger, method string, want *TLSInfo) {
	t.Helper()
	// The request log is written after the response has been sent.
	var entries []recEntry
	require.Eventually(t, func() bool {
		entries = requestLogs(logs, method)
		return len(entries) > 0
	}, 5*time.Second, 5*time.Millisecond, "no request log for %s", method)
	require.Len(t, entries, 1)
	fields := entries[0].fields
	if want == nil {
		assert.NotContains(t, fields, LogFieldTLSVersion)
		assert.NotContains(t, fields, LogFieldTLSGroup)
		return
	}
	assert.Equal(t, want.VersionName(), fields[LogFieldTLSVersion])
	assert.Equal(t, want.GroupName(), fields[LogFieldTLSGroup])
}

// Real handshakes against a prefab server that terminates TLS: what the client
// negotiated is what handlers and the request log report, for direct gRPC
// calls (unary and streaming), calls through the Gateway, and plain HTTP
// handlers.
func TestTLSInfo_reportsNegotiatedParameters(t *testing.T) {
	skipIfHybridDisabled(t)
	certFile, keyFile := writeTestCert(t)
	// TLS 1.2 is allowed explicitly, so the test does not depend on the default.
	e := startTLSInfoServer(t, WithTLS(certFile, keyFile), WithTLSMinVersion(tls.VersionTLS12))

	clients := []struct {
		name   string
		cfg    *tls.Config
		want   TLSInfo
		hybrid bool
		// The group is whichever classical curve Go picks.
		anyClassical bool
	}{
		{
			name:   "default Go client",
			want:   TLSInfo{Version: tls.VersionTLS13, Group: tls.X25519MLKEM768},
			hybrid: true,
		},
		{
			name: "TLS 1.3 client restricted to a classical curve",
			cfg:  &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519}},
			want: TLSInfo{Version: tls.VersionTLS13, Group: tls.X25519},
		},
		{
			name: "TLS 1.3 client that only offers P-256",
			cfg:  &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.CurveP256}},
			want: TLSInfo{Version: tls.VersionTLS13, Group: tls.CurveP256},
		},
		{
			// One curve, because which classical curve Go prefers depends on
			// the release and on GODEBUG.
			name: "TLS 1.2 client",
			cfg:  &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12, CurvePreferences: []tls.CurveID{tls.X25519}},
			want: TLSInfo{Version: tls.VersionTLS12, Group: tls.X25519},
		},
		{
			// A default Go client held to TLS 1.2: some classical curve.
			name:         "TLS 1.2 client with default curves",
			cfg:          &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12},
			want:         TLSInfo{Version: tls.VersionTLS12},
			anyClassical: true,
		},
	}
	for _, c := range clients {
		t.Run(c.name, func(t *testing.T) {
			check := func(t *testing.T, method string) {
				t.Helper()
				seen := e.rec.take(t, method)
				require.True(t, seen.ok)
				want := c.want
				if c.anyClassical {
					assert.Contains(t, []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}, seen.info.Group)
					want.Group = seen.info.Group
				}
				assert.Equal(t, want, seen.info)
				assert.Equal(t, c.hybrid, seen.info.HybridPostQuantum())
				assert.Empty(t, seen.forwarded, "internal header must not reach handlers")
				requireRequestLog(t, e.logs, method, &want)
			}

			t.Run("gateway", func(t *testing.T) {
				// The Gateway's own loopback connection negotiates the hybrid
				// group whatever the client did; the client's is reported.
				e.logs.reset()
				e.get(t, c.cfg, "/api/gwtest/off", nil)
				check(t, tlsTestUnary)
			})
			t.Run("direct gRPC unary", func(t *testing.T) {
				e.logs.reset()
				callUnary(t.Context(), t, e.dial(t, c.cfg))
				check(t, tlsTestUnary)
			})
			t.Run("direct gRPC stream", func(t *testing.T) {
				e.logs.reset()
				callStream(t.Context(), t, e.dial(t, c.cfg))
				check(t, tlsTestStream)
			})
			t.Run("SSE", func(t *testing.T) {
				// A real WithSSEStream endpoint: the stream is opened on the
				// server's shared loopback connection.
				e.logs.reset()
				assert.Contains(t, e.get(t, c.cfg, "/sse/tls", nil), "data: ")
				check(t, tlsTestStream)
			})
			t.Run("plain HTTP handler", func(t *testing.T) {
				got := e.get(t, c.cfg, "/plain", nil)
				if c.anyClassical {
					assert.Regexp(t, `^true 1\.2 (X25519|CurveP\d+) 0$`, got)
					return
				}
				assert.Equal(t, fmt.Sprintf("true %s %s 0", c.want.VersionName(), c.want.GroupName()), got)
			})
		})
	}

	// Streams opened on the Gateway's connection (streaming Gateway methods
	// and SSE) forward the client's parameters like unary calls do.
	t.Run("stream on the gateway connection", func(t *testing.T) {
		_, _, endpoint, opts := e.server.GatewayArgs()
		conn, err := grpc.NewClient(endpoint, opts...)
		require.NoError(t, err)
		defer conn.Close()

		want := TLSInfo{Version: tls.VersionTLS12, Group: tls.CurveP384}
		e.logs.reset()
		callStream(context.WithValue(t.Context(), tlsInfoKey{}, want), t, conn)
		seen := e.rec.take(t, tlsTestStream)
		require.True(t, seen.ok)
		assert.Equal(t, want, seen.info)
		assert.Empty(t, seen.forwarded)
		requireRequestLog(t, e.logs, tlsTestStream, &want)

		// A call that is not made on behalf of a TLS request reports nothing,
		// not the loopback connection's parameters.
		e.logs.reset()
		callStream(t.Context(), t, conn)
		assert.False(t, e.rec.take(t, tlsTestStream).ok)
		requireRequestLog(t, e.logs, tlsTestStream, nil)

		e.logs.reset()
		callUnary(t.Context(), t, conn)
		assert.False(t, e.rec.take(t, tlsTestUnary).ok)
		requireRequestLog(t, e.logs, tlsTestUnary, nil)
	})
}

// A client cannot use the internal forwarding header to misreport its own
// connection, and the header never reaches a handler.
func TestTLSInfo_forwardHeaderIsNotTrustedFromClients(t *testing.T) {
	skipIfHybridDisabled(t)
	certFile, keyFile := writeTestCert(t)
	e := startTLSInfoServer(t, WithTLS(certFile, keyFile))

	classical := &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519}}
	want := TLSInfo{Version: tls.VersionTLS13, Group: tls.X25519}
	hybrid := TLSInfo{Version: tls.VersionTLS13, Group: tls.X25519MLKEM768}
	token := e.server.tlsForwarder.token
	conn := e.dial(t, classical)

	forged := map[string][]string{
		"no token":      {"772 4588"},
		"wrong token":   {strings.Repeat("0", len(token)) + " 772 4588"},
		"token prefix":  {token[:len(token)-1] + " 772 4588"},
		"empty":         {""},
		"repeated":      {strings.Repeat("0", len(token)) + " 772 4588", strings.Repeat("0", len(token)) + " 772 4588"},
		"mixed case":    {strings.ToUpper(token) + "x 772 4588"},
		"says no TLS":   {strings.Repeat("0", len(token)) + " 0 0"},
		"token twice":   {token + " 772 4588", token + " 772 4588"},
		"token, then +": {token + " 772 4588", "x"},
	}
	for name, values := range forged {
		t.Run("gRPC/"+name, func(t *testing.T) {
			var kv []string
			for _, v := range values {
				kv = append(kv, tlsForwardHeader, v)
			}
			for _, key := range []string{tlsForwardHeader, "prefab-gateway-tls", "Prefab-Gateway-TLS"} {
				for i := 0; i < len(kv); i += 2 {
					kv[i] = key
				}
				// Nothing is reported: not the forged values, and not the
				// connection's own either, since a tampered header on a call
				// from the Gateway would make those the loopback connection's.
				e.logs.reset()
				callUnary(metadata.AppendToOutgoingContext(t.Context(), kv...), t, conn)
				seen := e.rec.take(t, tlsTestUnary)
				assert.False(t, seen.ok)
				assert.Equal(t, TLSInfo{}, seen.info)
				assert.Empty(t, seen.forwarded)
				requireRequestLog(t, e.logs, tlsTestUnary, nil)

				e.logs.reset()
				callStream(metadata.AppendToOutgoingContext(t.Context(), kv...), t, conn)
				seen = e.rec.take(t, tlsTestStream)
				assert.False(t, seen.ok)
				assert.Empty(t, seen.forwarded)
				requireRequestLog(t, e.logs, tlsTestStream, nil)
			}
		})
	}

	// The same through the Gateway and to a plain HTTP handler, where the
	// header arrives as an ordinary HTTP header: even the real token is not
	// honoured on a request that is not a gRPC call from the Gateway's client
	// (it would be replaced by the Gateway's own value in any case).
	for name, v := range map[string]string{"wrong token": "0 772 4588", "real token": token + " 772 4588"} {
		t.Run("HTTP/"+name, func(t *testing.T) {
			e.get(t, classical, "/api/gwtest/off", map[string]string{tlsForwardHeader: v})
			seen := e.rec.take(t, tlsTestUnary)
			require.True(t, seen.ok)
			assert.Equal(t, want, seen.info)
			assert.Empty(t, seen.forwarded)

			assert.Equal(t, "true 1.3 X25519 0", e.get(t, classical, "/plain", map[string]string{tlsForwardHeader: v}))
		})
	}

	// Sanity check of the mechanism itself: the value the Gateway would send
	// is what makes the difference.
	callUnary(metadata.AppendToOutgoingContext(t.Context(), tlsForwardHeader, token+" 772 4588"), t, conn)
	seen := e.rec.take(t, tlsTestUnary)
	require.True(t, seen.ok)
	assert.Equal(t, hybrid, seen.info)
	assert.Empty(t, seen.forwarded)

	// Without the header the client's own connection is reported.
	callUnary(t.Context(), t, conn)
	seen = e.rec.take(t, tlsTestUnary)
	require.True(t, seen.ok)
	assert.Equal(t, want, seen.info)

	// A value that reached the outgoing metadata of a call on the Gateway's
	// connection is replaced, so the client's parameters are still reported
	// (and not the loopback connection's, nor nothing).
	t.Run("stray value on the gateway connection", func(t *testing.T) {
		_, _, endpoint, opts := e.server.GatewayArgs()
		gwConn, err := grpc.NewClient(endpoint, opts...)
		require.NoError(t, err)
		defer gwConn.Close()

		client := TLSInfo{Version: tls.VersionTLS12, Group: tls.CurveP256}
		ctx := context.WithValue(t.Context(), tlsInfoKey{}, client)
		ctx = metadata.AppendToOutgoingContext(ctx, tlsForwardHeader, "x", tlsForwardHeader, token+" 772 4588")

		callUnary(ctx, t, gwConn)
		seen := e.rec.take(t, tlsTestUnary)
		require.True(t, seen.ok)
		assert.Equal(t, client, seen.info)
		assert.Empty(t, seen.forwarded)

		callStream(ctx, t, gwConn)
		seen = e.rec.take(t, tlsTestStream)
		require.True(t, seen.ok)
		assert.Equal(t, client, seen.info)
		assert.Empty(t, seen.forwarded)
	})
}

// A server without TLS reports nothing, in handlers and in the request log,
// whatever a client claims.
func TestTLSInfo_plainHTTPReportsNothing(t *testing.T) {
	e := startTLSInfoServer(t)
	require.Nil(t, e.server.tlsForwarder)
	conn := e.dial(t, nil)

	for name, ctx := range map[string]context.Context{
		"plain":  t.Context(),
		"forged": metadata.AppendToOutgoingContext(t.Context(), tlsForwardHeader, "0 772 4588"),
	} {
		t.Run(name, func(t *testing.T) {
			e.logs.reset()
			callUnary(ctx, t, conn)
			seen := e.rec.take(t, tlsTestUnary)
			assert.False(t, seen.ok)
			assert.Equal(t, TLSInfo{}, seen.info)
			assert.Empty(t, seen.forwarded)
			requireRequestLog(t, e.logs, tlsTestUnary, nil)

			e.logs.reset()
			callStream(ctx, t, conn)
			assert.False(t, e.rec.take(t, tlsTestStream).ok)
			requireRequestLog(t, e.logs, tlsTestStream, nil)
		})
	}

	t.Run("gateway", func(t *testing.T) {
		e.logs.reset()
		e.get(t, nil, "/api/gwtest/off", map[string]string{tlsForwardHeader: "0 772 4588", "X-Forwarded-Proto": "https"})
		seen := e.rec.take(t, tlsTestUnary)
		assert.False(t, seen.ok)
		assert.Empty(t, seen.forwarded)
		requireRequestLog(t, e.logs, tlsTestUnary, nil)
	})

	t.Run("plain HTTP handler", func(t *testing.T) {
		assert.Equal(t, "false 0x0000 none 0", e.get(t, nil, "/plain", map[string]string{tlsForwardHeader: "0 772 4588"}))
	})
}

// Reporting adds fields to the request log; it does not add log lines, and a
// connection that never sends a request logs nothing at all.
func TestTLSInfo_addsNoLogLines(t *testing.T) {
	certFile, keyFile := writeTestCert(t)
	e := startTLSInfoServer(t, WithTLS(certFile, keyFile))

	// Handshakes without a request.
	e.logs.reset()
	for range 5 {
		var d tls.Dialer
		d.Config = e.tlsConfig(nil)
		c, err := d.DialContext(t.Context(), "tcp", e.addr)
		require.NoError(t, err)
		require.NoError(t, c.Close())
	}
	time.Sleep(50 * time.Millisecond)
	assert.False(t, e.logs.any(func(recEntry) bool { return true }), "a handshake alone must not log")

	// One request: nothing beyond the interceptor's request log (the
	// "started call" and "finished call" lines of the logging interceptor).
	conn := e.dial(t, nil)
	callUnary(t.Context(), t, conn) // Connection set-up is not what is measured.
	requireRequestLog(t, e.logs, tlsTestUnary, &TLSInfo{Version: tls.VersionTLS13, Group: tls.X25519MLKEM768})
	e.logs.reset()
	callUnary(t.Context(), t, conn)
	require.Eventually(t, func() bool { return len(requestLogs(e.logs, tlsTestUnary)) == 1 }, 5*time.Second, 5*time.Millisecond)
	e.logs.sink.mu.Lock()
	defer e.logs.sink.mu.Unlock()
	for _, entry := range e.logs.sink.entries {
		assert.Equal(t, tlsTestUnary, entry.name, "unexpected log line: %q", entry.msg)
		assert.Regexp(t, "started call|finished call", entry.msg)
	}
	assert.LessOrEqual(t, len(e.logs.sink.entries), 2)
}
