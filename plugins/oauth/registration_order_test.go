package oauth_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dpup/prefab"
	"github.com/dpup/prefab/plugins/auth"
	"github.com/dpup/prefab/plugins/auth/fakeauth"
	"github.com/dpup/prefab/plugins/oauth"
	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

// The tests in this file run a real prefab server and check what a handler
// sees for a request that carries an OAuth access token, on every request
// path the server has (unary gRPC, a streaming RPC, the gRPC gateway and a
// plain HTTP handler), with the oauth plugin registered after the auth plugin
// and before it. The order plugins are registered in must not change the
// answer: on v0.7.0, registering oauth first left the request authenticated
// as the token's user with no client ID and no scopes.

const (
	orderProbeService = "oauthordertest.Probe"
	orderProbeUnary   = "/" + orderProbeService + "/Unary"
	orderProbeStream  = "/" + orderProbeService + "/Stream"
	orderProbeWrite   = "/" + orderProbeService + "/Write"
)

// orderProbe is what a handler sees for a request.
type orderProbe struct {
	// IsOAuth is read before the identity is, which is the harder case: the
	// answer cannot rely on the identity extractors having run already.
	IsOAuth       bool     `json:"is_oauth"`
	ClientID      string   `json:"client_id"`
	Scopes        []string `json:"scopes"`
	Read          bool     `json:"read"`
	Write         bool     `json:"write"`
	RequireRead   string   `json:"require_read"`
	RequireOAuth  string   `json:"require_oauth"`
	Authenticated bool     `json:"authenticated"`
	Subject       string   `json:"subject"`
	Provider      string   `json:"provider"`
	IdentityErr   string   `json:"identity_err"`
	// IsOAuthAfter is read again once the identity has been resolved.
	IsOAuthAfter bool `json:"is_oauth_after"`
	// InjectorSawAuth is whether the request config injector of a plugin that
	// depends on the auth plugin found the auth plugin's context in place.
	InjectorSawAuth bool `json:"injector_saw_auth"`
	// HeldGuard is set on the stream only: the verdict of the README's scope
	// guard for a write, applied by a handler that took the caller's identity
	// when the stream opened and does not ask for it again.
	HeldGuard string `json:"held_guard"`
}

// heldWriteGuard is what a stream handler does that authenticated its caller
// when the stream opened and checks the scope of every message.
func heldWriteGuard(ctx context.Context, who auth.Identity, openErr error) string {
	if openErr != nil {
		return "UNAUTHENTICATED AT OPEN"
	}
	if oauth.IsOAuthRequest(ctx) && !oauth.HasScope(ctx, "write") {
		return "WRITE DENIED"
	}
	return "WRITE ALLOWED as " + who.Subject
}

// authDependentPlugin is a plugin that, like the oauth plugin on v0.7.0,
// depends on the auth plugin and reads the auth plugin's request context from
// its own request config injector.
type authDependentPlugin struct{}

type injectorSawAuthKey struct{}

// injectorProbeKey is the blocklist key authDependentPlugin asks about.
const injectorProbeKey = "auth-dependent-injector-probe"

func (authDependentPlugin) Name() string   { return "auth-dependent" }
func (authDependentPlugin) Deps() []string { return []string{auth.PluginName} }
func (authDependentPlugin) ServerOptions() []prefab.ServerOption {
	return []prefab.ServerOption{prefab.WithRequestConfig(func(ctx context.Context) context.Context {
		_, err := auth.IsBlocked(ctx, injectorProbeKey)
		return context.WithValue(ctx, injectorSawAuthKey{}, !errors.Is(err, auth.ErrNoBlocklist))
	})}
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func probeContext(ctx context.Context) orderProbe {
	p := orderProbe{
		IsOAuth:      oauth.IsOAuthRequest(ctx),
		ClientID:     oauth.OAuthClientIDFromContext(ctx),
		Scopes:       oauth.OAuthScopesFromContext(ctx),
		Read:         oauth.HasScope(ctx, "read"),
		Write:        oauth.HasScope(ctx, "write"),
		RequireRead:  errString(oauth.RequireScope(ctx, "read")),
		RequireOAuth: errString(oauth.RequireOAuth(ctx)),
	}
	p.InjectorSawAuth, _ = ctx.Value(injectorSawAuthKey{}).(bool)
	identity, err := auth.IdentityFromContext(ctx)
	p.Authenticated = err == nil
	p.Subject = identity.Subject
	p.Provider = identity.Provider
	p.IdentityErr = errString(err)
	p.IsOAuthAfter = oauth.IsOAuthRequest(ctx)
	return p
}

func probeJSON(ctx context.Context) *wrapperspb.StringValue {
	b, _ := json.Marshal(probeContext(ctx))
	return wrapperspb.String(string(b))
}

// writeRecorder counts what the guarded write handler did.
type writeRecorder struct {
	calls, denied, unauthenticated, writes atomic.Int64
}

func (r *writeRecorder) String() string {
	return fmt.Sprintf("calls=%d denied=%d unauthenticated=%d writes=%d",
		r.calls.Load(), r.denied.Load(), r.unauthenticated.Load(), r.writes.Load())
}

// guardedWrite is the README's guard for an endpoint first-party sessions may
// also use, then some work, then the identity, then the write. The work in
// between stands for validating input or loading the resource; the write
// does not consult the context.
func guardedWrite(ctx context.Context, rec *writeRecorder, gap time.Duration) error {
	rec.calls.Add(1)
	if oauth.IsOAuthRequest(ctx) && !oauth.HasScope(ctx, "write") {
		rec.denied.Add(1)
		return status.Error(codes.PermissionDenied, "missing write scope")
	}
	if gap > 0 {
		time.Sleep(gap)
	}
	if _, err := auth.IdentityFromContext(ctx); err != nil {
		rec.unauthenticated.Add(1)
		return err
	}
	rec.writes.Add(1)
	return nil
}

func writeGap(v string) time.Duration {
	us, _ := strconv.Atoi(v)
	return time.Duration(us) * time.Microsecond
}

var orderProbeDesc = &grpc.ServiceDesc{
	ServiceName: orderProbeService,
	HandlerType: (*any)(nil),
	Methods: []grpc.MethodDesc{{
		MethodName: "Unary",
		Handler: func(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
			in := new(emptypb.Empty)
			if err := dec(in); err != nil {
				return nil, err
			}
			h := func(ctx context.Context, _ any) (any, error) { return probeJSON(ctx), nil }
			if interceptor == nil {
				return h(ctx, in)
			}
			return interceptor(ctx, in, &grpc.UnaryServerInfo{Server: srv, FullMethod: orderProbeUnary}, h)
		},
	}, {
		MethodName: "Write",
		Handler: func(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
			in := new(emptypb.Empty)
			if err := dec(in); err != nil {
				return nil, err
			}
			h := func(ctx context.Context, _ any) (any, error) {
				gap := ""
				if v := metadata.ValueFromIncomingContext(ctx, "x-gap-us"); len(v) > 0 {
					gap = v[0]
				}
				rec, _ := srv.(*writeRecorder)
				return &emptypb.Empty{}, guardedWrite(ctx, rec, writeGap(gap))
			}
			if interceptor == nil {
				return h(ctx, in)
			}
			return interceptor(ctx, in, &grpc.UnaryServerInfo{Server: srv, FullMethod: orderProbeWrite}, h)
		},
	}},
	Streams: []grpc.StreamDesc{{
		StreamName:    "Stream",
		ServerStreams: true,
		ClientStreams: true,
		// Answers every message it receives with what the handler sees at
		// that moment, until the client closes the stream.
		Handler: func(_ any, stream grpc.ServerStream) error {
			who, openErr := auth.IdentityFromContext(stream.Context())
			for {
				if err := stream.RecvMsg(new(emptypb.Empty)); err != nil {
					if errors.Is(err, io.EOF) {
						return nil
					}
					return err
				}
				// The guard is evaluated before anything else asks for the
				// identity again at this point in time.
				held := heldWriteGuard(stream.Context(), who, openErr)
				for range 3 {
					probeContext(stream.Context())
				}
				probe := probeContext(stream.Context())
				probe.HeldGuard = held
				b, _ := json.Marshal(probe)
				if err := stream.SendMsg(wrapperspb.String(string(b))); err != nil {
					return err
				}
			}
		},
	}},
}

// registerOrderProbeGateway does by hand what generated gateway code does.
func registerOrderProbeGateway(ctx context.Context, mux *runtime.ServeMux, endpoint string, opts []grpc.DialOption) error {
	conn, err := grpc.NewClient(endpoint, opts...)
	if err != nil {
		return err
	}
	go func() {
		<-ctx.Done()
		_ = conn.Close()
	}()
	return mux.HandlePath(http.MethodGet, "/api/orderprobe", func(w http.ResponseWriter, r *http.Request, _ map[string]string) {
		_, marshaler := runtime.MarshalerForRequest(mux, r)
		rctx, err := runtime.AnnotateContext(r.Context(), mux, r, orderProbeUnary)
		if err != nil {
			runtime.HTTPError(r.Context(), mux, marshaler, w, r, err)
			return
		}
		out := new(wrapperspb.StringValue)
		if err := conn.Invoke(rctx, orderProbeUnary, &emptypb.Empty{}, out); err != nil {
			runtime.HTTPError(rctx, mux, marshaler, w, r, err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, out.GetValue())
	})
}

type orderServer struct {
	*e2eServer
	conn *grpc.ClientConn
	rec  *writeRecorder
	addr string
}

// The orders the plugins can be registered in. fakeauth depends on auth too,
// and is how the test signs a user in.
var registrationOrders = []struct {
	name       string
	oauthFirst bool
}{
	{"auth before oauth", false},
	{"oauth before auth", true},
}

// startOrderServer starts a server with the oauth plugin registered before or
// after the auth plugin. wrap, if given, wraps the blocklist the auth plugin
// uses.
func startOrderServer(t *testing.T, oauthFirst bool, wrap func(auth.Blocklist) auth.Blocklist) *orderServer {
	t.Helper()
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln.Addr().String()

	s := &e2eServer{base: "http://" + addr, blocklist: &e2eBlocklist{blocked: map[string]bool{}}}
	s.plugin = oauth.NewBuilder().
		WithClient(oauth.Client{ID: "third", Secret: "third-secret", Name: "Third Party",
			RedirectURIs: []string{e2eRedirect}, Scopes: []string{"read", "write", "admin"}}).
		WithIssuer(s.base).
		Build()

	blockToken := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := auth.Block(r.Context(), oauth.SessionIDForTokenDigest(oauth.TokenDigest(r.FormValue("token"))), time.Time{}); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
	})
	httpProbe := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, probeJSON(r.Context()).GetValue())
	})

	var blocklist auth.Blocklist = s.blocklist
	if wrap != nil {
		blocklist = wrap(blocklist)
	}
	authPlugins := []prefab.ServerOption{
		prefab.WithPlugin(auth.Plugin(auth.WithSigningKey(e2eAuthSigningKey), auth.WithBlocklist(blocklist))),
		prefab.WithPlugin(fakeauth.Plugin()),
	}
	rec := &writeRecorder{}
	httpWrite := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := guardedWrite(r.Context(), rec, writeGap(r.URL.Query().Get("gap"))); err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
		}
	})
	oauthPlugin := []prefab.ServerOption{prefab.WithPlugin(authDependentPlugin{}), prefab.WithPlugin(s.plugin)}

	opts := []prefab.ServerOption{prefab.WithListener(ln)}
	if oauthFirst {
		opts = append(opts, oauthPlugin...)
		opts = append(opts, authPlugins...)
	} else {
		opts = append(opts, authPlugins...)
		opts = append(opts, oauthPlugin...)
	}
	opts = append(opts,
		prefab.WithGRPCService(orderProbeDesc, rec),
		prefab.WithGRPCGateway(registerOrderProbeGateway),
		prefab.WithHTTPHandler("/probe", httpProbe),
		prefab.WithHTTPHandler("/write", httpWrite),
		prefab.WithHTTPHandler("/admin/block-token", blockToken),
	)

	srv := prefab.New(opts...)
	go func() { _ = srv.Start() }()
	t.Cleanup(func() { _ = srv.Shutdown() })

	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return &orderServer{e2eServer: s, conn: conn, rec: rec, addr: addr}
}

// The request paths a handler can be reached on.
var orderPaths = []string{"unary gRPC", "streaming gRPC", "gateway", "HTTP handler"}

// probe asks the server what a handler sees for the bearer token on one
// request path.
func (s *orderServer) probe(t *testing.T, path, bearer string) orderProbe {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	hdr := map[string]string{}
	if bearer != "" {
		ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+bearer)
		hdr["Authorization"] = "Bearer " + bearer
	}

	var body string
	switch path {
	case "unary gRPC":
		out := new(wrapperspb.StringValue)
		require.NoError(t, s.conn.Invoke(ctx, orderProbeUnary, &emptypb.Empty{}, out))
		body = out.GetValue()
	case "streaming gRPC":
		cs, err := s.conn.NewStream(ctx, &grpc.StreamDesc{ClientStreams: true, ServerStreams: true}, orderProbeStream)
		require.NoError(t, err)
		for range 2 { // Several messages on one stream.
			require.NoError(t, cs.SendMsg(&emptypb.Empty{}))
			out := new(wrapperspb.StringValue)
			require.NoError(t, cs.RecvMsg(out))
			body = out.GetValue()
		}
		require.NoError(t, cs.CloseSend())
	case "gateway", "HTTP handler":
		url := map[string]string{"gateway": "/api/orderprobe", "HTTP handler": "/probe"}[path]
		resp, b := s.do(t, e2eClient(t), http.MethodGet, url, nil, hdr)
		require.Equal(t, http.StatusOK, resp.StatusCode, "%s: %s", path, b)
		body = b
	default:
		t.Fatalf("unknown path %q", path)
	}
	var p orderProbe
	require.NoError(t, json.Unmarshal([]byte(body), &p), "%s: %s", path, body)
	return p
}

// probes asks on every request path.
func (s *orderServer) probes(t *testing.T, bearer string) map[string]orderProbe {
	t.Helper()
	out := map[string]orderProbe{}
	for _, path := range orderPaths {
		out[path] = s.probe(t, path, bearer)
	}
	return out
}

// A token with scope "read" is an OAuth request, from the right client, with
// that scope and no other, whatever order the plugins were registered in.
func TestRegistrationOrder_ScopedTokenKeepsItsScopes(t *testing.T) {
	for _, order := range registrationOrders {
		t.Run(order.name, func(t *testing.T) {
			s := startOrderServer(t, order.oauthFirst, nil)
			access, _ := s.grant(t)

			for path, p := range s.probes(t, access) {
				t.Logf("%s: %+v", path, p)
				assert.True(t, p.Authenticated, "%s: authenticated (%s)", path, p.IdentityErr)
				assert.Equal(t, "oauth:third", p.Provider, path)
				assert.True(t, p.IsOAuth, "%s: IsOAuthRequest", path)
				assert.True(t, p.IsOAuthAfter, "%s: IsOAuthRequest after the identity was read", path)
				assert.Equal(t, "third", p.ClientID, "%s: client ID", path)
				assert.True(t, p.Read, "%s: HasScope(read)", path)
				assert.False(t, p.Write, "%s: HasScope(write)", path)
				assert.Equal(t, []string{"read"}, p.Scopes, path)
				assert.Empty(t, p.RequireRead, "%s: RequireScope(read)", path)
				assert.Empty(t, p.RequireOAuth, "%s: RequireOAuth", path)
				assert.True(t, p.InjectorSawAuth, "%s: a dependent plugin's injector runs after the auth plugin's", path)
			}

			// A request with no token is not an OAuth request.
			for path, p := range s.probes(t, "") {
				assert.False(t, p.IsOAuth, path)
				assert.False(t, p.Authenticated, path)
				assert.Empty(t, p.ClientID, path)
				assert.Empty(t, p.Scopes, path)
			}
		})
	}
}

// A revoked or expired token is not authenticated and carries nothing, in
// either order.
func TestRegistrationOrder_RevokedAndExpiredTokens(t *testing.T) {
	assertNothing := func(t *testing.T, s *orderServer, access string) {
		t.Helper()
		for path, p := range s.probes(t, access) {
			assert.False(t, p.Authenticated, "%s: authenticated", path)
			assert.False(t, p.IsOAuth, "%s: IsOAuthRequest", path)
			assert.False(t, p.IsOAuthAfter, "%s: IsOAuthRequest after the identity was read", path)
			assert.Empty(t, p.ClientID, path)
			assert.Empty(t, p.Scopes, path)
			assert.False(t, p.Read, path)
			assert.NotEmpty(t, p.RequireRead, path)
		}
	}
	for _, order := range registrationOrders {
		t.Run(order.name, func(t *testing.T) {
			s := startOrderServer(t, order.oauthFirst, nil)

			t.Run("revoked", func(t *testing.T) {
				access, _ := s.grant(t)
				require.True(t, s.probes(t, access)["unary gRPC"].Authenticated)
				s.blockToken(t, access)
				assertNothing(t, s, access)
			})

			t.Run("expired", func(t *testing.T) {
				access, _ := s.grant(t)
				require.True(t, s.probes(t, access)["unary gRPC"].Authenticated)
				store := s.plugin.GetTokenStore()
				info, err := store.GetByAccess(context.Background(), oauth.TokenDigest(access))
				require.NoError(t, err)
				require.NoError(t, store.RemoveByAccess(context.Background(), info.Access))
				info.AccessCreateAt = time.Now().Add(-2 * info.AccessExpiresIn)
				require.NoError(t, store.Create(context.Background(), info))
				assertNothing(t, s, access)
			})

			t.Run("unknown", func(t *testing.T) {
				assertNothing(t, s, "not-a-token-this-server-issued")
			})

			t.Run("blocklist failing", func(t *testing.T) {
				access, _ := s.grant(t)
				s.blocklist.setFailing(true)
				defer s.blocklist.setFailing(false)
				assertNothing(t, s, access)
			})
		})
	}
}

// countingBlocklist counts lookups and fails the next `failures` of them.
type countingBlocklist struct {
	auth.Blocklist
	mu       sync.Mutex
	lookups  int
	failures int
}

func (b *countingBlocklist) IsBlocked(ctx context.Context, key string) (bool, error) {
	if key == injectorProbeKey {
		return b.Blocklist.IsBlocked(ctx, key)
	}
	b.mu.Lock()
	b.lookups++
	fail := b.failures > 0
	if fail {
		b.failures--
	}
	b.mu.Unlock()
	if fail {
		return false, errors.New("blocklist storage is down")
	}
	return b.Blocklist.IsBlocked(ctx, key)
}

func (b *countingBlocklist) failNext(n int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.failures = n
}

// The token is checked once per request, however often the handler asks and
// The blocklist cannot be read when a request's token is first checked and
// can a moment later, within the same request. On every request path that
// request is not authenticated at all; it is never authenticated as the
// token's user with the scope checks skipped. The next request is fine.
func TestRegistrationOrder_BlocklistFlapsDuringRequest(t *testing.T) {
	for _, order := range registrationOrders {
		t.Run(order.name, func(t *testing.T) {
			counting := &countingBlocklist{}
			s := startOrderServer(t, order.oauthFirst, func(bl auth.Blocklist) auth.Blocklist {
				counting.Blocklist = bl
				return counting
			})
			access, _ := s.grant(t)

			for _, path := range orderPaths {
				counting.failNext(1)
				p := s.probe(t, path, access)
				t.Logf("%s: %+v", path, p)
				assert.False(t, p.Authenticated, "%s: authenticated", path)
				assert.False(t, p.IsOAuth, "%s: IsOAuthRequest", path)
				assert.False(t, p.IsOAuthAfter, "%s: IsOAuthRequest after the identity was read", path)
				assert.Empty(t, p.ClientID, path)
				assert.Empty(t, p.Scopes, path)
				assert.NotEmpty(t, p.RequireOAuth, path)

				p = s.probe(t, path, access)
				assert.True(t, p.Authenticated && p.IsOAuth && p.Read && !p.Write, "%s: next request: %+v", path, p)
				assert.Equal(t, "third", p.ClientID, path)
			}
		})
	}
}

// A stream is opened with a token that has the "read" scope only, and the
// handler keeps the identity it got then. The token expires, or is revoked,
// while the stream runs. In both registration orders every later message
// still sees an OAuth request with the token's client and scopes, so the
// write guard denies every time: the stream must not turn into what looks
// like a first-party session. Asking for the identity again fails on the
// next message.
func TestRegistrationOrder_TokenEndsDuringAStream(t *testing.T) {
	for _, order := range registrationOrders {
		for _, how := range []string{"expires", "revoked by its client", "session blocked"} {
			t.Run(order.name+"/"+how, func(t *testing.T) {
				s := startOrderServer(t, order.oauthFirst, nil)
				access, _ := s.grant(t) // scope "read"

				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+access)
				cs, err := s.conn.NewStream(ctx, &grpc.StreamDesc{ClientStreams: true, ServerStreams: true}, orderProbeStream)
				require.NoError(t, err)
				ask := func() orderProbe {
					require.NoError(t, cs.SendMsg(&emptypb.Empty{}))
					out := new(wrapperspb.StringValue)
					require.NoError(t, cs.RecvMsg(out))
					var p orderProbe
					require.NoError(t, json.Unmarshal([]byte(out.GetValue()), &p))
					return p
				}
				described := func(p orderProbe, when string) {
					t.Helper()
					assert.Equal(t, "WRITE DENIED", p.HeldGuard, "%s: %+v", when, p)
					assert.True(t, p.IsOAuth, when)
					assert.True(t, p.IsOAuthAfter, when)
					assert.Equal(t, "third", p.ClientID, when)
					assert.Equal(t, []string{"read"}, p.Scopes, when)
					assert.True(t, p.Read && !p.Write, when)
					assert.Empty(t, p.RequireOAuth, when)
				}

				p := ask()
				described(p, "message 1")
				require.True(t, p.Authenticated, "%+v", p)

				wantErr := "token is invalid"
				switch how {
				case "expires":
					store := s.plugin.GetTokenStore()
					info, err := store.GetByAccess(context.Background(), oauth.TokenDigest(access))
					require.NoError(t, err)
					require.NoError(t, store.RemoveByAccess(context.Background(), info.Access))
					info.AccessCreateAt = time.Now().Add(-2 * info.AccessExpiresIn)
					require.NoError(t, store.Create(context.Background(), info))
				case "session blocked":
					s.blockToken(t, access)
					wantErr = "token has been revoked"
				default:
					resp, body := s.do(t, e2eClient(t), http.MethodPost, "/oauth/revoke",
						url.Values{"token": {access}, "client_id": {"third"}, "client_secret": {"third-secret"}}, nil)
					require.Equal(t, http.StatusOK, resp.StatusCode, body)
				}

				for i := range 3 {
					p = ask()
					described(p, fmt.Sprintf("message %d", i+2))
					assert.False(t, p.Authenticated, "%+v", p)
					assert.Contains(t, p.IdentityErr, wantErr)
				}
				require.NoError(t, cs.CloseSend())
			})
		}
	}
}

// slowBlocklist takes a while, and gives up when its context ends.
type slowBlocklist struct {
	auth.Blocklist
	delay time.Duration
}

func (b slowBlocklist) IsBlocked(ctx context.Context, key string) (bool, error) {
	if b.delay > 0 {
		select {
		case <-time.After(b.delay):
		case <-ctx.Done():
			return false, ctx.Err()
		}
	}
	return b.Blocklist.IsBlocked(ctx, key)
}

// A client with a token limited to "read" sends writes and goes away at
// once: a deadline of a few hundred microseconds, a cancel, or a closed
// connection, timed to land anywhere in the handling of the request. Nothing
// about when the request's context ends may let a write through the scope
// guard. (On a design that checked the token lazily, the guard run on an
// ended context said "not an OAuth request" and the identity was accepted
// afterwards: up to half of these requests wrote.)
func TestRegistrationOrder_ClientGoesAwayMidRequest(t *testing.T) {
	const n = 30
	sweep := func(i int) time.Duration { return time.Duration(50+(i*137)%4000) * time.Microsecond }
	for _, order := range registrationOrders {
		for _, latency := range []time.Duration{0, 2 * time.Millisecond} {
			t.Run(fmt.Sprintf("%s/blocklist latency %v", order.name, latency), func(t *testing.T) {
				s := startOrderServer(t, order.oauthFirst, func(bl auth.Blocklist) auth.Blocklist {
					return slowBlocklist{Blocklist: bl, delay: latency}
				})
				access, _ := s.grant(t)
				call := func(ctx context.Context, gapUS int) {
					ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+access, "x-gap-us", strconv.Itoa(gapUS))
					_ = s.conn.Invoke(ctx, orderProbeWrite, &emptypb.Empty{}, &emptypb.Empty{})
				}

				// With a client that waits, the write is denied.
				for range 5 {
					call(t.Context(), 0)
				}
				require.Equal(t, int64(5), s.rec.denied.Load(), s.rec)

				for _, gapUS := range []int{0, 3000} {
					for i := range n {
						ctx, cancel := context.WithTimeout(t.Context(), sweep(i))
						call(ctx, gapUS)
						cancel()
					}
					for i := range n {
						ctx, cancel := context.WithCancel(t.Context())
						timer := time.AfterFunc(sweep(i), cancel)
						call(ctx, gapUS)
						timer.Stop()
						cancel()
					}
					for i := range n {
						var d net.Dialer
						c, err := d.DialContext(t.Context(), "tcp", s.addr)
						require.NoError(t, err)
						fmt.Fprintf(c, "GET /write?gap=%d HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer %s\r\n\r\n", gapUS, s.addr, access)
						time.Sleep(sweep(i))
						_ = c.Close()
					}
				}
				// Handlers of abandoned requests may still be running.
				time.Sleep(100 * time.Millisecond)
				t.Log(s.rec)
				assert.Positive(t, s.rec.calls.Load())
				assert.Zero(t, s.rec.writes.Load(), "a read-only token wrote: %s", s.rec)
			})
		}
	}
}
