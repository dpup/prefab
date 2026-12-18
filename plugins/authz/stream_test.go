package authz_test

import (
	"bufio"
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/dpup/prefab"
	"github.com/dpup/prefab/errors"
	"github.com/dpup/prefab/plugins/auth"
	"github.com/dpup/prefab/plugins/authz"
	"github.com/dpup/prefab/plugins/authz/authztest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
)

// A streaming service for tests. There is no generated code for it: the
// grpc.ServiceDesc is written by hand, and the proto descriptor that carries
// the (prefab.authz.*) method options is built and registered at init, reusing
// the message types of the generated authztest package.
const streamTestService = "prefab.authz_test.StreamTestService"

func streamMethod(name string) string { return "/" + streamTestService + "/" + name }

type streamMethodSpec struct {
	name                         string
	input                        string // message name in prefab.authz_test
	clientStreams, serverStreams bool
	action, resource             string
}

var streamTestMethods = []streamMethodSpec{
	// Object-scoped annotations: the request carries (prefab.authz.id).
	{name: "Watch", input: "GetDocumentRequest", serverStreams: true, action: "documents.view", resource: "document"},
	{name: "Upload", input: "GetDocumentRequest", clientStreams: true, action: "documents.write", resource: "document"},
	{name: "Chat", input: "GetDocumentRequest", clientStreams: true, serverStreams: true, action: "documents.view", resource: "document"},
	// Action-only annotations: nothing in the request affects the decision.
	{name: "Feed", input: "Request", serverStreams: true, action: "self.inspect"},
	{name: "Converse", input: "Request", clientStreams: true, serverStreams: true, action: "self.inspect"},
	// No annotations.
	{name: "Open", input: "Request", serverStreams: true},
	{name: "OpenChat", input: "Request", clientStreams: true, serverStreams: true},
	{name: "Panic", input: "Request", serverStreams: true},
}

func init() {
	fd := &descriptorpb.FileDescriptorProto{
		Name:       proto.String("plugins/authz/authztest/streamtest_handwritten.proto"),
		Package:    proto.String("prefab.authz_test"),
		Syntax:     proto.String("proto3"),
		Dependency: []string{"plugins/authz/authztest/acltest.proto", "plugins/authz/authz.proto"},
	}
	svc := &descriptorpb.ServiceDescriptorProto{Name: proto.String("StreamTestService")}
	for _, m := range streamTestMethods {
		opts := &descriptorpb.MethodOptions{}
		if m.action != "" {
			proto.SetExtension(opts, authz.E_Action, m.action)
		}
		if m.resource != "" {
			proto.SetExtension(opts, authz.E_Resource, m.resource)
		}
		svc.Method = append(svc.Method, &descriptorpb.MethodDescriptorProto{
			Name:            proto.String(m.name),
			InputType:       proto.String(".prefab.authz_test." + m.input),
			OutputType:      proto.String(".prefab.authz_test.GetDocumentResponse"),
			ClientStreaming: proto.Bool(m.clientStreams),
			ServerStreaming: proto.Bool(m.serverStreams),
			Options:         opts,
		})
	}
	fd.Service = append(fd.Service, svc)

	// Make sure the dependency is registered before resolving against it.
	_ = authztest.File_plugins_authz_authztest_acltest_proto
	file, err := protodesc.NewFile(fd, protoregistry.GlobalFiles)
	if err != nil {
		panic(err)
	}
	if err := protoregistry.GlobalFiles.RegisterFile(file); err != nil {
		panic(err)
	}
}

// streamTestServer records what the handlers saw.
type streamTestServer struct {
	mu      sync.Mutex
	started map[string]int      // handler invocations, by method
	seen    map[string][]string // document ids delivered to the handler, by method
}

func newStreamTestServer() *streamTestServer {
	return &streamTestServer{started: map[string]int{}, seen: map[string][]string{}}
}

func (s *streamTestServer) start(method string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.started[method]++
}

func (s *streamTestServer) saw(method, id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seen[method] = append(s.seen[method], id)
}

func (s *streamTestServer) startedCount(method string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.started[method]
}

func (s *streamTestServer) seenIDs(method string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.seen[method]...)
}

// whoami describes the caller as the stream handler sees it.
func whoami(ctx context.Context) string {
	id, err := auth.IdentityFromContext(ctx)
	if errors.Is(err, auth.ErrNotFound) {
		return "anonymous"
	}
	if err != nil {
		return "error: " + err.Error()
	}
	return id.Subject
}

// Handlers are written the way protoc-gen-go-grpc writes them.
func (s *streamTestServer) serviceDesc() *grpc.ServiceDesc {
	serverStream := func(name string, newReq func() proto.Message, id func(proto.Message) string) grpc.StreamDesc {
		return grpc.StreamDesc{
			StreamName:    name,
			ServerStreams: true,
			Handler: func(_ any, stream grpc.ServerStream) error {
				s.start(name)
				m := newReq()
				if err := stream.RecvMsg(m); err != nil {
					return err
				}
				if name == "Panic" {
					panic("stream handler exploded: secret-internal-detail")
				}
				s.saw(name, id(m))
				return stream.SendMsg(&authztest.GetDocumentResponse{Id: id(m), Title: whoami(stream.Context())})
			},
		}
	}
	docReq := func() proto.Message { return &authztest.GetDocumentRequest{} }
	docID := func(m proto.Message) string { return m.(*authztest.GetDocumentRequest).GetDocumentId() }
	plainReq := func() proto.Message { return &authztest.Request{} }
	plainID := func(m proto.Message) string { return m.(*authztest.Request).GetField() }

	// echo replies to every message it receives until the client is done or a
	// Recv fails. greet makes the handler speak first.
	echo := func(name string, newReq func() proto.Message, id func(proto.Message) string, serverStreams, greet bool) grpc.StreamDesc {
		return grpc.StreamDesc{
			StreamName:    name,
			ClientStreams: true,
			ServerStreams: serverStreams,
			Handler: func(_ any, stream grpc.ServerStream) error {
				s.start(name)
				if greet {
					if err := stream.SendMsg(&authztest.GetDocumentResponse{Id: "hello", Title: whoami(stream.Context())}); err != nil {
						return err
					}
				}
				var last string
				for {
					m := newReq()
					err := stream.RecvMsg(m)
					if errors.Is(err, io.EOF) {
						if serverStreams {
							return nil
						}
						return stream.SendMsg(&authztest.GetDocumentResponse{Id: last, Title: whoami(stream.Context())})
					}
					if err != nil {
						// What a careless handler would leak if an unauthorized
						// message were left in m.
						s.saw(name+".rejected", id(m))
						return err
					}
					last = id(m)
					s.saw(name, last)
					if serverStreams {
						if err := stream.SendMsg(&authztest.GetDocumentResponse{Id: last, Title: whoami(stream.Context())}); err != nil {
							return err
						}
					}
				}
			},
		}
	}

	return &grpc.ServiceDesc{
		ServiceName: streamTestService,
		HandlerType: (*any)(nil),
		Streams: []grpc.StreamDesc{
			serverStream("Watch", docReq, docID),
			echo("Upload", docReq, docID, false, false),
			echo("Chat", docReq, docID, true, false),
			serverStream("Feed", plainReq, plainID),
			echo("Converse", plainReq, plainID, true, true),
			serverStream("Open", plainReq, plainID),
			echo("OpenChat", plainReq, plainID, true, true),
			serverStream("Panic", plainReq, plainID),
		},
	}
}

var streamDocs = map[string]*testDocument{
	"1": {id: "1", author: "alice"},
	"2": {id: "2", author: "bob"},
}

type authzCounter struct {
	mu        sync.Mutex
	decisions []authz.AuthzDecision
}

func (c *authzCounter) log(_ context.Context, d authz.AuthzDecision) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.decisions = append(c.decisions, d)
}

func (c *authzCounter) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.decisions)
}

func streamAuthzPlugin(audit *authzCounter, extra ...authz.AuthzOption) *authz.AuthzPlugin {
	opts := []authz.AuthzOption{
		authz.WithPolicy(authz.Allow, authz.RoleOwner, authz.Action("documents.view")),
		authz.WithPolicy(authz.Allow, authz.RoleOwner, authz.Action("documents.write")),
		authz.WithPolicy(authz.Allow, "authenticated", authz.Action("self.inspect")),
		authz.WithObjectFetcher("document", authz.AsObjectFetcher(authz.MapFetcher(streamDocs))),
		authz.WithRoleDescriber("document", authz.Compose(
			authz.OwnershipRole(authz.RoleOwner, func(d *testDocument) string { return d.author }),
		)),
		authz.WithObjectFetcherFn("*", func(context.Context, any) (any, error) { return struct{}{}, nil }),
		authz.WithRoleDescriberFn("*", func(_ context.Context, id auth.Identity, _ any, _ authz.Scope) ([]authz.Role, error) {
			if id.Subject == "" {
				return nil, nil
			}
			return []authz.Role{"authenticated"}, nil
		}),
	}
	if audit != nil {
		opts = append(opts, authz.WithAuditLogger(audit.log))
	}
	return authz.Plugin(append(opts, extra...)...)
}

type streamFixture struct {
	*testServer
	svc   *streamTestServer
	audit *authzCounter
}

func startStreamServer(t *testing.T, opts ...prefab.ServerOption) *streamFixture {
	t.Helper()
	svc := newStreamTestServer()
	audit := &authzCounter{}
	all := append([]prefab.ServerOption{
		prefab.WithPlugin(auth.Plugin()),
		prefab.WithPlugin(streamAuthzPlugin(audit)),
		prefab.WithGRPCService(svc.serviceDesc(), svc),
	}, opts...)
	return &streamFixture{testServer: startTestServer(t, all...), svc: svc, audit: audit}
}

// open starts a client stream of any kind.
func (f *streamFixture) open(t *testing.T, ctx context.Context, name string) grpc.ClientStream {
	t.Helper()
	cs, err := f.conn.NewStream(ctx, &grpc.StreamDesc{ServerStreams: true, ClientStreams: true}, streamMethod(name))
	require.NoError(t, err)
	return cs
}

func doc(id string) *authztest.GetDocumentRequest {
	return &authztest.GetDocumentRequest{DocumentId: id}
}

func recv(cs grpc.ClientStream) (*authztest.GetDocumentResponse, error) {
	m := &authztest.GetDocumentResponse{}
	if err := cs.RecvMsg(m); err != nil {
		return nil, err
	}
	return m, nil
}

// call sends the given messages, half-closes, and collects every response.
func (f *streamFixture) call(t *testing.T, ctx context.Context, name string, msgs ...proto.Message) ([]*authztest.GetDocumentResponse, error) {
	t.Helper()
	cs := f.open(t, ctx, name)
	for _, m := range msgs {
		if err := cs.SendMsg(m); err != nil {
			break // The status is reported by RecvMsg.
		}
	}
	_ = cs.CloseSend()
	var out []*authztest.GetDocumentResponse
	for {
		m, err := recv(cs)
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return out, err
		}
		out = append(out, m)
	}
}

func TestStreamInterceptor_ObjectScoped(t *testing.T) {
	f := startStreamServer(t)
	alice := as(t.Context(), f.login(t, "alice"))
	bob := as(t.Context(), f.login(t, "bob"))
	anon := t.Context()

	// Watch is server-streaming, Upload client-streaming, Chat bidirectional.
	for _, method := range []string{"Watch", "Upload", "Chat"} {
		t.Run(method, func(t *testing.T) {
			t.Run("unauthenticated caller is denied before the handler runs", func(t *testing.T) {
				before := f.svc.startedCount(method)
				out, err := f.call(t, anon, method, doc("1"))
				assert.Equal(t, codes.Unauthenticated, status.Code(err), "got %v", err)
				assert.Empty(t, out)
				assert.Equal(t, before, f.svc.startedCount(method), "handler must not start")
			})

			t.Run("unauthorized caller is denied before the handler runs", func(t *testing.T) {
				before := f.svc.startedCount(method)
				out, err := f.call(t, bob, method, doc("1"))
				assert.Equal(t, codes.PermissionDenied, status.Code(err), "got %v", err)
				assert.Empty(t, out)
				assert.Equal(t, before, f.svc.startedCount(method), "handler must not start")
			})

			t.Run("unknown object is not found, handler does not run", func(t *testing.T) {
				before := f.svc.startedCount(method)
				_, err := f.call(t, alice, method, doc("nope"))
				assert.Equal(t, codes.NotFound, status.Code(err), "got %v", err)
				assert.Equal(t, before, f.svc.startedCount(method))
			})

			t.Run("stream closed without a request is rejected", func(t *testing.T) {
				before := f.svc.startedCount(method)
				out, err := f.call(t, alice, method)
				if method == "Watch" {
					// gRPC itself rejects a server-streaming call with no request.
					assert.Equal(t, codes.Internal, status.Code(err), "got %v", err)
				} else {
					assert.Equal(t, codes.InvalidArgument, status.Code(err), "got %v", err)
				}
				assert.Empty(t, out)
				assert.Equal(t, before, f.svc.startedCount(method), "handler must not start")
			})

			t.Run("authorized caller succeeds and the handler sees the request and identity", func(t *testing.T) {
				before := f.svc.startedCount(method)
				out, err := f.call(t, alice, method, doc("1"))
				require.NoError(t, err)
				require.Len(t, out, 1)
				assert.Equal(t, "1", out[0].Id, "first message must be delivered to the handler intact")
				assert.Equal(t, "alice", out[0].Title, "identity must be available in the stream handler")
				assert.Equal(t, before+1, f.svc.startedCount(method))
			})
		})
	}
}

// On client-streaming and bidi methods every message is authorized, not only
// the first one.
func TestStreamInterceptor_LaterMessages(t *testing.T) {
	for _, method := range []string{"Upload", "Chat"} {
		t.Run(method, func(t *testing.T) {
			t.Run("a later message for another object is denied and not delivered", func(t *testing.T) {
				f := startStreamServer(t)
				alice := as(t.Context(), f.login(t, "alice"))

				_, err := f.call(t, alice, method, doc("1"), doc("1"), doc("2"), doc("1"))
				assert.Equal(t, codes.PermissionDenied, status.Code(err), "got %v", err)
				assert.Equal(t, []string{"1", "1"}, f.svc.seenIDs(method), "only authorized messages reach the handler")
				assert.Equal(t, []string{""}, f.svc.seenIDs(method+".rejected"), "the rejected message must be cleared")
			})

			t.Run("repeated messages for the same object are authorized once", func(t *testing.T) {
				f := startStreamServer(t)
				alice := as(t.Context(), f.login(t, "alice"))

				_, err := f.call(t, alice, method, doc("1"), doc("1"), doc("1"))
				require.NoError(t, err)
				assert.Equal(t, []string{"1", "1", "1"}, f.svc.seenIDs(method))
				assert.Equal(t, 1, f.audit.count())
			})

			t.Run("a change of scope is re-authorized", func(t *testing.T) {
				f := startStreamServer(t)
				alice := as(t.Context(), f.login(t, "alice"))

				_, err := f.call(t, alice, method,
					&authztest.GetDocumentRequest{DocumentId: "1", OrgId: "a"},
					&authztest.GetDocumentRequest{DocumentId: "1", OrgId: "b"},
				)
				require.NoError(t, err)
				assert.Equal(t, 2, f.audit.count())
			})
		})
	}
}

func TestStreamInterceptor_ActionOnly(t *testing.T) {
	f := startStreamServer(t)
	alice := as(t.Context(), f.login(t, "alice"))

	t.Run("server-streaming: unauthenticated is denied before the handler runs", func(t *testing.T) {
		out, err := f.call(t, t.Context(), "Feed", &authztest.Request{Field: "x"})
		assert.Equal(t, codes.Unauthenticated, status.Code(err), "got %v", err)
		assert.Empty(t, out)
		assert.Zero(t, f.svc.startedCount("Feed"))
	})

	t.Run("server-streaming: authenticated succeeds", func(t *testing.T) {
		out, err := f.call(t, alice, "Feed", &authztest.Request{Field: "x"})
		require.NoError(t, err)
		require.Len(t, out, 1)
		assert.Equal(t, "alice", out[0].Title)
	})

	t.Run("bidi: unauthenticated is denied when the stream opens, before any message", func(t *testing.T) {
		cs := f.open(t, t.Context(), "Converse")
		// The handler would greet first; it must never get the chance.
		m, err := recv(cs)
		assert.Equal(t, codes.Unauthenticated, status.Code(err), "got %v", err)
		assert.Nil(t, m)
		assert.Zero(t, f.svc.startedCount("Converse"))
	})

	t.Run("bidi: authenticated handler may speak before the client does", func(t *testing.T) {
		cs := f.open(t, alice, "Converse")
		m, err := recv(cs)
		require.NoError(t, err)
		assert.Equal(t, "hello", m.Id)
		assert.Equal(t, "alice", m.Title)

		require.NoError(t, cs.SendMsg(&authztest.Request{Field: "ping"}))
		m, err = recv(cs)
		require.NoError(t, err)
		assert.Equal(t, "ping", m.Id)
		require.NoError(t, cs.CloseSend())
		_, err = recv(cs)
		assert.ErrorIs(t, err, io.EOF)
	})
}

func TestStreamInterceptor_Unannotated(t *testing.T) {
	f := startStreamServer(t)

	t.Run("anonymous caller may use an unannotated stream", func(t *testing.T) {
		out, err := f.call(t, t.Context(), "Open", &authztest.Request{Field: "x"})
		require.NoError(t, err)
		require.Len(t, out, 1)
		assert.Equal(t, "anonymous", out[0].Title, "identity extractors must be installed for streams")
	})

	t.Run("identity is available in an unannotated stream handler", func(t *testing.T) {
		out, err := f.call(t, as(t.Context(), f.login(t, "alice")), "OpenChat", &authztest.Request{Field: "x"})
		require.NoError(t, err)
		require.Len(t, out, 2)
		assert.Equal(t, "alice", out[0].Title)
	})

	t.Run("an invalid token is rejected by the handler's identity lookup, not ignored", func(t *testing.T) {
		out, err := f.call(t, as(t.Context(), "aaa.bbb.ccc"), "Open", &authztest.Request{Field: "x"})
		require.NoError(t, err)
		require.Len(t, out, 1)
		assert.True(t, strings.HasPrefix(out[0].Title, "error: "), "got %q", out[0].Title)
	})

	assert.Zero(t, f.audit.count(), "no authorization decision for unannotated methods")
}

func TestStream_PanicIsRecovered(t *testing.T) {
	f := startStreamServer(t)

	out, err := f.call(t, t.Context(), "Panic", &authztest.Request{})
	require.Error(t, err)
	assert.Empty(t, out)
	assert.Equal(t, codes.Internal, status.Code(err))
	assert.NotContains(t, status.Convert(err).Message(), "exploded", "panic text must not reach the client")
	assert.Equal(t, 1, f.svc.startedCount("Panic"))

	// The server survived.
	out, err = f.call(t, t.Context(), "Open", &authztest.Request{Field: "still-here"})
	require.NoError(t, err)
	require.Len(t, out, 1)
	assert.Equal(t, "still-here", out[0].Id)
}

// sseGet performs a GET and returns the status and the whole body. The streams
// under test are finite, so the body ends.
func sseGet(t *testing.T, url string, header http.Header) (int, string, http.Header) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	require.NoError(t, err)
	for k, v := range header {
		req.Header[k] = v
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	var sb strings.Builder
	sc := bufio.NewScanner(resp.Body)
	for sc.Scan() {
		sb.WriteString(sc.Text())
		sb.WriteString("\n")
	}
	return resp.StatusCode, sb.String(), resp.Header
}

type docStream = grpc.GenericClientStream[authztest.GetDocumentRequest, authztest.GetDocumentResponse]

func watchStarter(method string) prefab.SSEStreamStarter[*authztest.GetDocumentResponse] {
	return func(ctx context.Context, params map[string]string, cc grpc.ClientConnInterface) (prefab.ClientStream[*authztest.GetDocumentResponse], error) {
		cs, err := cc.NewStream(ctx, &grpc.StreamDesc{ServerStreams: true}, streamMethod(method))
		if err != nil {
			return nil, err
		}
		if err := cs.SendMsg(&authztest.GetDocumentRequest{DocumentId: params["id"]}); err != nil {
			return nil, err
		}
		if err := cs.CloseSend(); err != nil {
			return nil, err
		}
		return &docStream{ClientStream: cs}, nil
	}
}

func TestSSE_IdentityAndAuthz(t *testing.T) {
	f := startStreamServer(t,
		prefab.WithSSEStream("/sse/docs/{id}", watchStarter("Watch")),
	)
	aliceToken := f.login(t, "alice")
	bobToken := f.login(t, "bob")
	url := f.baseURL + "/sse/docs/1"

	t.Run("authorization header: the stream runs as the caller", func(t *testing.T) {
		code, body, hdr := sseGet(t, url, http.Header{"Authorization": {aliceToken}})
		assert.Equal(t, http.StatusOK, code)
		assert.Equal(t, "text/event-stream", hdr.Get("Content-Type"))
		assert.Contains(t, body, "data: ")
		assert.Contains(t, body, `"title":"alice"`, "the stream handler must see the SSE caller's identity")
	})

	t.Run("identity cookie: the stream runs as the caller", func(t *testing.T) {
		code, body, _ := sseGet(t, url, http.Header{"Cookie": {auth.IdentityTokenCookieName + "=" + aliceToken}})
		assert.Equal(t, http.StatusOK, code)
		assert.Contains(t, body, `"title":"alice"`)
	})

	t.Run("no credentials: denied with 401, no events, handler does not run", func(t *testing.T) {
		before := f.svc.startedCount("Watch")
		code, body, hdr := sseGet(t, url, nil)
		assert.Equal(t, http.StatusUnauthorized, code)
		assert.NotContains(t, body, "data:")
		assert.NotEqual(t, "text/event-stream", hdr.Get("Content-Type"))
		assert.Equal(t, before, f.svc.startedCount("Watch"))
	})

	t.Run("another user: denied with 403, no events, handler does not run", func(t *testing.T) {
		before := f.svc.startedCount("Watch")
		code, body, _ := sseGet(t, url, http.Header{"Authorization": {bobToken}})
		assert.Equal(t, http.StatusForbidden, code)
		assert.NotContains(t, body, "data:")
		assert.Equal(t, before, f.svc.startedCount("Watch"))
	})

	t.Run("credentials are the caller's own: bob can watch his document", func(t *testing.T) {
		code, body, _ := sseGet(t, f.baseURL+"/sse/docs/2", http.Header{"Authorization": {bobToken}})
		assert.Equal(t, http.StatusOK, code)
		assert.Contains(t, body, `"title":"bob"`)
	})

	t.Run("a forged identity header is not an identity", func(t *testing.T) {
		code, _, _ := sseGet(t, url, http.Header{"Authorization": {"aaa.bbb.ccc"}})
		assert.NotEqual(t, http.StatusOK, code)
	})
}

func TestSSE_ErrorsAreNotLeaked(t *testing.T) {
	f := startStreamServer(t,
		prefab.WithSSEStream("/sse/panic/{id}", watchStarter("Panic")),
		prefab.WithSSEStream("/sse/missing/{id}", watchStarter("DoesNotExist")),
	)

	code, body, _ := sseGet(t, f.baseURL+"/sse/panic/1", nil)
	assert.Equal(t, http.StatusInternalServerError, code)
	assert.NotContains(t, body, "secret-internal-detail", "panic text must not reach the client")
	assert.NotContains(t, body, "exploded")

	code, body, _ = sseGet(t, f.baseURL+"/sse/missing/1", nil)
	assert.NotEqual(t, http.StatusOK, code)
	assert.NotContains(t, body, "DoesNotExist")
	assert.NotContains(t, body, streamTestService)
}

// "Header then chunks": the first message names the object, later messages
// carry data only. A later message with no id and no scope continues the
// object that was last authorized.
func TestStreamInterceptor_HeaderThenChunks(t *testing.T) {
	for _, method := range []string{"Upload", "Chat"} {
		t.Run(method, func(t *testing.T) {
			t.Run("chunks without an id follow the authorized header", func(t *testing.T) {
				f := startStreamServer(t)
				alice := as(t.Context(), f.login(t, "alice"))

				_, err := f.call(t, alice, method, doc("1"), doc(""), doc(""))
				require.NoError(t, err)
				assert.Equal(t, []string{"1", "", ""}, f.svc.seenIDs(method))
				assert.Equal(t, 1, f.audit.count(), "chunks are not re-authorized")
			})

			t.Run("the header itself must be authorized", func(t *testing.T) {
				f := startStreamServer(t)
				alice := as(t.Context(), f.login(t, "alice"))

				_, err := f.call(t, alice, method, doc("2"), doc(""), doc(""))
				assert.Equal(t, codes.PermissionDenied, status.Code(err), "got %v", err)
				assert.Zero(t, f.svc.startedCount(method))
			})

			t.Run("a first message without an id is not a chunk", func(t *testing.T) {
				f := startStreamServer(t)
				alice := as(t.Context(), f.login(t, "alice"))

				_, err := f.call(t, alice, method, doc(""), doc("1"))
				require.Error(t, err)
				assert.Zero(t, f.svc.startedCount(method), "an empty first message must not start the handler")
			})

			t.Run("a new id after chunks is authorized before delivery", func(t *testing.T) {
				f := startStreamServer(t)
				alice := as(t.Context(), f.login(t, "alice"))

				_, err := f.call(t, alice, method, doc("1"), doc(""), doc("2"), doc(""))
				assert.Equal(t, codes.PermissionDenied, status.Code(err), "got %v", err)
				assert.Equal(t, []string{"1", ""}, f.svc.seenIDs(method), "nothing after the denied message is delivered")
			})

			t.Run("chunks keep the last authorized object", func(t *testing.T) {
				f := startStreamServer(t)
				alice := as(t.Context(), f.login(t, "alice"))

				_, err := f.call(t, alice, method, doc("1"), doc(""), doc("1"), doc(""))
				require.NoError(t, err)
				assert.Equal(t, 1, f.audit.count(), "the same id after a chunk is still the same object")
			})

			t.Run("a chunk that sets only a scope is authorized", func(t *testing.T) {
				f := startStreamServer(t)
				alice := as(t.Context(), f.login(t, "alice"))

				_, err := f.call(t, alice, method,
					&authztest.GetDocumentRequest{DocumentId: "1", OrgId: "a"},
					&authztest.GetDocumentRequest{},
					&authztest.GetDocumentRequest{OrgId: "b"},
				)
				// Not "the same object": it is evaluated on its own (and, having no
				// id, does not resolve to a document).
				require.Error(t, err)
				assert.Equal(t, []string{"1", ""}, f.svc.seenIDs(method))
			})
		})
	}
}
