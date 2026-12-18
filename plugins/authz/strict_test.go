package authz_test

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dpup/prefab"
	"github.com/dpup/prefab/errors"
	"github.com/dpup/prefab/logging"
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

// A misconfigured service: its methods name a resource, but the request type
// (Request) has no field tagged (prefab.authz.id). As with the stream test
// service the descriptor is built here; there is no generated code.
const misconfiguredService = "prefab.authz_test.MisconfiguredService"

func init() {
	method := func(name string, streaming bool) *descriptorpb.MethodDescriptorProto {
		opts := &descriptorpb.MethodOptions{}
		proto.SetExtension(opts, authz.E_Action, "documents.view")
		proto.SetExtension(opts, authz.E_Resource, "document")
		return &descriptorpb.MethodDescriptorProto{
			Name:            proto.String(name),
			InputType:       proto.String(".prefab.authz_test.Request"),
			OutputType:      proto.String(".prefab.authz_test.Response"),
			ClientStreaming: proto.Bool(streaming),
			ServerStreaming: proto.Bool(streaming),
			Options:         opts,
		}
	}
	fd := &descriptorpb.FileDescriptorProto{
		Name:       proto.String("plugins/authz/authztest/misconfigured_handwritten.proto"),
		Package:    proto.String("prefab.authz_test"),
		Syntax:     proto.String("proto3"),
		Dependency: []string{"plugins/authz/authztest/acltest.proto", "plugins/authz/authz.proto"},
		Service: []*descriptorpb.ServiceDescriptorProto{{
			Name:   proto.String("MisconfiguredService"),
			Method: []*descriptorpb.MethodDescriptorProto{method("NoID", false), method("NoIDStream", true)},
		}},
	}
	file, err := protodesc.NewFile(fd, protoregistry.GlobalFiles)
	if err != nil {
		panic(err)
	}
	if err := protoregistry.GlobalFiles.RegisterFile(file); err != nil {
		panic(err)
	}
}

func misconfiguredServiceDesc() *grpc.ServiceDesc {
	return &grpc.ServiceDesc{
		ServiceName: misconfiguredService,
		HandlerType: (*any)(nil),
		Methods: []grpc.MethodDesc{{
			MethodName: "NoID",
			Handler: func(_ any, _ context.Context, _ func(any) error, _ grpc.UnaryServerInterceptor) (any, error) {
				return &authztest.Response{Success: true}, nil
			},
		}},
		Streams: []grpc.StreamDesc{{
			StreamName:    "NoIDStream",
			ClientStreams: true,
			ServerStreams: true,
			Handler:       func(any, grpc.ServerStream) error { return nil },
		}},
	}
}

// permissivePlugin is as forgiving as an application can be about object IDs:
// its fetchers return an object for any key, including nil and "", and its
// describer grants a role for whatever it is given. Before the object-ID checks
// this let a request with no usable ID through.
func permissivePlugin(fetched *[]any, opts ...authz.AuthzOption) *authz.AuthzPlugin {
	var mu sync.Mutex
	fetch := func(_ context.Context, key any) (any, error) {
		mu.Lock()
		defer mu.Unlock()
		*fetched = append(*fetched, key)
		return "some-object", nil
	}
	base := []authz.AuthzOption{
		authz.WithPolicy(authz.Allow, "anyone", authz.Action("documents.view")),
		authz.WithPolicy(authz.Allow, "anyone", authz.Action("documents.write")),
		authz.WithPolicy(authz.Allow, "anyone", authz.Action("documents.list")),
		authz.WithPolicy(authz.Allow, "anyone", authz.Action("self.inspect")),
		authz.WithObjectFetcherFn("*", fetch),
		authz.WithRoleDescriberFn("*", func(context.Context, auth.Identity, any, authz.Scope) ([]authz.Role, error) {
			return []authz.Role{"anyone"}, nil
		}),
	}
	return authz.Plugin(append(base, opts...)...)
}

func unary(t *testing.T, ap *authz.AuthzPlugin, fullMethod string, req any) (bool, error) {
	t.Helper()
	ctx := auth.WithIdentityForTest(t.Context(), auth.Identity{Subject: "alice", Provider: "test", SessionID: "s"})
	called := false
	_, err := ap.Interceptor(ctx, req, &grpc.UnaryServerInfo{FullMethod: fullMethod},
		func(context.Context, any) (any, error) {
			called = true
			return &authztest.Response{}, nil
		})
	return called, err
}

func TestStrictMode_UnannotatedUnary(t *testing.T) {
	noPolicy := authztest.AuthzTestService_NoPolicy_FullMethodName
	req := &authztest.Request{}

	t.Run("non-strict (default): unannotated method runs", func(t *testing.T) {
		called, err := unary(t, authz.Plugin(), noPolicy, req)
		require.NoError(t, err)
		assert.True(t, called)
	})

	t.Run("strict: unannotated method is denied", func(t *testing.T) {
		var decisions []authz.AuthzDecision
		ap := authz.Plugin(authz.RequireAnnotations(),
			authz.WithAuditLogger(func(_ context.Context, d authz.AuthzDecision) { decisions = append(decisions, d) }))
		called, err := unary(t, ap, noPolicy, req)
		require.ErrorIs(t, err, authz.ErrPermissionDenied)
		assert.Equal(t, codes.PermissionDenied, errors.Code(err))
		assert.False(t, called)
		assert.Contains(t, err.Error(), "WithPublicMethods", "the server-side error says how to fix it")

		st := status.Convert(err)
		assert.NotContains(t, st.Message(), noPolicy, "the client-facing message does not describe the server's configuration")

		require.Len(t, decisions, 1, "the denial is audited")
		assert.Equal(t, authz.Deny, decisions[0].Effect)
		assert.Equal(t, "alice", decisions[0].Identity.Subject)
	})

	t.Run("strict via builder", func(t *testing.T) {
		called, err := unary(t, authz.NewBuilder().RequireAnnotations().Build(), noPolicy, req)
		require.ErrorIs(t, err, authz.ErrPermissionDenied)
		assert.False(t, called)

		called, err = unary(t, authz.NewBuilder().RequireAnnotations().WithPublicMethods(noPolicy).Build(), noPolicy, req)
		require.NoError(t, err)
		assert.True(t, called)
	})

	t.Run("strict: public marker by full method name", func(t *testing.T) {
		for _, entry := range []string{noPolicy, strings.TrimPrefix(noPolicy, "/")} {
			called, err := unary(t, authz.Plugin(authz.RequireAnnotations(), authz.WithPublicMethods(entry)), noPolicy, req)
			require.NoError(t, err, entry)
			assert.True(t, called, entry)
		}
	})

	t.Run("strict: public marker by service", func(t *testing.T) {
		ap := authz.Plugin(authz.RequireAnnotations(), authz.WithPublicMethods("/prefab.authz_test.AuthzTestService/*"))
		called, err := unary(t, ap, noPolicy, req)
		require.NoError(t, err)
		assert.True(t, called)
	})

	t.Run("strict: public markers for other methods and look-alike services do not apply", func(t *testing.T) {
		ap := authz.Plugin(authz.RequireAnnotations(), authz.WithPublicMethods(
			"/prefab.authz_test.AuthzTestService/NoPolicyX",
			"/prefab.authz_test.AuthzTestService/NoPolic",
			"/prefab.authz_test.AuthzTestServic/*",
			"/prefab.authz_test.AuthzTestServiceX/*",
			"/prefab.authz_test/*",
			"/prefab/*",
			"/other.Service/NoPolicy",
		))
		called, err := unary(t, ap, noPolicy, req)
		require.ErrorIs(t, err, authz.ErrPermissionDenied)
		assert.False(t, called)
	})

	t.Run("strict: a public marker never weakens an annotated method", func(t *testing.T) {
		var fetched []any
		ap := authz.Plugin(
			authz.RequireAnnotations(),
			authz.WithPublicMethods("/prefab.authz_test.AuthzTestService/*"),
			authz.WithPolicy(authz.Allow, "nobody", authz.Action("documents.view")),
			authz.WithObjectFetcherFn("*", func(_ context.Context, key any) (any, error) {
				fetched = append(fetched, key)
				return key, nil
			}),
			authz.WithRoleDescriberFn("*", func(context.Context, auth.Identity, any, authz.Scope) ([]authz.Role, error) {
				return nil, nil
			}),
		)
		called, err := unary(t, ap, authztest.AuthzTestService_GetDocument_FullMethodName, &authztest.GetDocumentRequest{DocumentId: "1"})
		require.ErrorIs(t, err, authz.ErrPermissionDenied)
		assert.False(t, called)
		assert.Equal(t, []any{"1"}, fetched, "the annotation was evaluated")
	})

	t.Run("strict: annotated methods are authorized as usual", func(t *testing.T) {
		var fetched []any
		ap := permissivePlugin(&fetched, authz.RequireAnnotations())
		called, err := unary(t, ap, authztest.AuthzTestService_GetDocument_FullMethodName, &authztest.GetDocumentRequest{DocumentId: "1"})
		require.NoError(t, err)
		assert.True(t, called)
	})

	t.Run("public markers do nothing outside strict mode", func(t *testing.T) {
		called, err := unary(t, authz.Plugin(authz.WithPublicMethods("/other.Service/M")), noPolicy, req)
		require.NoError(t, err)
		assert.True(t, called)
	})
}

func TestStrictMode_BuiltinServices(t *testing.T) {
	ap := authz.Plugin(authz.RequireAnnotations())
	for _, m := range []string{
		"/prefab.MetaService/ClientConfig",
		"/prefab.auth.AuthService/Login",
		"/prefab.auth.AuthService/Logout",
		"/prefab.auth.AuthService/Identity",
		"/prefab.auth.AuthService/AssumeIdentity",
	} {
		assert.True(t, ap.IsPublic(m), m)
	}
	for _, m := range []string{
		"/grpc.reflection.v1.ServerReflection/ServerReflectionInfo",
		"/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo",
		"/grpc.health.v1.Health/Check",
		"/prefab.MetaServiceX/ClientConfig",
		"/prefab.auth.AuthServiceX/Login",
		"/prefab.auth/AuthService",
		"prefab.MetaService",
		"/prefab.MetaService",
		"",
		"/",
	} {
		assert.False(t, ap.IsPublic(m), "%q must not be public by default", m)
	}
}

func TestDebugHandler_StrictMode(t *testing.T) {
	render := func(ap *authz.AuthzPlugin) string {
		rec := httptest.NewRecorder()
		ap.DebugHandler(rec, httptest.NewRequest(http.MethodGet, "/debug/authz", nil))
		return rec.Body.String()
	}
	body := render(authz.Plugin(authz.RequireAnnotations(), authz.WithPublicMethods("/acme.Status/Ping", "/acme.Health/*")))
	assert.Contains(t, body, "ON: methods without an authz annotation are denied")
	assert.Contains(t, body, "/acme.Status/Ping\n")
	assert.Contains(t, body, "/acme.Health/*\n")
	assert.Contains(t, body, "/prefab.auth.AuthService/* (built-in)")
	assert.Contains(t, body, "/prefab.MetaService/* (built-in)")

	assert.Contains(t, render(authz.Plugin()), "OFF: methods without an authz annotation are not authorized")
}

func TestWithPublicMethods_RejectsBroadOrMalformedEntries(t *testing.T) {
	for _, entry := range []string{
		"", "/", "*", "/*", "/*/*", "*/*", "/pkg.Service", "/pkg.Service/", "pkg.Service", "//Method",
		"/pkg.Service/Get*", "/pkg.Service/*Get", "/pkg.*/Method", "/pkg.*/*", "/*.Service/*",
		"/pkg.Service/a/b", "/pkg.Service/ *", "/pkg. Service/Method", "/pkg.Service/**",
	} {
		assert.Panics(t, func() { authz.Plugin(authz.WithPublicMethods(entry)) }, "entry %q", entry)
	}
	assert.NotPanics(t, func() {
		authz.Plugin(authz.WithPublicMethods("/pkg.Service/Method", "pkg.Service/Method", "/pkg.Service/*"))
	})
}

func TestStrictMode_ConfigKey(t *testing.T) {
	noPolicy := authztest.AuthzTestService_NoPolicy_FullMethodName
	key := authz.ConfigKeyRequireAnnotations
	require.False(t, prefab.ConfigExists(key), "test assumes the key is unset by default")
	t.Cleanup(func() { prefab.Config.Delete(key) })

	require.NoError(t, prefab.Config.Set(key, true))
	called, err := unary(t, authz.Plugin(), noPolicy, &authztest.Request{})
	require.ErrorIs(t, err, authz.ErrPermissionDenied)
	assert.False(t, called)

	// Also for plugins made with the builder.
	_, err = unary(t, authz.NewBuilder().Build(), noPolicy, &authztest.Request{})
	require.ErrorIs(t, err, authz.ErrPermissionDenied)

	// An option overrides the config key in either direction.
	called, err = unary(t, authz.Plugin(authz.WithRequireAnnotations(false)), noPolicy, &authztest.Request{})
	require.NoError(t, err)
	assert.True(t, called)

	require.NoError(t, prefab.Config.Set(key, false))
	called, err = unary(t, authz.Plugin(), noPolicy, &authztest.Request{})
	require.NoError(t, err)
	assert.True(t, called)

	_, err = unary(t, authz.Plugin(authz.RequireAnnotations()), noPolicy, &authztest.Request{})
	require.ErrorIs(t, err, authz.ErrPermissionDenied)
}

// An annotation that names a resource needs an object ID. A request with an
// empty ID must not reach the fetcher, the describer or the handler.
func TestObjectID_EmptyIsRejected(t *testing.T) {
	for _, strict := range []bool{false, true} {
		t.Run(fmt.Sprintf("strict=%v", strict), func(t *testing.T) {
			var fetched []any
			ap := permissivePlugin(&fetched, authz.WithRequireAnnotations(strict))

			for name, tc := range map[string]struct {
				method string
				req    proto.Message
			}{
				"empty document id":          {authztest.AuthzTestService_GetDocument_FullMethodName, &authztest.GetDocumentRequest{}},
				"empty id with a scope":      {authztest.AuthzTestService_GetDocument_FullMethodName, &authztest.GetDocumentRequest{OrgId: "org"}},
				"empty id on another method": {authztest.AuthzTestService_SaveDocument_FullMethodName, &authztest.SaveDocumentRequest{Title: "x"}},
				"empty org id":               {authztest.AuthzTestService_ListDocuments_FullMethodName, &authztest.ListDocumentsRequest{}},
			} {
				t.Run(name, func(t *testing.T) {
					called, err := unary(t, ap, tc.method, tc.req)
					require.Error(t, err)
					assert.Equal(t, codes.InvalidArgument, errors.Code(err), "got %v", err)
					assert.False(t, called, "handler must not run")
					assert.Empty(t, fetched, "fetcher must not be called with an empty id")
				})
			}

			t.Run("a non-empty id is passed through", func(t *testing.T) {
				called, err := unary(t, ap, authztest.AuthzTestService_GetDocument_FullMethodName, &authztest.GetDocumentRequest{DocumentId: "7"})
				require.NoError(t, err)
				assert.True(t, called)
				assert.Equal(t, []any{"7"}, fetched)
			})

			t.Run("an action-only method needs no id", func(t *testing.T) {
				fetched = nil
				called, err := unary(t, ap, authztest.AuthzTestService_Self_FullMethodName, &authztest.Request{})
				require.NoError(t, err)
				assert.True(t, called)
				assert.Equal(t, []any{nil}, fetched)
			})
		})
	}
}

// A method that names a resource but whose request type has no
// (prefab.authz.id) field cannot identify the object. It used to call the
// fetcher with a nil key; now it is rejected, for unary and streaming methods.
func TestObjectID_MissingFieldIsRejected(t *testing.T) {
	var fetched []any
	ap := permissivePlugin(&fetched)

	t.Run("unary", func(t *testing.T) {
		called, err := unary(t, ap, "/"+misconfiguredService+"/NoID", &authztest.Request{Field: "x"})
		require.Error(t, err)
		assert.Equal(t, codes.Internal, errors.Code(err))
		assert.Contains(t, err.Error(), "(prefab.authz.id)")
		assert.Contains(t, err.Error(), "NoID")
		assert.False(t, called)
		assert.Empty(t, fetched)
	})

	t.Run("stream", func(t *testing.T) {
		ctx := auth.WithIdentityForTest(t.Context(), auth.Identity{Subject: "alice", Provider: "test", SessionID: "s"})
		called := false
		err := ap.StreamInterceptor(nil, &fakeStream{ctx: ctx},
			&grpc.StreamServerInfo{FullMethod: "/" + misconfiguredService + "/NoIDStream", IsClientStream: true, IsServerStream: true},
			func(any, grpc.ServerStream) error {
				called = true
				return nil
			})
		require.Error(t, err)
		assert.Equal(t, codes.Internal, errors.Code(err))
		assert.Contains(t, err.Error(), "(prefab.authz.id)")
		assert.False(t, called)
		assert.Empty(t, fetched)
	})
}

type fakeStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (f *fakeStream) Context() context.Context { return f.ctx }

func TestStrictMode_UnannotatedStream(t *testing.T) {
	info := &grpc.StreamServerInfo{FullMethod: streamMethod("Open"), IsServerStream: true}
	run := func(ap *authz.AuthzPlugin, fullMethod string) (bool, error) {
		called := false
		i := *info
		i.FullMethod = fullMethod
		err := ap.StreamInterceptor(nil, &fakeStream{ctx: auth.WithIdentityForTest(t.Context(), auth.Identity{})}, &i,
			func(any, grpc.ServerStream) error {
				called = true
				return nil
			})
		return called, err
	}

	called, err := run(authz.Plugin(), streamMethod("Open"))
	require.NoError(t, err)
	assert.True(t, called, "non-strict: unannotated stream runs")

	called, err = run(authz.Plugin(authz.RequireAnnotations()), streamMethod("Open"))
	require.ErrorIs(t, err, authz.ErrPermissionDenied)
	assert.False(t, called, "strict: unannotated stream is denied")

	called, err = run(authz.Plugin(authz.RequireAnnotations(), authz.WithPublicMethods(streamMethod("Open"))), streamMethod("Open"))
	require.NoError(t, err)
	assert.True(t, called, "strict: public stream runs")

	// A streaming method with no proto descriptor at all cannot be annotated,
	// so in strict mode it must be public to run.
	called, err = run(authz.Plugin(authz.RequireAnnotations()), "/no.descriptor.Service/Stream")
	require.ErrorIs(t, err, authz.ErrPermissionDenied)
	assert.False(t, called)

	called, err = run(authz.Plugin(), "/no.descriptor.Service/Stream")
	require.NoError(t, err)
	assert.True(t, called)
}

// warnRecorder captures the warnings the plugin logs at startup.
type warnRecorder struct {
	logging.Logger
	mu    sync.Mutex
	warns []string
}

func (w *warnRecorder) Warn(args ...any) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.warns = append(w.warns, fmt.Sprint(args...))
}

func (w *warnRecorder) Warnf(format string, args ...any) { w.Warn(fmt.Sprintf(format, args...)) }

func (w *warnRecorder) all() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return strings.Join(w.warns, "\n")
}

func TestInit_StrictModeNotice(t *testing.T) {
	init := func(ap *authz.AuthzPlugin) string {
		rec := &warnRecorder{}
		require.NoError(t, ap.Init(logging.With(t.Context(), rec), &prefab.Registry{}))
		return rec.all()
	}

	notice := init(authz.Plugin())
	assert.Contains(t, notice, "strict mode is off")
	assert.Contains(t, notice, "authz.RequireAnnotations()")
	assert.Contains(t, notice, authz.ConfigKeyRequireAnnotations)
	assert.Contains(t, notice, "default in a future release")
	assert.Equal(t, 1, strings.Count(notice, "\n")+1, "one line")

	assert.Empty(t, init(authz.Plugin(authz.RequireAnnotations())), "no notice in strict mode")
	assert.Empty(t, init(authz.Plugin(authz.WithRequireAnnotations(false))), "no notice when explicitly non-strict")
}

// startErr builds a server and returns the error from Start, which is expected
// to fail during plugin initialization, before it listens.
func startErr(t *testing.T, opts ...prefab.ServerOption) error {
	t.Helper()
	ctx := logging.With(context.Background(), logging.NewDevLogger())
	s := prefab.New(append([]prefab.ServerOption{prefab.WithContext(ctx), prefab.WithHost("127.0.0.1"), prefab.WithPort(0)}, opts...)...)
	errCh := make(chan error, 1)
	go func() { errCh <- s.Start() }()
	select {
	case err := <-errCh:
		return err
	case <-time.After(2 * time.Second):
		_ = s.Shutdown()
		return nil
	}
}

func TestInit_MisconfiguredAnnotationIsAStartupError(t *testing.T) {
	for _, strict := range []bool{false, true} {
		err := startErr(t,
			prefab.WithPlugin(auth.Plugin()),
			prefab.WithPlugin(authz.Plugin(authz.WithRequireAnnotations(strict))),
			prefab.WithGRPCService(misconfiguredServiceDesc(), struct{}{}),
		)
		require.Error(t, err, "strict=%v", strict)
		assert.Contains(t, err.Error(), misconfiguredService)
		assert.Contains(t, err.Error(), "(prefab.authz.id)")
		assert.Contains(t, err.Error(), "prefab.authz_test.Request")
	}
}

func TestStrictMode_EndToEnd(t *testing.T) {
	svc := newStreamTestServer()
	rec := &warnRecorder{Logger: logging.NewDevLogger()}
	ts := startTestServer(t,
		prefab.WithContext(logging.With(context.Background(), rec)),
		prefab.WithPlugin(auth.Plugin()),
		prefab.WithPlugin(streamAuthzPlugin(nil,
			authz.RequireAnnotations(),
			authz.WithPublicMethods(streamMethod("OpenChat")),
		)),
		prefab.WithGRPCService(svc.serviceDesc(), svc),
		prefab.WithGRPCService(&authztest.AuthzTestService_ServiceDesc, &authztest.UnimplementedAuthzTestServiceServer{}),
		prefab.WithGRPCReflection(),
	)
	f := &streamFixture{testServer: ts, svc: svc}

	// Login goes through AuthService, which is public by default.
	alice := as(t.Context(), ts.login(t, "alice"))

	t.Run("startup warning lists the methods strict mode will deny", func(t *testing.T) {
		warnings := rec.all()
		assert.Contains(t, warnings, "strict mode is on and will deny")
		assert.Contains(t, warnings, streamMethod("Open"))
		assert.Contains(t, warnings, authztest.AuthzTestService_NoPolicy_FullMethodName)
		assert.Contains(t, warnings, "ServerReflection")
		assert.NotContains(t, warnings, streamMethod("OpenChat")+",")
		assert.NotContains(t, warnings, "/prefab.auth.AuthService/")
		assert.NotContains(t, warnings, "/prefab.MetaService/")
	})

	t.Run("built-in services work", func(t *testing.T) {
		who, err := auth.NewAuthServiceClient(ts.conn).Identity(alice, &auth.IdentityRequest{})
		require.NoError(t, err)
		assert.Equal(t, "alice", who.Subject)

		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, ts.baseURL+"/api/meta/config", nil)
		require.NoError(t, err)
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		assert.Equal(t, http.StatusOK, resp.StatusCode, string(body))
	})

	t.Run("unannotated unary method is denied, even when authenticated", func(t *testing.T) {
		client := authztest.NewAuthzTestServiceClient(ts.conn)
		for _, ctx := range []context.Context{t.Context(), alice} {
			_, err := client.NoPolicy(ctx, &authztest.Request{})
			assert.Equal(t, codes.PermissionDenied, status.Code(err), "got %v", err)
		}
	})

	t.Run("unannotated streaming method is denied before the handler runs", func(t *testing.T) {
		out, err := f.call(t, alice, "Open", &authztest.Request{Field: "x"})
		assert.Equal(t, codes.PermissionDenied, status.Code(err), "got %v", err)
		assert.Empty(t, out)
		assert.Zero(t, svc.startedCount("Open"))
	})

	t.Run("public streaming method runs", func(t *testing.T) {
		out, err := f.call(t, t.Context(), "OpenChat", &authztest.Request{Field: "x"})
		require.NoError(t, err)
		assert.Len(t, out, 2)
	})

	t.Run("annotated streaming method is authorized as usual", func(t *testing.T) {
		out, err := f.call(t, alice, "Watch", doc("1"))
		require.NoError(t, err)
		require.Len(t, out, 1)

		_, err = f.call(t, alice, "Watch", doc("2"))
		assert.Equal(t, codes.PermissionDenied, status.Code(err))

		_, err = f.call(t, alice, "Watch", doc(""))
		assert.Equal(t, codes.InvalidArgument, status.Code(err), "empty object id")
	})

	t.Run("reflection is not public unless listed", func(t *testing.T) {
		cs, err := ts.conn.NewStream(t.Context(), &grpc.StreamDesc{ClientStreams: true, ServerStreams: true},
			"/grpc.reflection.v1.ServerReflection/ServerReflectionInfo")
		require.NoError(t, err)
		err = cs.RecvMsg(&authztest.Response{})
		assert.Equal(t, codes.PermissionDenied, status.Code(err), "got %v", err)
	})
}
