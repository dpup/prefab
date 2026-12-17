package authz_test

import (
	"context"
	"testing"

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
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"
)

// Hand-built descriptors for the startup validation and presence tests. As
// elsewhere in this package there is no generated code behind them.
const (
	validationPkg       = "prefab.authz_test"
	presenceService     = validationPkg + ".PresenceService"
	resourceOnlyService = validationPkg + ".ResourceOnlyService"
	lateService         = validationPkg + ".LateService"
)

var optionalIDRequest, plainIDRequest protoreflect.MessageDescriptor

func init() {
	idOpts := func() *descriptorpb.FieldOptions {
		opts := &descriptorpb.FieldOptions{}
		proto.SetExtension(opts, authz.E_Id, true)
		return opts
	}
	method := func(name, input, action, resource string) *descriptorpb.MethodDescriptorProto {
		opts := &descriptorpb.MethodOptions{}
		if action != "" {
			proto.SetExtension(opts, authz.E_Action, action)
		}
		if resource != "" {
			proto.SetExtension(opts, authz.E_Resource, resource)
		}
		return &descriptorpb.MethodDescriptorProto{
			Name:       proto.String(name),
			InputType:  proto.String("." + validationPkg + "." + input),
			OutputType: proto.String("." + validationPkg + ".Response"),
			Options:    opts,
		}
	}
	fd := &descriptorpb.FileDescriptorProto{
		Name:       proto.String("plugins/authz/authztest/validation_handwritten.proto"),
		Package:    proto.String(validationPkg),
		Syntax:     proto.String("proto3"),
		Dependency: []string{"plugins/authz/authztest/acltest.proto", "plugins/authz/authz.proto"},
		MessageType: []*descriptorpb.DescriptorProto{
			{
				// message OptionalIDRequest { optional int64 id = 1 [(prefab.authz.id) = true]; }
				Name: proto.String("OptionalIDRequest"),
				Field: []*descriptorpb.FieldDescriptorProto{{
					Name:           proto.String("id"),
					Number:         proto.Int32(1),
					Label:          descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
					Type:           descriptorpb.FieldDescriptorProto_TYPE_INT64.Enum(),
					Proto3Optional: proto.Bool(true),
					OneofIndex:     proto.Int32(0),
					Options:        idOpts(),
				}},
				OneofDecl: []*descriptorpb.OneofDescriptorProto{{Name: proto.String("_id")}},
			},
			{
				// message PlainIDRequest { int64 id = 1 [(prefab.authz.id) = true]; }
				Name: proto.String("PlainIDRequest"),
				Field: []*descriptorpb.FieldDescriptorProto{{
					Name:    proto.String("id"),
					Number:  proto.Int32(1),
					Label:   descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
					Type:    descriptorpb.FieldDescriptorProto_TYPE_INT64.Enum(),
					Options: idOpts(),
				}},
			},
		},
		Service: []*descriptorpb.ServiceDescriptorProto{
			{
				Name: proto.String("PresenceService"),
				Method: []*descriptorpb.MethodDescriptorProto{
					method("GetOptional", "OptionalIDRequest", "documents.view", "document"),
					method("GetPlain", "PlainIDRequest", "documents.view", "document"),
				},
			},
			{
				Name: proto.String("ResourceOnlyService"),
				Method: []*descriptorpb.MethodDescriptorProto{
					method("Forgot", "GetDocumentRequest", "", "document"),
					method("Fine", "GetDocumentRequest", "documents.view", "document"),
				},
			},
			{
				Name: proto.String("LateService"),
				Method: []*descriptorpb.MethodDescriptorProto{
					method("NoID", "Request", "documents.view", "document"),
					method("Unannotated", "Request", "", ""),
				},
			},
		},
	}
	_ = authztest.File_plugins_authz_authztest_acltest_proto
	file, err := protodesc.NewFile(fd, protoregistry.GlobalFiles)
	if err != nil {
		panic(err)
	}
	if err := protoregistry.GlobalFiles.RegisterFile(file); err != nil {
		panic(err)
	}
	optionalIDRequest = file.Messages().ByName("OptionalIDRequest")
	plainIDRequest = file.Messages().ByName("PlainIDRequest")
}

func unaryDesc(service string, methods ...string) *grpc.ServiceDesc {
	desc := &grpc.ServiceDesc{ServiceName: service, HandlerType: (*any)(nil)}
	for _, m := range methods {
		desc.Methods = append(desc.Methods, grpc.MethodDesc{
			MethodName: m,
			Handler: func(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
				in := &authztest.Request{}
				if err := dec(in); err != nil {
					return nil, err
				}
				h := func(context.Context, any) (any, error) { return &authztest.Response{Success: true}, nil }
				if interceptor == nil {
					return h(ctx, in)
				}
				return interceptor(ctx, in, &grpc.UnaryServerInfo{Server: srv, FullMethod: "/" + service + "/" + m}, h)
			},
		})
	}
	return desc
}

// The empty-id check follows proto field presence. A plain proto3 field cannot
// tell 0 from unset, so 0 is "no id". A field declared `optional` can: an
// explicitly sent 0 is a valid id, and only an unset field is rejected.
func TestObjectID_ExplicitPresence(t *testing.T) {
	var fetched []any
	ap := permissivePlugin(&fetched)
	optional := "/" + presenceService + "/GetOptional"
	plain := "/" + presenceService + "/GetPlain"

	msg := func(md protoreflect.MessageDescriptor, id *int64) proto.Message {
		m := dynamicpb.NewMessage(md)
		if id != nil {
			m.Set(md.Fields().ByName("id"), protoreflect.ValueOfInt64(*id))
		}
		return m
	}
	zero, seven := int64(0), int64(7)

	t.Run("optional field: unset is rejected", func(t *testing.T) {
		fetched = nil
		called, err := unary(t, ap, optional, msg(optionalIDRequest, nil))
		assert.Equal(t, codes.InvalidArgument, errors.Code(err), "got %v", err)
		assert.False(t, called)
		assert.Empty(t, fetched)
	})

	t.Run("optional field: explicit zero is a valid id", func(t *testing.T) {
		fetched = nil
		called, err := unary(t, ap, optional, msg(optionalIDRequest, &zero))
		require.NoError(t, err)
		assert.True(t, called)
		assert.Equal(t, []any{int64(0)}, fetched)
	})

	t.Run("optional field: non-zero is a valid id", func(t *testing.T) {
		fetched = nil
		called, err := unary(t, ap, optional, msg(optionalIDRequest, &seven))
		require.NoError(t, err)
		assert.True(t, called)
		assert.Equal(t, []any{int64(7)}, fetched)
	})

	t.Run("plain field: zero is still rejected", func(t *testing.T) {
		fetched = nil
		for _, id := range []*int64{nil, &zero} {
			called, err := unary(t, ap, plain, msg(plainIDRequest, id))
			assert.Equal(t, codes.InvalidArgument, errors.Code(err), "got %v", err)
			assert.False(t, called)
		}
		assert.Empty(t, fetched)

		called, err := unary(t, ap, plain, msg(plainIDRequest, &seven))
		require.NoError(t, err)
		assert.True(t, called)
	})
}

// Every misannotated method is reported in one startup error, so fixing a
// service does not take one restart per method.
func TestValidateStart_AggregatesAllProblems(t *testing.T) {
	err := startErr(t,
		prefab.WithPlugin(auth.Plugin()),
		prefab.WithPlugin(authz.Plugin()),
		prefab.WithGRPCService(misconfiguredServiceDesc(), struct{}{}),
		prefab.WithGRPCService(unaryDesc(resourceOnlyService, "Forgot", "Fine"), struct{}{}),
	)
	require.Error(t, err)
	msg := err.Error()
	assert.Contains(t, msg, "3 method(s) have invalid authz annotations")
	assert.Contains(t, msg, "/"+misconfiguredService+"/NoID is annotated")
	assert.Contains(t, msg, "/"+misconfiguredService+"/NoIDStream is annotated")
	assert.Contains(t, msg, "/"+resourceOnlyService+"/Forgot is annotated")
	assert.NotContains(t, msg, "/"+resourceOnlyService+"/Fine")
}

// A method with (prefab.authz.resource) but no (prefab.authz.action) would be
// treated as unannotated and run unauthorized. It is a startup error, and an
// Internal error if the method is reached anyway.
func TestResourceWithoutAction(t *testing.T) {
	for _, strict := range []bool{false, true} {
		err := startErr(t,
			prefab.WithPlugin(auth.Plugin()),
			prefab.WithPlugin(authz.Plugin(authz.WithRequireAnnotations(strict))),
			prefab.WithGRPCService(unaryDesc(resourceOnlyService, "Forgot", "Fine"), struct{}{}),
		)
		require.Error(t, err, "strict=%v", strict)
		assert.Contains(t, err.Error(), "/"+resourceOnlyService+"/Forgot")
		assert.Contains(t, err.Error(), `(prefab.authz.resource) = "document" but has no (prefab.authz.action)`)
	}

	for name, opts := range map[string][]authz.AuthzOption{
		"non-strict":     nil,
		"strict":         {authz.RequireAnnotations()},
		"strict, public": {authz.RequireAnnotations(), authz.WithPublicMethods("/" + resourceOnlyService + "/*")},
	} {
		t.Run("request time: "+name, func(t *testing.T) {
			var fetched []any
			ap := permissivePlugin(&fetched, opts...)
			called, err := unary(t, ap, "/"+resourceOnlyService+"/Forgot", &authztest.GetDocumentRequest{DocumentId: "1"})
			require.Error(t, err)
			assert.Equal(t, codes.Internal, errors.Code(err), "got %v", err)
			assert.False(t, called, "handler must not run")

			ctx := auth.WithIdentityForTest(t.Context(), auth.Identity{Subject: "alice", Provider: "test", SessionID: "s"})
			err = ap.StreamInterceptor(nil, &fakeStream{ctx: ctx},
				&grpc.StreamServerInfo{FullMethod: "/" + resourceOnlyService + "/Forgot"},
				func(any, grpc.ServerStream) error {
					called = true
					return nil
				})
			assert.Equal(t, codes.Internal, errors.Code(err), "got %v", err)
			assert.False(t, called)
		})
	}
}

// WithPublicMethods entries that match nothing registered are almost always
// typos; they are listed in a startup warning.
func TestValidateStart_WarnsAboutUnknownPublicEntries(t *testing.T) {
	start := func(t *testing.T, opts ...authz.AuthzOption) string {
		t.Helper()
		rec := &warnRecorder{Logger: logging.NewDevLogger()}
		startTestServer(t,
			prefab.WithContext(logging.With(context.Background(), rec)),
			prefab.WithPlugin(auth.Plugin()),
			prefab.WithPlugin(authz.Plugin(opts...)),
			prefab.WithGRPCService(&authztest.AuthzTestService_ServiceDesc, &authztest.UnimplementedAuthzTestServiceServer{}),
		)
		return rec.all()
	}

	t.Run("unknown method and service are listed, known ones are not", func(t *testing.T) {
		warnings := start(t,
			authz.RequireAnnotations(),
			authz.WithPublicMethods(
				authztest.AuthzTestService_NoPolicy_FullMethodName, // exists
				"/prefab.authz_test.AuthzTestService/NoPolicyy",    // typo in the method
				"/prefab.authz_test.AuthzTestServise/*",            // typo in the service
				"/prefab.MetaService/*",                            // exists (built in)
				"grpc.health.v1.Health/Check",                      // not registered
			),
		)
		require.Contains(t, warnings, "authz.WithPublicMethods entr(ies) match no registered GRPC method")
		assert.Contains(t, warnings, "3 authz.WithPublicMethods")
		assert.Contains(t, warnings, "/prefab.authz_test.AuthzTestService/NoPolicyy")
		assert.Contains(t, warnings, "/prefab.authz_test.AuthzTestServise/*")
		assert.Contains(t, warnings, "/grpc.health.v1.Health/Check")
		assert.NotContains(t, warnings, "NoPolicy,")
		assert.NotContains(t, warnings, "/prefab.MetaService/*")
	})

	t.Run("no warning when every entry matches", func(t *testing.T) {
		warnings := start(t,
			authz.RequireAnnotations(),
			authz.WithPublicMethods(authztest.AuthzTestService_NoPolicy_FullMethodName, "/prefab.MetaService/*"),
		)
		assert.NotContains(t, warnings, "match no registered GRPC method")
	})

	t.Run("also outside strict mode", func(t *testing.T) {
		warnings := start(t, authz.WithRequireAnnotations(false), authz.WithPublicMethods("/nope.Service/Method"))
		assert.Contains(t, warnings, "/nope.Service/Method")
	})
}

// latePlugin registers a GRPC service from its Init, after the authz plugin
// has been initialized.
type latePlugin struct {
	desc *grpc.ServiceDesc
}

func (p *latePlugin) Name() string   { return "late" }
func (p *latePlugin) Deps() []string { return []string{authz.PluginName} }

func (p *latePlugin) Init(ctx context.Context, _ *prefab.Registry) error {
	server, ok := prefab.ServerFromContext(ctx)
	if !ok {
		return errors.New("no server in context")
	}
	server.ServiceRegistrar().RegisterService(p.desc, struct{}{})
	return nil
}

// Validation runs after every plugin has been initialized, so a service that a
// later plugin registers from its Init is validated too.
func TestValidateStart_SeesServicesRegisteredAfterInit(t *testing.T) {
	t.Run("a misannotated late method is a startup error", func(t *testing.T) {
		err := startErr(t,
			prefab.WithPlugin(auth.Plugin()),
			prefab.WithPlugin(authz.Plugin()),
			prefab.WithPlugin(&latePlugin{desc: unaryDesc(lateService, "NoID", "Unannotated")}),
		)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "/"+lateService+"/NoID")
		assert.Contains(t, err.Error(), "(prefab.authz.id)")
	})

	t.Run("a late unannotated method is in the strict mode warning and is denied", func(t *testing.T) {
		rec := &warnRecorder{Logger: logging.NewDevLogger()}
		ts := startTestServer(t,
			prefab.WithContext(logging.With(context.Background(), rec)),
			prefab.WithPlugin(auth.Plugin()),
			prefab.WithPlugin(authz.Plugin(authz.RequireAnnotations())),
			prefab.WithPlugin(&latePlugin{desc: unaryDesc(lateService, "Unannotated")}),
		)
		warnings := rec.all()
		assert.Contains(t, warnings, "strict mode is on and will deny")
		assert.Contains(t, warnings, "/"+lateService+"/Unannotated")

		err := ts.conn.Invoke(t.Context(), "/"+lateService+"/Unannotated", &authztest.Request{}, &authztest.Response{})
		assert.Equal(t, codes.PermissionDenied, status.Code(err), "got %v", err)
	})
}

// A unary method without a proto descriptor cannot carry an annotation, so in
// strict mode it is denied unless it is listed as public.
func TestStrictMode_UnaryWithoutDescriptor(t *testing.T) {
	const service = "prefab.authz_test.NoDescriptorStrict"
	for name, tc := range map[string]struct {
		opts []authz.AuthzOption
		want codes.Code
	}{
		"non-strict":     {nil, codes.OK},
		"strict":         {[]authz.AuthzOption{authz.RequireAnnotations()}, codes.PermissionDenied},
		"strict, public": {[]authz.AuthzOption{authz.RequireAnnotations(), authz.WithPublicMethods("/" + service + "/*")}, codes.OK},
	} {
		t.Run(name, func(t *testing.T) {
			ts := startTestServer(t,
				prefab.WithPlugin(auth.Plugin()),
				prefab.WithPlugin(authz.Plugin(tc.opts...)),
				prefab.WithGRPCService(unaryDesc(service, "Do"), struct{}{}),
			)
			err := ts.conn.Invoke(t.Context(), "/"+service+"/Do", &authztest.Request{}, &authztest.Response{})
			assert.Equal(t, tc.want, status.Code(err), "got %v", err)
		})
	}
}
