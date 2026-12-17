package authz

import (
	"context"
	"sort"
	"strings"

	"github.com/dpup/prefab"
	"github.com/dpup/prefab/errors"
	"github.com/dpup/prefab/logging"
	"github.com/dpup/prefab/plugins/auth"
	"github.com/dpup/prefab/serverutil"

	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/descriptorpb"
)

// ConfigKeyRequireAnnotations is the config key that turns strict mode on
// ("true") or explicitly off ("false").
const ConfigKeyRequireAnnotations = "authz.requireAnnotations"

func init() {
	prefab.RegisterConfigKeys(
		prefab.ConfigKeyInfo{
			Key: ConfigKeyRequireAnnotations,
			Description: "Strict mode: deny RPCs that have no (prefab.authz.action) annotation unless they are " +
				"marked public with authz.WithPublicMethods. Defaults to false; will default to true in a future release",
			Type: "bool",
		},
	)
}

// builtinPublicServices are prefab's own GRPC services that carry no authz
// annotations and must stay reachable in strict mode. Each of them performs its
// own checks:
//
//   - prefab.MetaService: client configuration and the CSRF token, which a
//     client needs before it can log in.
//   - prefab.auth.AuthService: Login and Logout are by definition callable
//     without an identity; Identity only describes the caller's own identity;
//     AssumeIdentity authorizes itself through the delegation admin check.
var builtinPublicServices = []string{
	prefab.MetaService_ServiceDesc.ServiceName,
	auth.AuthService_ServiceDesc.ServiceName,
}

func newPlugin() *AuthzPlugin {
	ap := &AuthzPlugin{}
	if prefab.ConfigExists(ConfigKeyRequireAnnotations) {
		ap.requireAnnotations = prefab.ConfigBool(ConfigKeyRequireAnnotations)
		ap.strictConfigured = true
	}
	return ap
}

// RequireAnnotations turns on strict mode: every RPC, unary or streaming, must
// either carry a (prefab.authz.action) annotation, in which case it is
// authorized as usual, or be marked public with WithPublicMethods. Any other
// RPC is denied with PermissionDenied, so a method that someone forgot to
// annotate is closed rather than open.
//
// Prefab's own services (MetaService and the auth plugin's AuthService) are
// public by default because they perform their own checks. Nothing else is: in
// particular the gRPC reflection and health services must be listed with
// WithPublicMethods if they should be reachable.
//
// Strict mode only concerns GRPC methods (including those reached through the
// gateway or an SSE endpoint). Plain HTTP handlers are not affected.
//
// Strict mode is off by default in this release and can also be enabled with
// the config key "authz.requireAnnotations". It will become the default in a
// future release; a notice is logged at startup while it is neither enabled nor
// explicitly disabled.
func RequireAnnotations() AuthzOption {
	return func(ap *AuthzPlugin) {
		ap.SetRequireAnnotations(true)
	}
}

// WithRequireAnnotations sets strict mode explicitly, overriding the
// "authz.requireAnnotations" config key. WithRequireAnnotations(false) records
// a deliberate decision to stay non-strict and silences the startup notice.
// See RequireAnnotations.
func WithRequireAnnotations(require bool) AuthzOption {
	return func(ap *AuthzPlugin) {
		ap.SetRequireAnnotations(require)
	}
}

// WithPublicMethods marks GRPC methods as public: in strict mode they may be
// called without an authz annotation. Each entry is either a full method name
// or every method of a service:
//
//	authz.WithPublicMethods(
//		"/acme.StatusService/Ping",   // one method
//		"/grpc.health.v1.Health/*",   // every method of a service
//	)
//
// The leading slash is optional. Broader patterns are not supported: there is
// deliberately no way to mark everything public. Malformed entries panic.
//
// Marking a method public never weakens a method that has an annotation: an
// annotated method is always authorized. Public methods have no effect outside
// strict mode.
func WithPublicMethods(methods ...string) AuthzOption {
	return func(ap *AuthzPlugin) {
		ap.MarkPublic(methods...)
	}
}

// RequireAnnotations turns on strict mode for the builder. See the package
// level RequireAnnotations.
func (b *Builder) RequireAnnotations() *Builder {
	b.plugin.SetRequireAnnotations(true)
	return b
}

// WithPublicMethods marks methods as public for the builder. See the package
// level WithPublicMethods.
func (b *Builder) WithPublicMethods(methods ...string) *Builder {
	b.plugin.MarkPublic(methods...)
	return b
}

// SetRequireAnnotations turns strict mode on or off. See RequireAnnotations.
func (ap *AuthzPlugin) SetRequireAnnotations(require bool) {
	ap.requireAnnotations = require
	ap.strictConfigured = true
}

// MarkPublic marks GRPC methods as public. See WithPublicMethods.
func (ap *AuthzPlugin) MarkPublic(methods ...string) {
	if ap.publicMethods == nil {
		ap.publicMethods = map[string]bool{}
		ap.publicServices = map[string]bool{}
	}
	for _, entry := range methods {
		service, method, ok := parsePublicEntry(entry)
		if !ok {
			panic("authz: invalid public method '" + entry + "': expected \"/package.Service/Method\" or " +
				"\"/package.Service/*\"")
		}
		if method == "*" {
			ap.publicServices[service] = true
		} else {
			ap.publicMethods["/"+service+"/"+method] = true
		}
	}
}

// parsePublicEntry splits "/package.Service/Method" (leading slash optional)
// into its service and method, where method may be "*". Wildcards are not
// allowed anywhere else.
func parsePublicEntry(entry string) (service, method string, ok bool) {
	entry = strings.TrimPrefix(entry, "/")
	service, method, found := strings.Cut(entry, "/")
	if !found || service == "" || method == "" {
		return "", "", false
	}
	if strings.ContainsAny(service, "*/ ") || strings.ContainsAny(method, "/ ") {
		return "", "", false
	}
	if method != "*" && strings.Contains(method, "*") {
		return "", "", false
	}
	return service, method, true
}

// IsPublic reports whether a GRPC method ("/package.Service/Method") is public,
// either because it was marked with WithPublicMethods or because it belongs to
// one of prefab's own services.
func (ap *AuthzPlugin) IsPublic(fullMethod string) bool {
	if ap.publicMethods[fullMethod] {
		return true
	}
	service, _, ok := strings.Cut(strings.TrimPrefix(fullMethod, "/"), "/")
	if !ok {
		return false
	}
	if ap.publicServices[service] {
		return true
	}
	for _, builtin := range builtinPublicServices {
		if service == builtin {
			return true
		}
	}
	return false
}

// checkUnannotated decides whether a method without an authz annotation may
// run. Outside strict mode it always may.
func (ap *AuthzPlugin) checkUnannotated(ctx context.Context, fullMethod string) error {
	// A resource without an action is a mistake that is reported at startup;
	// if the method is reached anyway it must not run as if it were unannotated.
	if err := checkResourceHasAction(fullMethod); err != nil {
		return err
	}
	if !ap.requireAnnotations || ap.IsPublic(fullMethod) {
		return nil
	}
	logging.Track(ctx, "authz.reason", "no authz annotation (strict mode)")
	if ap.auditLogger != nil {
		identity, _ := auth.IdentityFromContext(ctx)
		ap.auditLogger(ctx, AuthzDecision{
			Resource: fullMethod,
			Identity: identity,
			Effect:   Deny,
			Reason:   "no authz annotation (strict mode)",
		})
	}
	return errors.WithUserPresentableMessage(
		errors.Mark(ErrPermissionDenied, 0).Append(
			"strict mode: "+fullMethod+" has no (prefab.authz.action) annotation and is not listed in authz.WithPublicMethods"),
		"Access denied: this method is not available",
	)
}

// idFields returns the fields of a request message tagged with (prefab.authz.id).
func idFields(md protoreflect.MessageDescriptor) []protoreflect.FieldDescriptor {
	var out []protoreflect.FieldDescriptor
	fields := md.Fields()
	for i := range fields.Len() {
		fd := fields.Get(i)
		opts, _ := fd.Options().(*descriptorpb.FieldOptions)
		if proto.HasExtension(opts, E_Id) {
			out = append(out, fd)
		}
	}
	return out
}

// needsObjectID reports whether a method's annotations name a specific kind of
// object, in which case the request must say which object.
func needsObjectID(objectKey string) bool {
	return objectKey != "" && objectKey != "*"
}

// checkObjectIDField verifies that a method annotated with a resource has a
// request type that can identify the object: exactly one field tagged with
// (prefab.authz.id). Without it the object fetcher would be called with a nil
// key and the decision would not be about any particular object.
func checkObjectIDField(objectKey, fullMethod string, input protoreflect.MessageDescriptor) error {
	if !needsObjectID(objectKey) {
		return nil
	}
	switch n := len(idFields(input)); n {
	case 1:
		return nil
	case 0:
		return errors.Codef(codes.Internal, "authz error: %s is annotated with (prefab.authz.resource) = \"%s\" but its "+
			"request type %s has no field tagged (prefab.authz.id); tag the field that identifies the %s, or annotate "+
			"the method with the resource that the request does identify", fullMethod, objectKey, input.FullName(), objectKey)
	default:
		return errors.Codef(codes.Internal, "authz error: %s: request type %s has %d fields tagged (prefab.authz.id), "+
			"expected exactly one", fullMethod, input.FullName(), n)
	}
}

// requestObject extracts the object ID and scope from a request, and fails
// closed when the method's annotations need an object ID that the request does
// not provide.
func requestObject(objectKey, fullMethod string, req proto.Message) (objectID any, scope string, err error) {
	if err := checkObjectIDField(objectKey, fullMethod, req.ProtoReflect().Descriptor()); err != nil {
		return nil, "", err
	}
	objectID, scope, err = FieldOptions(req)
	if err != nil {
		return nil, "", err
	}
	if needsObjectID(objectKey) && !objectIDIsSet(req) {
		field := "id"
		if v, ok := serverutil.FieldOption(req, E_Id); ok {
			field = v[0].FieldName
		}
		return nil, "", errors.WithUserPresentableMessage(
			errors.Codef(codes.InvalidArgument, "authz error: %s: request field '%s' (prefab.authz.id) is empty", fullMethod, field),
			"Missing required field '%s'", field,
		)
	}
	return objectID, scope, nil
}

// objectIDIsSet reports whether the request populates its (prefab.authz.id)
// field, using proto field presence:
//
//   - a plain proto3 scalar, string or bytes field is set when it is not the
//     zero value, so "" and 0 are "no id";
//   - a field with explicit presence (proto3 `optional`, proto2, a oneof member
//     or a message) is set when the client set it, so an explicitly sent 0 or ""
//     is an id in its own right;
//   - a repeated or map field is set when it is not empty.
func objectIDIsSet(req proto.Message) bool {
	m := req.ProtoReflect()
	ids := idFields(m.Descriptor())
	return len(ids) == 1 && m.Has(ids[0])
}

// From prefab.InitializablePlugin. Logs the strict mode notice. The methods
// registered with the server are validated in ValidateStart, once every plugin
// has been initialized.
func (ap *AuthzPlugin) Init(ctx context.Context, _ *prefab.Registry) error {
	// The registry can be initialized outside a server (in tests), where the
	// context may not carry a logger.
	ctx = logging.EnsureLogger(ctx)

	if !ap.requireAnnotations && !ap.strictConfigured {
		logging.Warn(ctx, "authz: strict mode is off, so RPCs without a (prefab.authz.action) annotation are not "+
			"authorized. Enable it with authz.RequireAnnotations() or "+ConfigKeyRequireAnnotations+": true; it will "+
			"become the default in a future release (set "+ConfigKeyRequireAnnotations+": false to keep this behaviour "+
			"and silence this notice).")
	}
	return nil
}

// From prefab.StartValidatorPlugin. Validates the authz annotations of every
// GRPC method registered with the server, so that misconfiguration is reported
// at startup instead of on the first request. It runs after every plugin has
// been initialized, so services that other plugins register from their Init
// are included.
//
// All misannotated methods are reported in one error. Two warnings are logged:
// the methods strict mode will deny, and WithPublicMethods entries that match
// no registered method.
func (ap *AuthzPlugin) ValidateStart(ctx context.Context) error {
	ctx = logging.EnsureLogger(ctx)

	server, ok := prefab.ServerFromContext(ctx)
	if !ok {
		return nil
	}
	var methods []string
	for service, info := range server.GRPCServiceInfo() {
		for _, m := range info.Methods {
			methods = append(methods, "/"+service+"/"+m.Name)
		}
	}
	sort.Strings(methods)

	unannotated, err := ap.validateMethods(methods)
	if err != nil {
		return err
	}

	if ap.requireAnnotations && len(unannotated) > 0 {
		logging.Warnf(ctx, "authz: strict mode is on and will deny %d method(s) that have no (prefab.authz.action) "+
			"annotation and are not listed in authz.WithPublicMethods: %s", len(unannotated), strings.Join(unannotated, ", "))
	}
	if unknown := ap.unknownPublicEntries(methods); len(unknown) > 0 {
		logging.Warnf(ctx, "authz: %d authz.WithPublicMethods entr(ies) match no registered GRPC method: %s. "+
			"Check for typos and renamed services; an entry that matches nothing marks nothing public.",
			len(unknown), strings.Join(unknown, ", "))
	}
	return nil
}

// unknownPublicEntries returns the WithPublicMethods entries that name no
// method (or, for "/Service/*", no service) among the registered methods.
func (ap *AuthzPlugin) unknownPublicEntries(registered []string) []string {
	methods := make(map[string]bool, len(registered))
	services := map[string]bool{}
	for _, m := range registered {
		methods[m] = true
		if service, _, ok := strings.Cut(strings.TrimPrefix(m, "/"), "/"); ok {
			services[service] = true
		}
	}
	var unknown []string
	for m := range ap.publicMethods {
		if !methods[m] {
			unknown = append(unknown, m)
		}
	}
	for service := range ap.publicServices {
		if !services[service] {
			unknown = append(unknown, "/"+service+"/*")
		}
	}
	sort.Strings(unknown)
	return unknown
}

// validateMethods checks the annotations of the given methods and returns the
// ones that have no annotation and are not public. Every misannotated method
// is reported, in a single error.
func (ap *AuthzPlugin) validateMethods(fullMethods []string) (unannotated []string, err error) {
	var problems []string
	for _, fullMethod := range fullMethods {
		objectKey, action, _ := MethodOptionsByName(fullMethod)
		if action == "" {
			if err := checkResourceHasAction(fullMethod); err != nil {
				problems = append(problems, err.Error())
				continue
			}
			if !ap.IsPublic(fullMethod) {
				unannotated = append(unannotated, fullMethod)
			}
			continue
		}
		methodDesc, ok := serverutil.MethodDescriptor(fullMethod)
		if !ok {
			continue
		}
		if err := checkObjectIDField(objectKey, fullMethod, methodDesc.Input()); err != nil {
			problems = append(problems, err.Error())
		}
	}
	if len(problems) > 0 {
		return nil, errors.Codef(codes.Internal, "authz: %d method(s) have invalid authz annotations:\n  - %s",
			len(problems), strings.Join(problems, "\n  - "))
	}
	return unannotated, nil
}

// checkResourceHasAction rejects a method that is annotated with
// (prefab.authz.resource) but not with (prefab.authz.action). Without an action
// nothing is authorized, so the resource annotation would be silently ignored
// and the method would be open (or, in strict mode, denied for a reason that
// has nothing to do with the resource).
func checkResourceHasAction(fullMethod string) error {
	resource, ok := serverutil.MethodOptionByName(fullMethod, E_Resource)
	if !ok {
		return nil
	}
	if v, hasAction := serverutil.MethodOptionByName(fullMethod, E_Action); hasAction && v != "" {
		return nil
	}
	return errors.Codef(codes.Internal, "authz error: %s is annotated with (prefab.authz.resource) = \"%v\" but has no "+
		"(prefab.authz.action), so nothing would be authorized; add the action or remove the resource", fullMethod, resource)
}
