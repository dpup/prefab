package authz

import (
	"context"
	"io"
	"sync"

	"github.com/dpup/prefab/errors"
	"github.com/dpup/prefab/serverutil"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
)

// StreamInterceptor enforces authorization policies on streaming RPCs. It is
// the stream counterpart of Interceptor and reads the same method and field
// annotations.
//
// A streaming method is authorized before its handler runs:
//
//   - If the request message type has no field tagged with (prefab.authz.id) or
//     (prefab.authz.scope), the decision does not depend on the request, so the
//     caller is authorized when the stream is opened.
//   - Otherwise the interceptor itself receives the first message from the
//     client, authorizes it, and only then starts the handler, which receives
//     that message from its first Recv as usual. For a server-streaming RPC the
//     first message is the request. If the client closes the stream without
//     sending a message the call is rejected, since there is nothing to
//     authorize against.
//   - On client-streaming and bidirectional RPCs every later message is also
//     authorized before the handler sees it. A message that names the same
//     object and scope as the previously authorized message is not
//     re-evaluated; a message that names a different object or scope is
//     authorized in its own right and, if denied, Recv returns the error and
//     the message is not delivered.
//   - "Header then chunks": a message after the first whose id field is unset
//     and whose scope is empty names no object of its own. It is taken to
//     continue the object that was last authorized and is delivered without a
//     new decision. The first message never gets this treatment, and a later
//     message that sets either field is authorized as above. Handlers must
//     treat such a message as belonging to the last object named on the
//     stream, never as "no object" or "every object".
//
// An annotated method whose request type cannot be resolved is rejected rather
// than run unauthorized. In strict mode (RequireAnnotations) a streaming method
// without an annotation is denied unless it is public, as for unary methods.
func (ap *AuthzPlugin) StreamInterceptor(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
	objectKey, action, defaultEffect := MethodOptionsByName(info.FullMethod)
	if action == "" {
		// No policies to enforce, unless strict mode requires an annotation.
		if err := ap.checkUnannotated(ss.Context(), info.FullMethod); err != nil {
			return err
		}
		return handler(srv, ss)
	}

	base := AuthorizeParams{
		ObjectKey:     objectKey,
		Action:        action,
		DefaultEffect: defaultEffect,
		Info:          info.FullMethod,
	}

	methodDesc, ok := serverutil.MethodDescriptor(info.FullMethod)
	if !ok {
		return errors.Codef(codes.Internal, "authz error: no method descriptor for %s", info.FullMethod)
	}

	if err := checkObjectIDField(objectKey, info.FullMethod, methodDesc.Input()); err != nil {
		return err
	}

	if !hasAuthzFields(methodDesc.Input()) {
		// Nothing in the request affects the decision: authorize up front.
		if err := ap.Authorize(ss.Context(), base); err != nil {
			return err
		}
		return handler(srv, ss)
	}

	// The decision depends on the request. Receive the first message here, so
	// that the handler does not start until it has been authorized.
	msgType, err := protoregistry.GlobalTypes.FindMessageByName(methodDesc.Input().FullName())
	if err != nil {
		return errors.Codef(codes.Internal, "authz error: cannot resolve request type %s for %s: %v",
			methodDesc.Input().FullName(), info.FullMethod, err)
	}
	first := msgType.New().Interface()
	if err := ss.RecvMsg(first); err != nil {
		if errors.Is(err, io.EOF) {
			return errors.Codef(codes.InvalidArgument,
				"authz error: %s was closed before sending a request to authorize", info.FullMethod)
		}
		return err
	}

	authorized := &authorizedStream{ServerStream: ss, ap: ap, base: base, first: first}
	if err := authorized.authorize(first); err != nil {
		return err
	}
	return handler(srv, authorized)
}

// hasAuthzFields reports whether a request message has fields that feed the
// authorization decision.
func hasAuthzFields(md protoreflect.MessageDescriptor) bool {
	fields := md.Fields()
	for i := range fields.Len() {
		opts, _ := fields.Get(i).Options().(*descriptorpb.FieldOptions)
		if proto.HasExtension(opts, E_Id) || proto.HasExtension(opts, E_Scope) || proto.HasExtension(opts, E_Domain) {
			return true
		}
	}
	return false
}

// authorizedStream delivers to the handler only messages that have been
// authorized. The first message has already been received and authorized by
// the interceptor and is replayed on the first RecvMsg.
type authorizedStream struct {
	grpc.ServerStream
	ap   *AuthzPlugin
	base AuthorizeParams

	mu        sync.Mutex
	first     proto.Message // pending replay; nil once delivered
	lastID    any
	lastScope string
	hasLast   bool
}

func (s *authorizedStream) Context() context.Context {
	return s.ServerStream.Context()
}

// authorize authorizes a message, unless it names the same object and scope as
// the last message that was authorized.
func (s *authorizedStream) authorize(msg proto.Message) error {
	if s.hasLast && namesNoObject(msg) {
		// Header then chunks: a later message without an id or scope continues
		// the object that was last authorized.
		return nil
	}
	objectID, scope, err := requestObject(s.base.ObjectKey, s.base.Info, msg)
	if err != nil {
		return err
	}
	if s.hasLast && scope == s.lastScope && sameObjectID(objectID, s.lastID) {
		return nil
	}
	params := s.base
	params.ObjectID = objectID
	params.Scope = Scope(scope)
	if err := s.ap.Authorize(s.ServerStream.Context(), params); err != nil {
		return err
	}
	s.lastID, s.lastScope, s.hasLast = objectID, scope, true
	return nil
}

func (s *authorizedStream) RecvMsg(m any) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.first != nil {
		dst, ok := m.(proto.Message)
		if !ok || dst.ProtoReflect().Descriptor() != s.first.ProtoReflect().Descriptor() {
			return errors.Codef(codes.Internal, "authz error: %s received into %T, expected %T", s.base.Info, m, s.first)
		}
		proto.Reset(dst)
		proto.Merge(dst, s.first)
		s.first = nil
		return nil
	}

	if err := s.ServerStream.RecvMsg(m); err != nil {
		return err
	}
	msg, ok := m.(proto.Message)
	if !ok {
		return errors.Codef(codes.Internal, "authz error: %s received a non-proto message %T", s.base.Info, m)
	}
	if err := s.authorize(msg); err != nil {
		// Do not leave an unauthorized message in the handler's hands.
		proto.Reset(msg)
		return err
	}
	return nil
}

// namesNoObject reports whether a message leaves every field that feeds the
// authorization decision unset: no id, no scope. Presence follows the proto
// rules, so the zero value of a plain proto3 field is unset, while a field
// declared `optional` that was explicitly set (even to zero) is set.
func namesNoObject(msg proto.Message) bool {
	m := msg.ProtoReflect()
	fields := m.Descriptor().Fields()
	for i := range fields.Len() {
		fd := fields.Get(i)
		opts, _ := fd.Options().(*descriptorpb.FieldOptions)
		if !proto.HasExtension(opts, E_Id) && !proto.HasExtension(opts, E_Scope) && !proto.HasExtension(opts, E_Domain) {
			continue
		}
		if !m.Has(fd) {
			continue
		}
		// An explicitly set but empty scope is still "no scope".
		if fd.Kind() == protoreflect.StringKind && !fd.IsList() && m.Get(fd).String() == "" && !proto.HasExtension(opts, E_Id) {
			continue
		}
		return false
	}
	return true
}

// sameObjectID reports whether two object IDs extracted from request fields are
// known to be equal. Only scalar values compare equal; anything else (bytes,
// messages, lists) is treated as different, which costs a re-authorization.
func sameObjectID(a, b any) bool {
	switch av := a.(type) {
	case nil:
		return b == nil
	case string, bool, int32, int64, uint32, uint64, float32, float64, protoreflect.EnumNumber:
		return av == b
	default:
		return false
	}
}
