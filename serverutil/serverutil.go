// TODO: Rename or/and break this package.
package serverutil

import (
	"context"
	"net/http"
	"strconv"
	"strings"

	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
)

// CookiesFromIncomingContext reads a standard HTTP cookie header from the GRPC
// metadata and parses the contents.
func CookiesFromIncomingContext(ctx context.Context) map[string]*http.Cookie {
	md, _ := metadata.FromIncomingContext(ctx)
	return ParseCookies(md[runtime.MetadataPrefix+"cookie"]...)
}

// SendCookie adds an http-set-cookie header for the provided cookie to the
// outgoing GRPC metadata.
func SendCookie(ctx context.Context, cookie *http.Cookie) error {
	if err := cookie.Valid(); err != nil {
		return err
	}
	return SendHeader(ctx, "set-cookie", cookie.String())
}

// SendHeader adds an http header to the outgoing GRPC metadata for forwarding.
func SendHeader(ctx context.Context, key, value string) error {
	if err := grpc.SetHeader(ctx, metadata.New(map[string]string{
		"grpc-metadata-" + key: value,
	})); err != nil {
		return err
	}
	return nil
}

// SendStatusCode adds an http status code header to the outgoing GRPC metadata.
//
// The GRPC Gateway will send this as the actual status code via the
// `statusCodeForwarder` function.
func SendStatusCode(ctx context.Context, code int) error {
	return grpc.SetHeader(ctx, metadata.Pairs("x-http-code", strconv.Itoa(code)))
}

// ParseCookies takes a cookie header string and returns a map of cookies.
func ParseCookies(headers ...string) map[string]*http.Cookie {
	r := &http.Request{Header: http.Header{}}
	for _, h := range headers {
		r.Header.Add("Cookie", h)
	}
	cookies := map[string]*http.Cookie{}
	for _, c := range r.Cookies() {
		cookies[c.Name] = c
	}
	return cookies
}

// MethodOption queries the value of a proto option for a GRPC method.
//
// TODO: Consider creating an interceptor which injects the MethodDescriptor
// into the context. Then use methods which query options from the context, such
// that this can be used from both interceptors and handlers.
//
// Example:
//
//	ok, value, err := MethodOption(info, SomeProto.E_Option)
//
// A method without a registered proto descriptor (a service registered from a
// hand-written grpc.ServiceDesc) has no options: the result is (nil, false).
// It used to panic, on every call to such a method. Callers must treat "no
// option" as their most restrictive default.
func MethodOption(info *grpc.UnaryServerInfo, ext protoreflect.ExtensionType) (any, bool) {
	return MethodOptionByName(info.FullMethod, ext)
}

// MethodDescriptor returns the proto descriptor for a GRPC method, given its
// full method name as it appears in grpc.UnaryServerInfo or
// grpc.StreamServerInfo ("/package.Service/Method"). It returns false when no
// descriptor is registered for the method, which is the case for services that
// were registered from a hand-written grpc.ServiceDesc rather than generated
// code. Such methods cannot carry proto options.
func MethodDescriptor(fullMethod string) (protoreflect.MethodDescriptor, bool) {
	name := strings.ReplaceAll(fullMethod, "/", ".")
	name = strings.TrimPrefix(name, ".")
	desc, err := protoregistry.GlobalFiles.FindDescriptorByName(protoreflect.FullName(name))
	if err != nil {
		return nil, false
	}
	methodDesc, ok := desc.(protoreflect.MethodDescriptor)
	return methodDesc, ok
}

// MethodOptionByName queries the value of a proto option for a GRPC method
// given its full method name. It works for both unary and streaming methods.
// A method without a registered descriptor has no options.
func MethodOptionByName(fullMethod string, ext protoreflect.ExtensionType) (any, bool) {
	methodDesc, ok := MethodDescriptor(fullMethod)
	if !ok {
		return nil, false
	}
	opts, _ := methodDesc.Options().(*descriptorpb.MethodOptions)
	if proto.HasExtension(opts, ext) {
		return proto.GetExtension(opts, ext), true
	}
	return nil, false
}

// FieldOption queries a request proto and returns all fields which have the
// option set.
func FieldOption(msg proto.Message, ext protoreflect.ExtensionType) ([]*FieldOptionValue, bool) {
	var results []*FieldOptionValue
	m := msg.ProtoReflect()
	fields := m.Descriptor().Fields()
	for i := range fields.Len() {
		fd := fields.Get(i)
		opts, _ := fd.Options().(*descriptorpb.FieldOptions)
		if proto.HasExtension(opts, ext) {
			results = append(results, &FieldOptionValue{
				FieldName:   string(fd.Name()),
				FieldValue:  m.Get(fd).Interface(),
				OptionValue: proto.GetExtension(opts, ext),
			})
		}
	}
	return results, len(results) > 0
}

type FieldOptionValue struct {
	FieldName   string
	FieldValue  any
	OptionValue any
}
