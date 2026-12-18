package serverutil

import (
	"context"
	"net/http"
	"net/textproto"
	"strings"

	"github.com/dpup/prefab/errors"
	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
)

const (
	// GRPC Metadata prefix that is added to allowed headers specified with
	// WithIncomingHeaders.
	MetadataHeaderPrefix = "pf-header-"

	// GRPC Metadata prefix that is added to metadata keys that are extracted from
	// the HTTP request. These keys will only be present for Gateway requests.
	MetadataHTTPPrefix = "pf-http-"
)

// HTTPHeader returns the value of a "permanent HTTP header" or a header that
// was added to the allow-list by a HeaderMatcher.
//
// For permanent headers, see https://github.com/grpc-ecosystem/grpc-gateway/blob/main/runtime/context.go#L328
//
// This will only ever return a value for requests coming via the GRPC Gateway.
func HTTPHeader(ctx context.Context, header string) string {
	header = strings.ToLower(header)
	md, _ := metadata.FromIncomingContext(ctx)
	if v := md.Get(MetadataHeaderPrefix + header); len(v) > 0 {
		return v[0]
	}
	if v := md.Get(runtime.MetadataPrefix + header); len(v) > 0 {
		return v[0]
	}
	return ""
}

// HTTPMethod returns the HTTP method of the request that was made to the
// Gateway. This will only ever return a value for requests coming via the GRPC
// Gateway.
//
// It returns "" when the method is absent or ambiguous (more than one value).
// The Gateway never forwards a client-supplied value for this key (see
// HeaderMatcher), so for Gateway requests there is exactly one value: the real
// method. A native gRPC caller controls its own metadata and can send any
// value, so do not treat the result as authenticated. Code that must fail
// closed should use HTTPMethods and handle each case.
func HTTPMethod(ctx context.Context) string {
	if v := HTTPMethods(ctx); len(v) == 1 {
		return v[0]
	}
	return ""
}

// HTTPMethods returns every value of the HTTP method metadata key. Zero values
// means the request did not come through the Gateway; one value is the normal
// Gateway case; more than one can only be produced by a native gRPC caller and
// should be treated as untrustworthy.
func HTTPMethods(ctx context.Context) []string {
	md, _ := metadata.FromIncomingContext(ctx)
	return md.Get(MetadataHTTPPrefix + "method")
}

// HTTPHeaderValues returns every value of a header that was added to the
// allow-list by a HeaderMatcher. Unlike HTTPHeader it does not fall back to
// permanent HTTP headers.
func HTTPHeaderValues(ctx context.Context, header string) []string {
	md, _ := metadata.FromIncomingContext(ctx)
	return md.Get(MetadataHeaderPrefix + strings.ToLower(header))
}

// reservedMetadataPrefixes and reservedMetadataKeys are gRPC metadata keys
// that describe the request to prefab, the Gateway or gRPC itself. A client
// must never be able to set them by name through a `Grpc-Metadata-*` header.
var (
	reservedMetadataPrefixes = []string{
		"pf-",                                   // prefab: pf-http-*, pf-header-*.
		strings.ToLower(runtime.MetadataPrefix), // grpcgateway-: permanent HTTP headers.
		"grpc-",                                 // gRPC protocol headers.
	}
	reservedMetadataKeys = map[string]bool{
		"authorization":    true, // Set by the Gateway from the Authorization header.
		"cookie":           true,
		"csrf-token":       true, // Set by prefab from the query string.
		"x-forwarded-for":  true, // Set by the Gateway.
		"x-forwarded-host": true, // Set by the Gateway.
		// Proxy headers that applications use to decide whether a request was
		// secure and where it came from.
		"x-forwarded-proto": true,
		"forwarded":         true,
		"x-real-ip":         true,
		"content-type":      true,
		"user-agent":        true,
		"host":              true,
		"te":                true,
		"connection":        true,
		// Carries the client's TLS parameters from the Gateway to the gRPC
		// server, see prefab.TLSInfoFromContext.
		"prefab-gateway-tls": true,
	}
)

// IsReservedMetadataKey reports whether a gRPC metadata key is set by prefab,
// the gRPC Gateway or gRPC itself, and so can never be forwarded verbatim from a
// client's `Grpc-Metadata-*` header.
func IsReservedMetadataKey(key string) bool {
	key = strings.ToLower(strings.TrimSpace(key))
	if key == "" || reservedMetadataKeys[key] {
		return true
	}
	for _, p := range reservedMetadataPrefixes {
		if strings.HasPrefix(key, p) {
			return true
		}
	}
	return false
}

// grpcMetadataKey reports whether an allow-list entry names a
// `Grpc-Metadata-<key>` header and, if so, returns the metadata key it maps to
// (lower-cased, surrounding whitespace removed). It is the single place where
// such entries are parsed, so validation and matching cannot disagree.
func grpcMetadataKey(header string) (string, bool) {
	h := strings.ToLower(strings.TrimSpace(header))
	prefix := strings.ToLower(runtime.MetadataHeaderPrefix)
	if !strings.HasPrefix(h, prefix) {
		return "", false
	}
	return strings.TrimSpace(h[len(prefix):]), true
}

// ValidateIncomingHeaders checks an allow-list destined for HeaderMatcher. It
// returns an error for a `Grpc-Metadata-<key>` entry
// whose metadata key is reserved (see IsReservedMetadataKey). HeaderMatcher
// ignores such entries; callers should use this function to report them at
// startup instead of silently dropping configuration.
func ValidateIncomingHeaders(headers []string) error {
	for _, h := range headers {
		if key, ok := grpcMetadataKey(h); ok && IsReservedMetadataKey(key) {
			return errors.Codef(codes.FailedPrecondition, "serverutil: incoming header %q maps to reserved gRPC metadata key %q, "+
				"which clients are never allowed to set", h, key)
		}
	}
	return nil
}

// HeaderMatcher returns the Gateway's incoming header matcher. It decides which
// HTTP request headers become gRPC metadata, and under which key:
//
//   - A header on the allow-list is forwarded as `pf-header-<name>` and read
//     with HTTPHeader.
//   - Permanent HTTP headers (Authorization, Cookie, Origin, User-Agent, ...;
//     see runtime.DefaultHeaderMatcher) are forwarded as `grpcgateway-<name>`.
//   - Everything else is dropped.
//
// In particular the gRPC Gateway's generic `Grpc-Metadata-<key>` pass-through
// is disabled. It would let any client choose the metadata key, and so set or
// duplicate keys that prefab derives from the request itself (`pf-http-method`,
// `pf-header-*`, `grpcgateway-cookie`, `authorization`), bypassing the
// allow-list. To keep forwarding one specific header as bare metadata, put its
// full name on the allow-list: `Grpc-Metadata-X-Request-Id` is then forwarded
// as `x-request-id`. Entries that map to a reserved key (IsReservedMetadataKey)
// are never forwarded; ValidateIncomingHeaders reports them.
//
// See: runtime.WithIncomingHeaderMatcher.
func HeaderMatcher(headers []string) func(string) (string, bool) {
	allowed := map[string]string{} // Canonical header name to metadata key.
	for _, h := range headers {
		c := textproto.CanonicalMIMEHeaderKey(strings.TrimSpace(h))
		if c == "" {
			continue
		}
		key, isMetadata := grpcMetadataKey(h)
		if !isMetadata {
			allowed[c] = MetadataHeaderPrefix + c
			continue
		}
		if !IsReservedMetadataKey(key) {
			allowed[c] = key
		}
	}
	return func(key string) (string, bool) {
		key = textproto.CanonicalMIMEHeaderKey(key)
		if mdKey, ok := allowed[key]; ok {
			return mdKey, true
		}
		if strings.HasPrefix(key, runtime.MetadataHeaderPrefix) {
			// Never let the client pick the metadata key.
			return "", false
		}
		return runtime.DefaultHeaderMatcher(key)
	}
}

// HttpMetadataAnnotator is a gateway option that maps certain HTTP request
// fields to incoming GRPC metadata.
func HttpMetadataAnnotator(_ context.Context, r *http.Request) metadata.MD {
	md := map[string]string{}
	md[MetadataHTTPPrefix+"method"] = r.Method
	return metadata.New(md)
}
