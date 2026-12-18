package prefab

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"net/http"
	"strconv"
	"strings"

	"github.com/dpup/prefab/logging"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
)

// Log fields tracked on the request log of every RPC that arrived over a TLS
// connection terminated by this server. See TLSInfo.
const (
	// LogFieldTLSVersion is the negotiated protocol version: "1.3" or "1.2".
	LogFieldTLSVersion = "tls.version"
	// LogFieldTLSGroup is the negotiated key exchange group, for example
	// "X25519MLKEM768" (hybrid post-quantum) or "X25519" (classical).
	LogFieldTLSGroup = "tls.group"
)

// TLSInfo describes what was negotiated for the TLS connection a request
// arrived on, when this server terminated that connection itself. Use it to
// check that clients get the key exchange you expect: Go only negotiates a
// hybrid post-quantum key exchange on TLS 1.3 connections, with peers that
// offer one of the hybrid groups, and nothing fails when a connection falls
// back to a classical group.
//
// It describes the TLS connection that ends at this server. Nothing is
// reported for a server without TLS. When a proxy or load balancer terminates
// TLS in front of the server, prefab cannot see what the client negotiated
// with it: behind a proxy that forwards plain HTTP nothing is reported, and
// behind one that re-encrypts to a server with TLS enabled the values are
// those of the proxy's connection to this server, not the client's.
type TLSInfo struct {
	// Version is the negotiated protocol version: tls.VersionTLS13 or
	// tls.VersionTLS12.
	Version uint16

	// Group is the negotiated key exchange group (crypto/tls calls it a
	// CurveID for historical reasons), for example tls.X25519MLKEM768 or
	// tls.X25519. Zero when there is no group to report, which is the case for
	// a TLS 1.2 connection that uses a legacy RSA key exchange.
	Group tls.CurveID
}

// VersionName returns the protocol version in the form used by
// `server.tls.minVersion`: "1.3" or "1.2".
func (i TLSInfo) VersionName() string {
	switch i.Version {
	case tls.VersionTLS13:
		return "1.3"
	case tls.VersionTLS12:
		return "1.2"
	}
	return tls.VersionName(i.Version)
}

// GroupName returns the name of the key exchange group as crypto/tls spells
// it, for example "X25519MLKEM768", or "none" when Group is zero.
func (i TLSInfo) GroupName() string {
	if i.Group == 0 {
		return "none"
	}
	return i.Group.String()
}

// HybridPostQuantum reports whether the key exchange used one of the hybrid
// post-quantum groups known to this version of prefab (X25519MLKEM768,
// SecP256r1MLKEM768, SecP384r1MLKEM1024). False means the session keys rest on
// a classical key exchange alone, or on a group this version does not know.
//
// It says nothing about the certificate, which is classical either way.
func (i TLSInfo) HybridPostQuantum() bool {
	switch i.Group {
	case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024:
		return i.Version == tls.VersionTLS13
	}
	return false
}

type tlsInfoKey struct{}

// TLSInfoFromContext returns the negotiated TLS parameters of the connection
// the current request arrived on. It works in gRPC handlers and interceptors
// (unary and streaming), in handlers reached through the Gateway or SSE, and
// in plain HTTP handlers (pass r.Context()).
//
// For a request that came through the Gateway it describes the client's
// connection, not the Gateway's loopback connection to the gRPC server.
//
// ok is false when this server did not terminate TLS for the request: a server
// without TLS (including one behind a proxy that forwards plain HTTP), a gRPC
// call that carried the reserved `prefab-gateway-tls` metadata key, or a context
// that does not belong to a request.
//
// The same values are tracked on the request log as LogFieldTLSVersion and
// LogFieldTLSGroup.
func TLSInfoFromContext(ctx context.Context) (info TLSInfo, ok bool) {
	info, ok = ctx.Value(tlsInfoKey{}).(TLSInfo)
	return info, ok
}

// tlsForwardHeader carries the client's TLS parameters from the Gateway to
// the gRPC server, over the Gateway's loopback connection. Without it a call
// made through the Gateway would report the loopback connection instead.
//
// The value is "<token> <version> <group>". The token is a per-server random
// secret, so that a client calling gRPC directly cannot use the header to
// claim parameters it did not negotiate (without the token it reports
// nothing). The header is removed from every incoming request, whether or not
// it was accepted, and never reaches gRPC metadata. The key is also a reserved
// metadata key (serverutil.IsReservedMetadataKey), so a `Grpc-Metadata-*`
// allow-list entry cannot map a client's header onto it.
//
// Spelled as net/http canonicalizes it; gRPC metadata keys are lower-cased.
const tlsForwardHeader = "Prefab-Gateway-Tls"

// tlsForwarder ties the Gateway's loopback client to the server's handler. It
// is nil for a server that does not terminate TLS.
type tlsForwarder struct {
	token string
}

func newTLSForwarder() *tlsForwarder {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic("prefab: failed to read random bytes: " + err.Error())
	}
	return &tlsForwarder{token: hex.EncodeToString(b)}
}

// encode returns the header value for a request made on behalf of ctx. A
// context without TLS info is forwarded as such, so that the server reports
// nothing rather than the loopback connection.
func (f *tlsForwarder) encode(ctx context.Context) string {
	info, _ := TLSInfoFromContext(ctx)
	return f.token + " " + strconv.FormatUint(uint64(info.Version), 10) + " " + strconv.FormatUint(uint64(info.Group), 10)
}

// decode parses a header value. ok is false unless the value carries this
// server's token and the Gateway had something to report.
func (f *tlsForwarder) decode(v string) (info TLSInfo, ok bool) {
	parts := strings.Split(v, " ")
	if len(parts) != 3 || subtle.ConstantTimeCompare([]byte(parts[0]), []byte(f.token)) != 1 {
		return TLSInfo{}, false
	}
	version, verr := strconv.ParseUint(parts[1], 10, 16)
	group, gerr := strconv.ParseUint(parts[2], 10, 16)
	if verr != nil || gerr != nil || version == 0 {
		return TLSInfo{}, false
	}
	return TLSInfo{Version: uint16(version), Group: tls.CurveID(group)}, true
}

// outgoingContext returns ctx with the header set in the outgoing metadata.
// The key is replaced, not appended to: whatever put a value under it before
// (it is a reserved key, so nothing should have) must not travel with ours.
func (f *tlsForwarder) outgoingContext(ctx context.Context) context.Context {
	md, _ := metadata.FromOutgoingContext(ctx) // A copy.
	if md == nil {
		md = metadata.MD{}
	}
	md.Set(tlsForwardHeader, f.encode(ctx))
	return metadata.NewOutgoingContext(ctx, md)
}

func (f *tlsForwarder) unaryClientInterceptor(ctx context.Context, method string, req, reply any, cc *grpc.ClientConn, invoker grpc.UnaryInvoker, opts ...grpc.CallOption) error {
	return invoker(f.outgoingContext(ctx), method, req, reply, cc, opts...)
}

func (f *tlsForwarder) streamClientInterceptor(ctx context.Context, desc *grpc.StreamDesc, cc *grpc.ClientConn, method string, streamer grpc.Streamer, opts ...grpc.CallOption) (grpc.ClientStream, error) {
	return streamer(f.outgoingContext(ctx), desc, cc, method, opts...)
}

// requestWithTLSInfo attaches the negotiated TLS parameters to the request
// context, for every request the server receives. It reads r.TLS, which
// net/http fills in from the connection once the handshake has completed, so
// it costs nothing per connection and a client that never sends a request is
// never looked at.
//
// A request from the Gateway's loopback client carries the original client's
// parameters in tlsForwardHeader, which then take the place of the loopback
// connection's own. Only a gRPC request can be one of those (isGRPC).
//
// A gRPC request that carries the header in any other form (no token, a wrong
// one, several values) reports nothing. It may be a client playing with the
// header, but it may also be a call from the Gateway whose header was
// tampered with on the way, and then the connection's own parameters would be
// those of the loopback connection: reporting nothing is the only answer that
// cannot overstate what the client negotiated.
func (f *tlsForwarder) requestWithTLSInfo(r *http.Request, isGRPC bool) *http.Request {
	// Deleted unconditionally: the header is internal, and must not reach
	// handlers or be believed when it does not carry the token.
	forwarded := r.Header.Values(tlsForwardHeader)
	r.Header.Del(tlsForwardHeader)

	// No TLS, nothing to report. A forwarded value is ignored too: the
	// Gateway only sends one when this server terminates TLS.
	if f == nil || r.TLS == nil {
		return r
	}
	info, ok := TLSInfo{Version: r.TLS.Version, Group: r.TLS.CurveID}, true
	if isGRPC && len(forwarded) > 0 {
		ok = false
		if len(forwarded) == 1 {
			info, ok = f.decode(forwarded[0])
		}
	}
	if !ok {
		return r
	}
	return r.WithContext(context.WithValue(r.Context(), tlsInfoKey{}, info))
}

// trackTLSInfo adds the TLS parameters to the request's logging scope, so
// that they appear on the request log. It must run inside the scope created
// by the logging interceptor.
func trackTLSInfo(ctx context.Context) {
	if info, ok := TLSInfoFromContext(ctx); ok {
		logging.Track(ctx, LogFieldTLSVersion, info.VersionName())
		logging.Track(ctx, LogFieldTLSGroup, info.GroupName())
	}
}

// tlsInfoInterceptor tracks the TLS parameters on the request log. No extra
// log line is written.
func tlsInfoInterceptor(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
	trackTLSInfo(ctx)
	return handler(ctx, req)
}

// Stream counterpart of tlsInfoInterceptor.
func tlsInfoStreamInterceptor(srv any, ss grpc.ServerStream, _ *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
	trackTLSInfo(ss.Context())
	return handler(srv, ss)
}
