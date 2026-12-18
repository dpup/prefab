package prefab

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/dpup/prefab/errors"
	"github.com/dpup/prefab/internal/config"
	"github.com/dpup/prefab/logging"
	"github.com/dpup/prefab/serverutil"

	grpc_middleware "github.com/grpc-ecosystem/go-grpc-middleware"
	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/reflection"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// ServerOptions customize the configuration and operation of the GRPC server.
type ServerOption func(*builder)

type handler struct {
	prefix      string
	httpHandler http.Handler
	jsonHandler JSONHandler
}

// Options passed to runtime.JSONPb when building the server.
var JSONMarshalOptions = protojson.MarshalOptions{
	Multiline:       true,
	Indent:          "  ",
	EmitUnpopulated: true,
	UseProtoNames:   false,
}

// New returns a new server.
func New(opts ...ServerOption) *Server {
	return newBuilder(opts...).build()
}

// newBuilder applies config and options, and validates the result.
func newBuilder(opts ...ServerOption) *builder {
	// Load config defaults now that all plugins have registered their keys.
	// This happens lazily here instead of in init() to ensure all plugin
	// init() functions have completed and registered their config keys.
	config.EnsureDefaultsLoaded(Config)

	// Split list values that came from the environment, in case the
	// application reloaded the environment itself. See LoadConfigEnv.
	applyEnvLists()

	// Validate configuration before building the server
	if errors := ValidateConfig(); len(errors) > 0 {
		panic(FormatValidationErrors(errors))
	}

	b := &builder{
		host:                 Config.String("server.host"),
		port:                 Config.Int("server.port"),
		incomingHeaders:      Config.Strings("server.incomingHeaders"),
		certFile:             Config.String("server.tls.certFile"),
		keyFile:              Config.String("server.tls.keyFile"),
		maxMsgSizeBytes:      Config.Int("server.maxMsgSizeBytes"),
		readHeaderTimeout:    configDurationOr("server.readHeaderTimeout", defaultReadHeaderTimeout),
		readTimeout:          Config.Duration("server.readTimeout"),
		writeTimeout:         Config.Duration("server.writeTimeout"),
		idleTimeout:          configDurationOr("server.idleTimeout", defaultIdleTimeout),
		maxHeaderBytes:       configIntOr("server.maxHeaderBytes", defaultMaxHeaderBytes),
		ephemeralSigningKeys: Config.Bool(ephemeralSigningKeysConfigKey),
		errorPresenter:       errorPresenter{exposeDetails: Config.Bool("server.exposeErrorDetails")},
		securityHeaders:      securityHeadersFromConfig(),

		shutdownGracePeriod: configDurationOr("server.shutdownGracePeriod", defaultShutdownGracePeriod),

		plugins: &Registry{},
	}
	// A key that is present but empty, such as an environment variable that
	// failed to render, counts as set: that is a startup error, not a server
	// that does not use CSRF tokens. An error in how the keys are written only
	// matters if no option replaces them, so it is kept until the options
	// have run.
	b.csrfSigningKeys, b.csrfSigningKeySet, b.csrfSigningKeysErr = ConfigSigningKeys(csrfSigningKeySpec)
	// A bad server.tls.minVersion only matters if TLS ends up enabled and no
	// option replaces it, so the error is kept until the options have run.
	b.tlsMinVersion, b.tlsMinVersionErr = parseTLSMinVersion(Config.String("server.tls.minVersion"))
	if b.tlsMinVersionErr != nil {
		b.tlsMinVersion = defaultTLSMinVersion
	}
	for _, opt := range opts {
		opt(b)
	}

	// Fail closed on an unusable CSRF signing key. There is no error return from
	// New, so this panics like the config validation above.
	csrfSigningKeys, ephemeral, err := b.resolveCSRFSigningKeys()
	if err != nil {
		panic(err.Error())
	}
	b.csrfSigningKeys = csrfSigningKeys
	b.csrfSigningKeyEphemeral = ephemeral

	// Add the CSRF header to the safe-lists.
	b.incomingHeaders = append(b.incomingHeaders, csrfHeader)

	// Add headers from CORS allow-list to propagate to the gRPC server. (Dupes don't matter)
	b.incomingHeaders = append(b.incomingHeaders, b.securityHeaders.CORSAllowHeaders...)

	// Fail at startup, rather than on every request, for configuration that
	// prefab refuses to serve.
	if err := serverutil.ValidateIncomingHeaders(b.incomingHeaders); err != nil {
		panic("prefab: invalid incoming header allow-list (server.incomingHeaders, WithIncomingHeaders, " +
			"server.security.corsAllowHeaders): " + err.Error())
	}
	if err := b.validateHTTPServerOptions(); err != nil {
		panic("prefab: invalid server options: " + err.Error())
	}
	if b.securityHeaders != nil {
		// HSTS defaults on when this server terminates TLS itself.
		b.securityHeaders.terminatesTLS = b.isSecure()
	}
	if err := b.securityHeaders.Validate(); err != nil {
		panic("prefab: invalid security headers (server.security.*, WithSecurityHeaders): " + err.Error())
	}

	return b
}

// signingKeyContext returns the context plugins are initialized with, and
// logs what the server does about the CSRF signing key when it has none.
func (b *builder) signingKeyContext(ctx context.Context) context.Context {
	// Plugins learn about the ephemeral signing key opt-in from the context
	// that is passed to Init, see ResolveSigningKey.
	if b.ephemeralSigningKeys {
		ctx = ContextWithEphemeralSigningKeys(ctx)
	}
	switch {
	case b.csrfSigningKeyEphemeral:
		warnEphemeralSigningKey(ctx, csrfSigningKeySpec)
	case len(b.csrfSigningKeys) == 0:
		logging.Warn(ctx, "⚠️  Signed CSRF tokens are disabled because server.csrfSigningKey is not set. "+
			"Only requests that send the X-CSRF-Protection header pass the CSRF check, which a plain HTML form "+
			"cannot do: form posts need a signing key ("+envVarForConfigKey("server.csrfSigningKey")+
			" or prefab.WithCSRFSigningKey) so that /api/meta/config can issue the `csrf-token` they submit.")
	default:
		warnCommaSeparatedSigningKey(ctx, csrfSigningKeySpec, b.csrfSigningKeys)
	}
	return ctx
}

type builder struct {
	baseContext     context.Context
	logger          logging.Logger
	host            string
	port            int
	listener        net.Listener
	incomingHeaders []string
	certFile        string
	keyFile         string
	tlsMinVersion   uint16
	// Error from parsing server.tls.minVersion; cleared by WithTLSMinVersion.
	tlsMinVersionErr error
	// Set by buildGatewayOpts when the server terminates TLS.
	tlsForwarder    *tlsForwarder
	maxMsgSizeBytes int
	// The keys CSRF tokens are signed and verified with: the first signs,
	// every one verifies. Before the options have run these are the
	// configured values; afterwards the validated ones (nil: no signed tokens).
	csrfSigningKeys [][]byte
	// Error from reading the keys from config; cleared by WithCSRFSigningKey
	// and WithCSRFSigningKeys.
	csrfSigningKeysErr error
	errorPresenter     errorPresenter

	// Limits for the HTTP server, see WithReadHeaderTimeout and friends.
	readHeaderTimeout time.Duration
	readTimeout       time.Duration
	writeTimeout      time.Duration
	idleTimeout       time.Duration
	maxHeaderBytes    int

	// Time allowed for graceful shutdown, see WithShutdownGracePeriod.
	shutdownGracePeriod time.Duration

	securityHeaders *SecurityHeaders
	secureCookies   *bool // nil: decide from address and TLS, see WithSecureCookies.

	// Whether a CSRF signing key was supplied at all, by config or option.
	csrfSigningKeySet bool
	// Opt-in to random per-process signing keys, see WithEphemeralSigningKeys.
	ephemeralSigningKeys bool
	// Whether the CSRF signing key was generated because of that opt-in.
	csrfSigningKeyEphemeral bool

	plugins *Registry

	handlers     []handler
	interceptors []grpc.UnaryServerInterceptor
	// Stream interceptors, and a description of each unary interceptor that was
	// registered without a stream counterpart. See streaminterceptors.go.
	streamInterceptors    []grpc.StreamServerInterceptor
	unaryOnlyInterceptors []string
	serverBuilders        []func(s *Server)
	// Request config injectors in the order they were added, the plugin that
	// added each one ("" for the application), and the plugin whose
	// ServerOptions are being applied. See orderConfigInjectors.
	configInjectors []ConfigInjector
	injectorOwners  []string
	currentPlugin   string
	clientConfigs   map[string]string
}

func (b *builder) build() *Server {
	if b.baseContext == nil {
		b.baseContext = context.Background()
	}

	// An injected listener is the source of truth for where the server lives:
	// the gateway's loopback endpoint and the SSE client are derived from it.
	var endpoint string
	if b.listener != nil {
		b.host, b.port, endpoint = listenerEndpoint(b.listener)
	}

	gateway := runtime.NewServeMux(
		// The real HTTP method is recorded in metadata and drives CSRF "auto"
		// mode. Do not let a client rewrite it: with the override enabled a
		// form-encoded POST carrying `X-HTTP-Method-Override: GET` is dispatched
		// as a GET.
		runtime.WithDisableHTTPMethodOverride(),

		// Override default JSON marshaler so that 0, false, and "" are emitted as
		// actual values rather than undefined. This allows for better handling of
		// PB wrapper types that allow for true, false, null.
		runtime.WithMarshalerOption(runtime.MIMEWildcard, &runtime.JSONPb{
			MarshalOptions: JSONMarshalOptions,
		}),

		// Map CSRF query param to metadata.
		runtime.WithMetadata(csrfMetadataAnnotator),

		// Map request fields to metadata.
		runtime.WithMetadata(serverutil.HttpMetadataAnnotator),

		// Record X-Forwarded-Proto and other signs of a proxy, so cookies can be
		// made Secure behind one.
		runtime.WithMetadata(serverutil.ForwardedProtoAnnotator),

		// Forward custom HTTP status codes for GRPC responses.
		runtime.WithForwardResponseOption(statusCodeForwarder),

		// Patch error responses to include a codeName for easier client handling.
		runtime.WithErrorHandler(b.errorPresenter.gatewayErrorHandler),
		runtime.WithStreamErrorHandler(b.errorPresenter.gatewayStreamErrorHandler),

		// Support form encoded payloads.
		runtime.WithMarshalerOption("application/x-www-form-urlencoded", &formDecoder{}),

		// Forward permanent HTTP headers plus allow-listed application headers.
		// Client-chosen metadata keys (Grpc-Metadata-*) are not forwarded; see
		// serverutil.HeaderMatcher.
		runtime.WithIncomingHeaderMatcher(serverutil.HeaderMatcher(b.incomingHeaders)),

		// By default standard headers and metadata prefixed with Grpc-Metadata-
		// will be propagated over HTTP.
		runtime.WithOutgoingHeaderMatcher(runtime.DefaultHeaderMatcher),
	)

	// Ensure that a logger is available.
	ctx := b.baseContext
	if b.logger != nil {
		ctx = logging.With(ctx, b.logger)
	} else {
		ctx = logging.EnsureLogger(ctx)
	}

	ctx = b.signingKeyContext(ctx)

	// Check for unknown config keys and warn about potential typos
	if warnings := config.ValidateConfigKeys(Config); len(warnings) > 0 {
		logging.Warn(ctx, config.FormatValidationWarnings(warnings))
	}

	// Decide once whether cookies are Secure, and tell every request. First in
	// the list so that plugin injectors can rely on it. Plugin injectors follow,
	// a plugin's after those of the plugins it depends on.
	b.configInjectors = append([]ConfigInjector{cookieModeInjector(b.resolveCookieMode(ctx))}, b.orderedConfigInjectors()...)

	b.errorPresenter.warnIfExposing(ctx)
	b.warnIfTLS12(ctx)

	s := &Server{
		baseContext: ctx,
		host:        b.host,
		port:        b.port,
		listener:    b.listener,
		endpoint:    endpoint,
		certFile:    b.certFile,
		keyFile:     b.keyFile,

		tlsMinVersion:     b.tlsMinVersion,
		readHeaderTimeout: b.readHeaderTimeout,
		readTimeout:       b.readTimeout,
		writeTimeout:      b.writeTimeout,
		idleTimeout:       b.idleTimeout,
		maxHeaderBytes:    b.maxHeaderBytes,

		shutdownGracePeriod: b.shutdownGracePeriod,

		httpMux:     http.NewServeMux(),
		unaryOnly:   b.unaryOnlyInterceptors,
		grpcServer:  grpc.NewServer(b.buildGRPCOpts()...),
		gatewayOpts: b.buildGatewayOpts(),
		grpcGateway: gateway,
		plugins:     b.plugins,
	}
	s.csrfSigningKeys = b.csrfSigningKeys // For plugins, see CSRFSigningKeysFromContext.
	s.tlsForwarder = b.tlsForwarder       // Set by buildGatewayOpts.

	for _, fn := range b.serverBuilders {
		fn(s)
	}

	s.httpMux.Handle("/api/", securityMiddleware(noStoreResponses(conditionalResponse(http.Handler(gateway))), b.securityHeaders))
	for _, h := range b.handlers {
		var handler http.Handler
		if h.jsonHandler != nil {
			handler = wrapJSONHandler(h.jsonHandler, b.errorPresenter)
		} else {
			handler = h.httpHandler
		}
		handler = httpContextMiddleware(handler, b.configInjectors, gateway)
		handler = securityMiddleware(handler, b.securityHeaders)
		s.httpMux.Handle(h.prefix, handler)
	}

	// Register the metaservice last so that it can see all the client configs.
	m := &meta{configs: b.clientConfigs, csrfSigningKeys: b.csrfSigningKeys}
	s.ServiceRegistrar().RegisterService(&MetaService_ServiceDesc, m)
	_ = RegisterMetaServiceHandlerFromEndpoint(s.GatewayArgs())

	return s
}
func (b *builder) buildGRPCOpts() []grpc.ServerOption {
	interceptors := append(
		[]grpc.UnaryServerInterceptor{
			// Outermost, so that it presents errors from every other interceptor
			// and the logging interceptor sees the original error.
			b.errorPresenter.unaryInterceptor,
			configInterceptor(b.configInjectors),
			logging.Interceptor(),
			tlsInfoInterceptor,
			csrfInterceptor(b.csrfSigningKeys...),
		},
		b.interceptors...)
	opts := []grpc.ServerOption{
		grpc.UnaryInterceptor(grpc_middleware.ChainUnaryServer(interceptors...)),
		// Streams get the same chain, in the same order, as unary calls.
		grpc.StreamInterceptor(grpc_middleware.ChainStreamServer(append(
			[]grpc.StreamServerInterceptor{b.errorPresenter.streamInterceptor},
			b.buildStreamInterceptors()...)...)),
	}
	if b.isSecure() {
		opts = append(opts, grpc.Creds(serverTLSFromFile(b.certFile, b.keyFile, b.tlsMinVersion)))
	}
	if b.maxMsgSizeBytes > 0 {
		opts = append(opts, grpc.MaxRecvMsgSize(b.maxMsgSizeBytes))
	}
	return opts
}

func (b *builder) buildGatewayOpts() []grpc.DialOption {
	opts := []grpc.DialOption{grpc.WithChainStreamInterceptor(gatewayStreamInterceptor)}
	if b.isSecure() {
		// Tell the gRPC server what the client negotiated, see tlsForwardHeader.
		b.tlsForwarder = newTLSForwarder()
		opts = append(opts,
			grpc.WithTransportCredentials(clientTLSFromFile(b.certFile)),
			grpc.WithChainUnaryInterceptor(b.tlsForwarder.unaryClientInterceptor),
			grpc.WithChainStreamInterceptor(b.tlsForwarder.streamClientInterceptor))
	} else {
		opts = append(opts, grpc.WithTransportCredentials(insecure.NewCredentials()))
	}
	return opts
}

func (b *builder) isSecure() bool {
	return b.certFile != "" && b.keyFile != ""
}

// WithContext sets the base context for the server. This context will be used
// for all requests and can be used to inject values into the context.
func WithContext(ctx context.Context) ServerOption {
	return func(b *builder) {
		b.baseContext = ctx
	}
}

// WithLogger sets the logger for the server. This logger will be attached to
// the base context and used for all server operations and request handling.
//
// Example:
//
//	server := prefab.New(
//	    prefab.WithLogger(logging.NewProdLogger()),
//	    // other options...
//	)
func WithLogger(logger logging.Logger) ServerOption {
	return func(b *builder) {
		b.logger = logger
	}
}

// WithHost configures the hostname or IP the server will listen on.
//
// Config key: `server.host`.
func WithHost(host string) ServerOption {
	return func(b *builder) {
		b.host = host
	}
}

// WithPort configures the port the server will listen on.
//
// Config key: `server.port`.
func WithPort(port int) ServerOption {
	return func(b *builder) {
		b.port = port
	}
}

// WithListener makes the server serve on a listener that the caller has
// already opened, instead of binding `server.host`:`server.port` in Start. The
// host and port settings are ignored. The server takes ownership of the
// listener and closes it when Start returns.
//
// The gateway's loopback gRPC connection and the SSE client dial the
// listener's address (`localhost:<port>` when it is bound to a wildcard
// address, `unix://<path>` for a Unix socket), so the listener must be
// reachable through the network stack: an in-memory listener such as bufconn
// serves requests but the gateway cannot dial it. With WithTLS the certificate
// must be valid for that address.
//
// Typical uses are socket activation and tests, which can bind port 0 and keep
// the port from the moment it is allocated:
//
//	ln, err := net.Listen("tcp", "127.0.0.1:0")
//	// handle err
//	s := prefab.New(prefab.WithListener(ln))
//	go s.Start()
//	// Requests to ln.Addr() are queued until the server accepts them.
func WithListener(ln net.Listener) ServerOption {
	return func(b *builder) {
		b.listener = ln
	}
}

// WithIncomingHeaders specifies a safe-list of HTTP request headers that the
// Gateway forwards to gRPC handlers, where they are read with
// serverutil.HTTPHeader. Headers that are allowed by the CORS security config
// are automatically added to this list, see WithSecurityHeaders.
//
// Apart from this list only the permanent HTTP headers (Authorization, Cookie,
// Origin, User-Agent, ...) are forwarded. The gRPC Gateway's generic
// `Grpc-Metadata-<key>` pass-through is disabled, because it lets a client pick
// the metadata key. To forward one such header as bare metadata, list its full
// name, e.g. "Grpc-Metadata-X-Request-Id" (forwarded as `x-request-id`). Names
// that map to metadata reserved by prefab, the Gateway or gRPC (`pf-*`,
// `grpcgateway-*`, `grpc-*`, `authorization`, ...) are rejected at startup.
//
// Config key: `server.incomingHeaders`.
func WithIncomingHeaders(headers ...string) ServerOption {
	return func(b *builder) {
		b.incomingHeaders = append(b.incomingHeaders, headers...)
	}
}

// WithTLS configures the server to allow traffic via TLS using the provided
// cert. If not called server will use HTTP/H2C.
//
// Config keys: `server.tls.certFile`, `server.tls.keyFile`.
func WithTLS(certFile, keyFile string) ServerOption {
	return func(b *builder) {
		b.certFile = certFile
		b.keyFile = keyFile
	}
}

// WithTLSMinVersion sets the minimum TLS version the server accepts:
// tls.VersionTLS13 (the default) or tls.VersionTLS12. Zero keeps the default
// (`server.tls.minVersion`, or TLS 1.3). Any other version is rejected at
// startup when TLS is enabled. The value is neither used nor checked unless
// TLS is enabled (WithTLS or `server.tls.*`).
//
// Go negotiates the hybrid post-quantum key exchanges (X25519MLKEM768 and
// friends) only on TLS 1.3 connections. With the default minimum, a client
// that only offers TLS 1.2 fails the handshake with a protocol_version alert.
// Pass tls.VersionTLS12 only if you have such clients: they connect with a
// classical key exchange, and the server logs a warning at startup. The
// tls.version field of the request log shows whether such clients still
// exist; to tell which ones, read TLSInfoFromContext next to whatever
// identifies a client in your application.
//
// Config key: `server.tls.minVersion` ("1.3" or "1.2").
func WithTLSMinVersion(version uint16) ServerOption {
	return func(b *builder) {
		if version == 0 {
			return
		}
		b.tlsMinVersion = version
		b.tlsMinVersionErr = nil
	}
}

// WithReadHeaderTimeout sets how long the HTTP server waits for a client to
// send the request headers. Default 10s. Zero disables the timeout, which
// leaves the server open to slow-header (Slowloris) connections.
//
// Config key: `server.readHeaderTimeout`.
func WithReadHeaderTimeout(d time.Duration) ServerOption {
	return func(b *builder) {
		b.readHeaderTimeout = d
	}
}

// WithReadTimeout sets the maximum time for reading an entire request,
// including the body. Default 0 (no limit).
//
// The same HTTP server carries gRPC streams, SSE and uploads, and the limit is
// a hard deadline counted from the start of the request (per stream on
// HTTP/2). A non-zero value cuts off client-streaming RPCs and uploads that
// take longer. Only set it if no endpoint needs a longer request, or put a
// reverse proxy with per-route limits in front of the server.
//
// Config key: `server.readTimeout`.
func WithReadTimeout(d time.Duration) ServerOption {
	return func(b *builder) {
		b.readTimeout = d
	}
}

// WithWriteTimeout sets the maximum time for writing a response. Default 0 (no
// limit).
//
// The limit is a hard deadline counted from the end of the request headers,
// not an idle timeout. A non-zero value terminates SSE streams (WithSSEStream),
// server-streaming gRPC calls and large downloads once it elapses, however
// active they are. Only set it if every response finishes within the limit.
//
// Config key: `server.writeTimeout`.
func WithWriteTimeout(d time.Duration) ServerOption {
	return func(b *builder) {
		b.writeTimeout = d
	}
}

// WithIdleTimeout sets how long an idle keep-alive connection (HTTP/1.1), or
// an HTTP/2 connection with no open streams, is kept before the server closes
// it. Default 120s. Open streams, including SSE and gRPC streams, keep a
// connection alive. Zero means no limit.
//
// Config key: `server.idleTimeout`.
func WithIdleTimeout(d time.Duration) ServerOption {
	return func(b *builder) {
		b.idleTimeout = d
	}
}

// WithShutdownGracePeriod sets how long Server.Shutdown (which also runs on
// SIGINT and SIGTERM) waits for work to finish. Default 2s. Must be positive.
//
// The period is applied twice, one after the other: first in-flight HTTP
// requests get it to complete (open SSE and gRPC streams do not end on their
// own, so they use all of it), then plugins get the same amount again to shut
// down, for example for the in-memory event bus and work queue to drain their
// handlers. Shutdown therefore takes at most twice this value. Keep that
// below the time your platform allows between SIGTERM and SIGKILL (30s by
// default on Kubernetes).
//
// Config key: `server.shutdownGracePeriod`.
func WithShutdownGracePeriod(d time.Duration) ServerOption {
	return func(b *builder) {
		b.shutdownGracePeriod = d
	}
}

// WithMaxHeaderBytes sets the maximum size of request headers the HTTP server
// reads, including the request line. Default 1 MiB. Values under 4096 are
// rejected at startup: the gateway's own loopback gRPC requests go through the
// same HTTP server and need room for their headers.
//
// Config key: `server.maxHeaderBytes`.
func WithMaxHeaderBytes(n int) ServerOption {
	return func(b *builder) {
		b.maxHeaderBytes = n
	}
}

// WithMaxRecvMsgSize sets the maximum GRPC message size. Default is 4Mb.
//
// Config key: `server.maxMsgSizeBytes`.
func WithMaxRecvMsgSize(maxMsgSizeBytes int) ServerOption {
	return func(b *builder) {
		b.maxMsgSizeBytes = maxMsgSizeBytes
	}
}

// MinSigningKeyBytes is the minimum length of an HMAC-SHA256 signing key (CSRF
// tokens, identity tokens, magic links). A key should be at least as long as
// the hash output; shorter keys reduce the effective security level. Prefab
// refuses to start with a shorter key, see ValidateSigningKey.
const MinSigningKeyBytes = 32

// WithCSRFSigningKey sets the key used to sign CSRF tokens. The key must pass
// ValidateSigningKey: at least MinSigningKeyBytes random bytes, for example
// from `openssl rand -hex 32`. New panics if it is blank, too short, a sample
// key or an obvious placeholder.
//
// When no CSRF signing key is supplied at all (neither this option nor
// `server.csrfSigningKey`), signed CSRF tokens are turned off: the meta
// service returns no token and requests can only pass the CSRF check with the
// `X-CSRF-Protection` header. See WithEphemeralSigningKeys for development.
//
// Config key: `server.csrfSigningKey`.
func WithCSRFSigningKey(signingKey string) ServerOption {
	return func(b *builder) {
		b.csrfSigningKeys = [][]byte{[]byte(signingKey)}
		b.csrfSigningKeySet = true
		b.csrfSigningKeysErr = nil
	}
}

// WithCSRFSigningKeys sets the keys CSRF tokens are signed and verified with,
// so that the key can be rotated without invalidating the tokens that
// browsers hold. The first key signs new tokens; a token signed with any of
// the keys is accepted. WithCSRFSigningKeys(key) is the same as
// WithCSRFSigningKey(key).
//
// To rotate: add the new key after the current one and deploy that to every
// instance; then move the new key to the front and deploy; then, once the
// tokens signed with the old key have expired (six hours after they were
// last issued), remove the old key. A browser left holding a token that no
// longer verifies is given a new one the next time it loads
// /api/meta/config.
//
// Every key must pass ValidateSigningKey, the list must not be empty or hold
// more than MaxSigningKeys keys, and no key may be listed twice: New panics
// otherwise. Like WithCSRFSigningKey this overrides the configuration.
//
// Plugins that derive keys from the CSRF key, such as the OAuth plugin's
// consent key, derive one from each key in the list.
//
// Config key: `server.csrfSigningKeys` (PF__SERVER__CSRF_SIGNING_KEYS,
// comma-separated in the environment). `server.csrfSigningKey` is always a
// single key.
func WithCSRFSigningKeys(signingKeys ...string) ServerOption {
	return func(b *builder) {
		b.csrfSigningKeys = make([][]byte, len(signingKeys))
		for i, key := range signingKeys {
			b.csrfSigningKeys[i] = []byte(key)
		}
		b.csrfSigningKeySet = true
		b.csrfSigningKeysErr = nil
	}
}

// WithCRSFSigningKey sets the key used to sign CSRF tokens.
//
// Deprecated: the name is misspelled. Use WithCSRFSigningKey.
func WithCRSFSigningKey(signingKey string) ServerOption {
	return WithCSRFSigningKey(signingKey)
}

// IsBlankSigningKey reports whether a signing key is empty or whitespace only.
// Such a key provides no signing strength and usually means a secret failed to
// render (an unset environment variable or an empty template value).
func IsBlankSigningKey(key string) bool {
	return strings.TrimSpace(key) == ""
}

// WarnIfWeakSigningKey logs a warning when key does not pass
// ValidateSigningKey. name describes the key ("CSRF") and configKey is the
// setting that controls it. The key itself is never logged.
//
// Deprecated: a weak signing key is a startup error since v0.7.0. Use
// ValidateSigningKey or ResolveSigningKey and return the error from the
// plugin's Init.
func WarnIfWeakSigningKey(name, configKey string, key []byte) {
	if err := ValidateSigningKey(SigningKeySpec{Name: name, ConfigKey: configKey}, key); err != nil {
		log.Printf("⚠️  WARNING: %s", err.Error())
	}
}

// WithSecurityHeaders sets the security headers that should be set on HTTP
// responses. It replaces the headers built from configuration as a whole; the
// zero value of each field gives the same default as an unset config key. See
// SecurityHeaders.
//
// Config keys:
// - `server.security.xFrameOptions`
// - `server.security.hstsExpiration`
// - `server.security.hstsIncludeSubdomains`
// - `server.security.hstsPreload`
// - `server.security.contentSecurityPolicy`
// - `server.security.crossOriginOpenerPolicy`
// - `server.security.crossOriginResourcePolicy`
// - `server.security.permissionsPolicy`
// - `server.security.corsOrigins`
// - `server.security.corsAllowMethods`
// - `server.security.corsAllowHeaders`
// - `server.security.corsExposeHeaders`
// - `server.security.corsAllowCredentials`
// - `server.security.corsMaxAge`.
func WithSecurityHeaders(headers *SecurityHeaders) ServerOption {
	return func(b *builder) {
		b.securityHeaders = headers
	}
}

// WithExposeErrorDetails controls whether the full text of errors, including
// the text of wrapped errors, is returned to clients in place of the message
// chosen by errors.ClientStatus. It applies to native gRPC, gRPC Gateway and
// JSON handler responses (not to the upload plugin's plain-text responses or
// the fixed responses of prefab's HTTP middleware). It is intended for local
// development only: the text can contain database errors, file paths and
// upstream responses. A warning is logged at startup when it is enabled.
//
// Config key: `server.exposeErrorDetails` (default false).
func WithExposeErrorDetails(expose bool) ServerOption {
	return func(b *builder) {
		b.errorPresenter.exposeDetails = expose
	}
}

// WithStaticFileServer configures the server to serve static files from disk
// for HTTP requests that match the given prefix.
func WithStaticFiles(prefix, dir string) ServerOption {
	return func(b *builder) {
		b.handlers = append(b.handlers, handler{
			prefix:      prefix,
			httpHandler: http.FileServer(http.Dir(dir)),
		})
	}
}

// WithHTTPHandler adds an HTTP handler.
func WithHTTPHandler(prefix string, h http.Handler) ServerOption {
	return func(b *builder) {
		b.handlers = append(b.handlers, handler{
			prefix:      prefix,
			httpHandler: h,
		})
	}
}

// WithHTTPHandlerFunc adds an HTTP handler function.
func WithHTTPHandlerFunc(prefix string, h func(http.ResponseWriter, *http.Request)) ServerOption {
	return func(b *builder) {
		b.handlers = append(b.handlers, handler{
			prefix:      prefix,
			httpHandler: http.HandlerFunc(h),
		})
	}
}

// WithJSONHandler adds a HTTP handler which returns JSON, serialized in a
// consistent way to gRPC gateway responses.
func WithJSONHandler(prefix string, h JSONHandler) ServerOption {
	return func(b *builder) {
		b.handlers = append(b.handlers, handler{
			prefix:      prefix,
			jsonHandler: h,
		})
	}
}

// WithGRPCInterceptor configures GRPC Unary Interceptors. They will be executed
// in the order they were added.
//
// A unary interceptor does not run for streaming RPCs. If the interceptor
// protects anything (authentication, authorization, rate limiting, auditing)
// use WithGRPCInterceptors to register it together with its stream counterpart,
// otherwise every streaming method bypasses it. The server logs a warning at
// startup when streaming methods are registered and an interceptor added with
// this option has no stream counterpart.
func WithGRPCInterceptor(interceptor grpc.UnaryServerInterceptor) ServerOption {
	return func(b *builder) {
		b.interceptors = append(b.interceptors, interceptor)
		b.unaryOnlyInterceptors = append(b.unaryOnlyInterceptors, funcName(interceptor))
	}
}

// WithGRPCService registers a GRPC service handler.
func WithGRPCService(desc *grpc.ServiceDesc, impl any) ServerOption {
	return func(b *builder) {
		b.serverBuilders = append(b.serverBuilders, func(s *Server) {
			s.ServiceRegistrar().RegisterService(desc, impl)
		})
	}
}

// WithGRPCReflection registers the GRPC reflection service.
func WithGRPCReflection() ServerOption {
	return func(b *builder) {
		b.serverBuilders = append(b.serverBuilders, func(s *Server) {
			reflection.Register(s.GRPCServerForReflection())
		})
	}
}

// WithGRPCGateway registers a GRPC gateway handler.
//
// Example:
//
//	WithGRPCGateway(debugservice.RegisterDebugServiceHandlerFromEndpoint)
func WithGRPCGateway(fn func(ctx context.Context, mux *runtime.ServeMux, endpoint string, opts []grpc.DialOption) error) ServerOption {
	return func(b *builder) {
		b.serverBuilders = append(b.serverBuilders, func(s *Server) {
			err := fn(s.GatewayArgs())
			if err != nil {
				panic(err)
			}
		})
	}
}

// WithPlugin registers a plugin with the server's registry. Plugins will be
// initialized at server start. If the Plugin implements `OptionProvider` then
// additional server options can be configured for the server.
//
// Plugins can be registered in any order. They are initialized in dependency
// order, and the request config injectors a plugin adds run after those of
// the plugins it depends on (see WithRequestConfig). Interceptors and HTTP
// handlers are not reordered: they run in the order they were added.
//
// A plugin's Deps and OptDeps are read when the server is built (prefab.New),
// to order the injectors, as well as when it starts. A plugin whose Name is
// empty cannot be told apart from the application: its injectors are not
// ordered by its dependencies.
func WithPlugin(p Plugin) ServerOption {
	return func(b *builder) {
		if so, ok := p.(OptionProvider); ok {
			before := len(b.unaryOnlyInterceptors)
			// Request config injectors added by these options belong to the
			// plugin, see WithRequestConfig. A plugin can register another from
			// its own options, so the previous owner is restored.
			outer := b.currentPlugin
			b.currentPlugin = p.Name()
			for _, opt := range so.ServerOptions() {
				opt(b)
			}
			b.currentPlugin = outer
			// Attribute unary-only interceptors to the plugin for the startup
			// warning.
			for i := before; i < len(b.unaryOnlyInterceptors); i++ {
				b.unaryOnlyInterceptors[i] = "plugin \"" + p.Name() + "\": " + b.unaryOnlyInterceptors[i]
			}
		}
		b.plugins.Register(p)
	}
}

// WithClientConfig adds a key value pair which will be made available to the
// client via the metaservice.
func WithClientConfig(key, value string) ServerOption {
	return func(b *builder) {
		if b.clientConfigs == nil {
			b.clientConfigs = map[string]string{}
		}
		b.clientConfigs[key] = value
	}
}

// WithRequestConfig adds a ConfigInjector to the server. The injector will be
// called for every request and can be used to inject request scoped
// configuration into the context.
//
// Injectors run before plugin and application interceptors and before
// handlers, for unary and streaming RPCs and for HTTP handlers registered with
// the server alike, in the order they were added, with one
// exception: an injector added by a plugin (by any option its ServerOptions
// return) always runs after every
// injector of the plugins that plugin depends on, directly or through other
// plugins (Deps, and those OptDeps that are registered), whatever order the
// plugins were passed to WithPlugin in. So a plugin's injector can rely on
// what its dependencies put in the context, the same way its Init can rely on
// theirs having run.
//
// The rule, exactly: when a plugin was registered before one of its
// dependencies, all of the dependency's injectors are moved up to just before
// the plugin's first injector (after those of the dependency's own
// dependencies). Nothing else moves, and nothing moves later. A moved
// injector therefore overtakes everything that was registered between the
// dependent plugin and it: the dependent's injectors, injectors the
// application added, and injectors of plugins unrelated to either. With D
// depending on A, the registration order D, app, U, A runs as A, D, app, U.
// The injectors that did not move keep their order among themselves.
//
// Consequences for an injector the application adds directly (not through a
// plugin). It has no dependencies and is never moved, so add it after the
// plugins whose context it reads. If it sits between a plugin and a
// dependency of that plugin registered later, the dependency's injectors now
// run before it rather than after it: it sees what they put in the context,
// they no longer see what it put there, and for a context value both set,
// its value now wins where theirs did.
//
// The injector that records the server's cookie mode always runs first.
//
// Plugins whose dependency graph is not valid (a cycle, or a required plugin
// that is not registered) are left in registration order; the server then
// fails to start with that error. A plugin with an empty Name is treated as
// the application.
func WithRequestConfig(injector ConfigInjector) ServerOption {
	return func(b *builder) {
		b.configInjectors = append(b.configInjectors, injector)
		b.injectorOwners = append(b.injectorOwners, b.currentPlugin)
	}
}

// orderedConfigInjectors returns the injectors added with WithRequestConfig in
// the order they run in.
func (b *builder) orderedConfigInjectors() []ConfigInjector {
	return orderConfigInjectors(b.configInjectors, b.injectorOwners, b.plugins)
}

// orderConfigInjectors returns the injectors in the order they run in:
// registration order, except that the injectors of a plugin's dependencies
// are moved ahead of the plugin's own. owners[i] names the plugin that added
// injectors[i], or is "" for one the application added. See WithRequestConfig
// for the rule.
//
// It is the order Registry.Init visits plugins in, applied to their
// injectors: walk the injectors in registration order and, before emitting
// one that belongs to a plugin, emit every injector of the plugin's
// dependencies (and of theirs, first) that has not been emitted yet. An
// injector only ever moves earlier, and only when something that depends on
// it was registered ahead of it.
func orderConfigInjectors(injectors []ConfigInjector, owners []string, r *Registry) []ConfigInjector {
	// An invalid graph is reported by Init, when the server starts.
	if len(injectors) != len(owners) || r == nil || r.validate() != nil {
		return injectors
	}
	ordered := make([]ConfigInjector, 0, len(injectors))
	emitted := make([]bool, len(injectors))
	emit := func(i int) {
		emitted[i] = true
		ordered = append(ordered, injectors[i])
	}
	// hoist emits what is left of a plugin's injectors, after those of its
	// own dependencies. The graph has no cycles; hoisted also keeps each
	// plugin to one visit.
	hoisted := map[string]bool{}
	var hoist func(plugin string)
	hoist = func(plugin string) {
		if hoisted[plugin] {
			return
		}
		hoisted[plugin] = true
		for _, dep := range r.registeredDeps(plugin) {
			hoist(dep)
		}
		for i, owner := range owners {
			if owner == plugin && !emitted[i] {
				emit(i)
			}
		}
	}
	for i, owner := range owners {
		if emitted[i] {
			continue
		}
		if owner != "" {
			for _, dep := range r.registeredDeps(owner) {
				hoist(dep)
			}
		}
		emit(i)
	}
	return ordered
}

// Creates credentials from a cert and key file.
// Based on credentials.NewServerTLSFromFile.
func serverTLSFromFile(cert, key string, minVersion uint16) credentials.TransportCredentials {
	c, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		panic(err)
	}
	tlsConfig := tlsConfigWithMinVersion(minVersion)
	tlsConfig.Certificates = []tls.Certificate{c}
	return credentials.NewTLS(tlsConfig)
}

// loopbackClientTLSConfig returns the TLS config of the Gateway's loopback
// client, which only ever connects to this server. It requires TLS 1.3
// whatever minimum the server accepts from other clients: the server always
// supports it, so there is nothing to be compatible with.
func loopbackClientTLSConfig(roots *x509.CertPool) *tls.Config {
	tlsConfig := safeTLSConfig()
	tlsConfig.RootCAs = roots
	return tlsConfig
}

// clientTLSFromFile returns the credentials of the Gateway's loopback client,
// see loopbackClientTLSConfig.
//
// Based on credentials.NewClientTLSFromFile.
func clientTLSFromFile(cert string) credentials.TransportCredentials {
	b, err := os.ReadFile(cert)
	if err != nil {
		panic(err)
	}
	cp := x509.NewCertPool()
	if !cp.AppendCertsFromPEM(b) {
		panic("Failed to append credentials")
	}
	return credentials.NewTLS(loopbackClientTLSConfig(cp))
}

// defaultTLSMinVersion is the minimum TLS version when neither
// `server.tls.minVersion` nor WithTLSMinVersion says otherwise.
const defaultTLSMinVersion = tls.VersionTLS13

// safeTLSConfig returns the base TLS config for servers and clients: TLS 1.3
// only, and HTTP/2. Use tlsConfigWithMinVersion to apply the configured
// minimum version to a server.
//
// CurvePreferences is deliberately left nil so that Go's default key exchange
// groups apply. Since Go 1.24 those include the hybrid post-quantum group
// X25519MLKEM768; setting CurvePreferences here would silently narrow the
// negotiated groups and turn that off. CipherSuites is also left nil, to
// inherit Go's maintained default suites for TLS 1.2 (it has no effect on
// TLS 1.3 or on key exchange groups). TestSafeTLSConfig guards both.
func safeTLSConfig() *tls.Config {
	return &tls.Config{
		NextProtos: []string{"h2"},
		MinVersion: defaultTLSMinVersion,
		MaxVersion: tls.VersionTLS13,
	}
}

// tlsConfigWithMinVersion returns safeTLSConfig with the configured minimum
// protocol version. TLS 1.2 is only accepted when it is asked for by exactly
// that value: anything else, including zero and versions below TLS 1.2,
// yields the TLS 1.3 default. Like safeTLSConfig it leaves CurvePreferences
// and CipherSuites nil.
func tlsConfigWithMinVersion(minVersion uint16) *tls.Config {
	cfg := safeTLSConfig()
	if minVersion == tls.VersionTLS12 {
		cfg.MinVersion = tls.VersionTLS12
	}
	return cfg
}

// warnIfTLS12 logs a startup warning when the server terminates TLS and has
// been configured to accept TLS 1.2.
func (b *builder) warnIfTLS12(ctx context.Context) {
	if b.isSecure() && b.tlsMinVersion == tls.VersionTLS12 {
		logging.Warn(ctx, "⚠️  TLS 1.2 is accepted (server.tls.minVersion / WithTLSMinVersion). TLS 1.2 connections "+
			"use a classical key exchange, without the hybrid post-quantum groups of TLS 1.3. The tls.version field of "+
			"the request log shows whether TLS 1.2 is still in use, and for which methods; remove the setting once it is not.")
	}
}

// parseTLSMinVersion maps the `server.tls.minVersion` config value to a
// crypto/tls version constant. An unset or blank value is the default.
func parseTLSMinVersion(v string) (uint16, error) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "1.3", "tls1.3":
		return defaultTLSMinVersion, nil
	case "1.2", "tls1.2":
		return tls.VersionTLS12, nil
	}
	return 0, errors.Codef(codes.FailedPrecondition, `must be "1.2" or "1.3" (older TLS versions are not supported), got: %q`, v)
}

// configIsSet reports whether a config key has a usable value. A key that is
// present but null or blank (`idleTimeout:` with nothing after it in YAML, or
// an empty environment variable) counts as unset, so that an unfinished line
// in a config file gets the default instead of quietly meaning "off". Turning
// a protection off takes an explicit value such as `0` or `NONE`.
func configIsSet(key string) bool {
	switch v := Config.Get(key).(type) {
	case nil:
		return false
	case string:
		return strings.TrimSpace(v) != ""
	default:
		return true
	}
}

// configDurationOr and configIntOr return the default when the key is not set
// (see configIsSet), so that the protective limits do not depend on the
// registry defaults having been loaded into Config. An explicit zero is
// returned as is.
func configDurationOr(key string, def time.Duration) time.Duration {
	if !configIsSet(key) {
		return def
	}
	return Config.Duration(key)
}

func configIntOr(key string, def int) int {
	if !configIsSet(key) {
		return def
	}
	return Config.Int(key)
}

// securityHeadersFromConfig builds the security headers from `server.security.*`.
// Keys that are null or blank are treated as unset (configIsSet).
func securityHeadersFromConfig() *SecurityHeaders {
	// The documented key is xFrameOptions; xFramesOptions is the old spelling.
	// ValidateConfig rejects the two being set to different values.
	xfo := ""
	if configIsSet("server.security.xFramesOptions") {
		xfo = Config.String("server.security.xFramesOptions")
	}
	if configIsSet("server.security.xFrameOptions") {
		xfo = Config.String("server.security.xFrameOptions")
	}

	// An explicit zero turns HSTS off; leaving the key unset lets the default
	// apply when the server terminates TLS. ValidateConfig has already
	// rejected negative, sub-second and unparsable values.
	hsts := time.Duration(0)
	if configIsSet("server.security.hstsExpiration") {
		if hsts = Config.Duration("server.security.hstsExpiration"); hsts <= 0 {
			hsts = HSTSDisabled
		}
	}

	return &SecurityHeaders{
		XFramesOptions:            XFramesOptions(strings.TrimSpace(xfo)),
		HSTSExpiration:            hsts,
		HSTSIncludeSubdomains:     Config.Bool("server.security.hstsIncludeSubdomains"),
		HSTSPreload:               Config.Bool("server.security.hstsPreload"),
		ContentSecurityPolicy:     Config.String("server.security.contentSecurityPolicy"),
		CrossOriginOpenerPolicy:   Config.String("server.security.crossOriginOpenerPolicy"),
		CrossOriginResourcePolicy: Config.String("server.security.crossOriginResourcePolicy"),
		PermissionsPolicy:         Config.String("server.security.permissionsPolicy"),
		CORSOrigins:               Config.Strings("server.security.corsOrigins"),
		CORSAllowMethods:          Config.Strings("server.security.corsAllowMethods"),
		CORSAllowHeaders:          Config.Strings("server.security.corsAllowHeaders"),
		CORSExposeHeaders:         Config.Strings("server.security.corsExposeHeaders"),
		CORSAllowCredentials:      Config.Bool("server.security.corsAllowCredentials"),
		CORSMaxAge:                Config.Duration("server.security.corsMaxAge"),
	}
}

// minMaxHeaderBytes is the smallest accepted request header limit. The
// gateway calls the gRPC server through the same HTTP server, and those
// loopback requests carry forwarded headers of their own.
const minMaxHeaderBytes = 4096

// validateHTTPServerOptions checks the values that can be set through options
// as well as config, after all options have been applied. Checks run in a
// fixed order so that the same configuration always reports the same error.
func (b *builder) validateHTTPServerOptions() error {
	for _, t := range []struct {
		name string
		d    time.Duration
	}{
		{"server.readHeaderTimeout (WithReadHeaderTimeout)", b.readHeaderTimeout},
		{"server.readTimeout (WithReadTimeout)", b.readTimeout},
		{"server.writeTimeout (WithWriteTimeout)", b.writeTimeout},
		{"server.idleTimeout (WithIdleTimeout)", b.idleTimeout},
	} {
		if t.d < 0 {
			return errors.Codef(codes.FailedPrecondition, "%s must not be negative, got: %s", t.name, t.d)
		}
	}
	if b.shutdownGracePeriod <= 0 {
		return errors.Codef(codes.FailedPrecondition,
			"server.shutdownGracePeriod (WithShutdownGracePeriod) must be positive, got: %s", b.shutdownGracePeriod)
	}
	if b.maxHeaderBytes < minMaxHeaderBytes {
		return errors.Codef(codes.FailedPrecondition,
			"server.maxHeaderBytes (WithMaxHeaderBytes) must be at least %d bytes, got: %d", minMaxHeaderBytes, b.maxHeaderBytes)
	}
	// The TLS version is only meaningful, and only checked, when TLS is on.
	if b.certFile == "" && b.keyFile == "" {
		return nil
	}
	if b.tlsMinVersionErr != nil {
		return errors.Codef(codes.FailedPrecondition, "server.tls.minVersion %s", b.tlsMinVersionErr.Error())
	}
	if b.tlsMinVersion != tls.VersionTLS12 && b.tlsMinVersion != tls.VersionTLS13 {
		return errors.Codef(codes.FailedPrecondition,
			"server.tls.minVersion (WithTLSMinVersion) must be tls.VersionTLS12 or tls.VersionTLS13, got: %#x", b.tlsMinVersion)
	}
	return nil
}

// Taken from example code here:
// https://grpc-ecosystem.github.io/grpc-gateway/docs/mapping/customizing_your_gateway/#controlling-http-response-status-codes
func statusCodeForwarder(ctx context.Context, w http.ResponseWriter, p proto.Message) error {
	md, ok := runtime.ServerMetadataFromContext(ctx)
	if !ok {
		return nil
	}

	if values := md.HeaderMD.Get("x-http-code"); len(values) > 0 {
		code, err := strconv.Atoi(values[0])
		if err != nil {
			return err
		}
		// Delete the headers to not expose any grpc-metadata in http response
		delete(md.HeaderMD, "x-http-code")
		delete(w.Header(), "Grpc-Metadata-X-Http-Code")
		w.WriteHeader(code)
	}
	return nil
}

// OptionProvider can be implemented by plugins to augment the server at build
// time.
type OptionProvider interface {
	ServerOptions() []ServerOption
}

// For HTTP only requests, annotates the context with configs and with gRPC
// metadata so that HTTP handlers can call downstream gRPC services directly.
func httpContextMiddleware(h http.Handler, cf []ConfigInjector, gateway *runtime.ServeMux) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		ctx = logging.With(r.Context(), logging.FromContext(ctx).Named(r.URL.Path))

		// TODO: Is this worth specifying? It is read via runtime.RPCMethod()
		name := "HttpHandler"

		// Extract information from the request and map it to GRPC metadata,
		// mirroring the approach of the gRPC Gateway so that HTTP handlers can call
		// downstream gRPC services directly and have HTTP headers forwarded.
		ctx, err := runtime.AnnotateContext(ctx, gateway, r, name)
		if err != nil {
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			logging.Errorw(r.Context(), "Failed to annotate context", "error", err)
			return
		}

		// The incoming context is also annotated, so that prefab utility functions
		// can be use from within the HTTP handlers as well as gRPC handlers.
		ctx, err = runtime.AnnotateIncomingContext(ctx, gateway, r, name)
		if err != nil {
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			logging.Errorw(r.Context(), "Failed to annotate context", "error", err)
			return
		}

		// Config injectors run after metadata is annotated so that injectors
		// which inspect request headers (e.g., OAuth token extraction) see
		// the same metadata that gRPC interceptors would. In the gRPC path,
		// metadata is populated by the framework before any interceptor runs.
		ctx = injectConfigs(ctx, cf)

		h.ServeHTTP(w, r.WithContext(ctx))
	})
}
