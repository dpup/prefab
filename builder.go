package prefab

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"

	"github.com/dpup/prefab/internal/config"
	"github.com/dpup/prefab/logging"
	"github.com/dpup/prefab/serverutil"

	grpc_middleware "github.com/grpc-ecosystem/go-grpc-middleware"
	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"google.golang.org/grpc"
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
	// Load config defaults now that all plugins have registered their keys.
	// This happens lazily here instead of in init() to ensure all plugin
	// init() functions have completed and registered their config keys.
	config.EnsureDefaultsLoaded(Config)

	// Validate configuration before building the server
	if errors := ValidateConfig(); len(errors) > 0 {
		panic(FormatValidationErrors(errors))
	}

	b := &builder{
		host:            Config.String("server.host"),
		port:            Config.Int("server.port"),
		incomingHeaders: Config.Strings("server.incomingHeaders"),
		certFile:        Config.String("server.tls.certFile"),
		keyFile:         Config.String("server.tls.keyFile"),
		maxMsgSizeBytes: Config.Int("server.maxMsgSizeBytes"),
		csrfSigningKey:  resolveCSRFSigningKey(),
		securityHeaders: &SecurityHeaders{
			XFramesOptions:        XFramesOptions(Config.String("server.security.xFramesOptions")),
			HSTSExpiration:        Config.Duration("server.security.hstsExpiration"),
			HSTSIncludeSubdomains: Config.Bool("server.security.hstsIncludeSubdomains"),
			HSTSPreload:           Config.Bool("server.security.hstsPreload"),
			CORSOrigins:           Config.Strings("server.security.corsOrigins"),
			CORSAllowMethods:      Config.Strings("server.security.corsAllowMethods"),
			CORSAllowHeaders:      Config.Strings("server.security.corsAllowHeaders"),
			CORSExposeHeaders:     Config.Strings("server.security.corsExposeHeaders"),
			CORSAllowCredentials:  Config.Bool("server.security.corsAllowCredentials"),
			CORSMaxAge:            Config.Duration("server.security.corsMaxAge"),
		},

		plugins: &Registry{},
	}
	for _, opt := range opts {
		opt(b)
	}

	WarnIfWeakSigningKey("CSRF", "server.csrfSigningKey", b.csrfSigningKey)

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
	if err := b.securityHeaders.Validate(); err != nil {
		panic("prefab: invalid security headers (server.security.*, WithSecurityHeaders): " + err.Error())
	}

	return b.build()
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
	maxMsgSizeBytes int
	csrfSigningKey  []byte
	securityHeaders *SecurityHeaders
	secureCookies   *bool // nil: decide from address and TLS, see WithSecureCookies.

	plugins *Registry

	handlers        []handler
	interceptors    []grpc.UnaryServerInterceptor
	serverBuilders  []func(s *Server)
	configInjectors []ConfigInjector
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

	gatewayOpts := b.buildGatewayOpts()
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
		runtime.WithErrorHandler(gatewayErrorHandler),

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

	// Check for unknown config keys and warn about potential typos
	if warnings := config.ValidateConfigKeys(Config); len(warnings) > 0 {
		logging.Warn(ctx, config.FormatValidationWarnings(warnings))
	}

	// Decide once whether cookies are Secure, and tell every request. First in
	// the list so that plugin injectors can rely on it.
	b.configInjectors = append([]ConfigInjector{cookieModeInjector(b.resolveCookieMode(ctx))}, b.configInjectors...)

	s := &Server{
		baseContext: ctx,
		host:        b.host,
		port:        b.port,
		listener:    b.listener,
		endpoint:    endpoint,
		certFile:    b.certFile,
		keyFile:     b.keyFile,
		httpMux:     http.NewServeMux(),
		grpcServer:  grpc.NewServer(b.buildGRPCOpts()...),
		gatewayOpts: gatewayOpts,
		grpcGateway: gateway,
		plugins:     b.plugins,
	}

	for _, fn := range b.serverBuilders {
		fn(s)
	}

	s.httpMux.Handle("/api/", securityMiddleware(noStoreResponses(conditionalResponse(http.Handler(gateway))), b.securityHeaders))
	for _, h := range b.handlers {
		var handler http.Handler
		if h.jsonHandler != nil {
			handler = wrapJSONHandler(h.jsonHandler)
		} else {
			handler = h.httpHandler
		}
		handler = httpContextMiddleware(handler, b.configInjectors, gateway)
		handler = securityMiddleware(handler, b.securityHeaders)
		s.httpMux.Handle(h.prefix, handler)
	}

	// Register the metaservice last so that it can see all the client configs.
	m := &meta{configs: b.clientConfigs, csrfSigningKey: b.csrfSigningKey}
	s.ServiceRegistrar().RegisterService(&MetaService_ServiceDesc, m)
	_ = RegisterMetaServiceHandlerFromEndpoint(s.GatewayArgs())

	return s
}
func (b *builder) buildGRPCOpts() []grpc.ServerOption {
	interceptors := append(
		[]grpc.UnaryServerInterceptor{
			configInterceptor(b.configInjectors),
			logging.Interceptor(),
			csrfInterceptor(b.csrfSigningKey),
		},
		b.interceptors...)
	opts := []grpc.ServerOption{grpc.UnaryInterceptor(grpc_middleware.ChainUnaryServer(interceptors...))}
	if b.isSecure() {
		opts = append(opts, grpc.Creds(serverTLSFromFile(b.certFile, b.keyFile)))
	}
	if b.maxMsgSizeBytes > 0 {
		opts = append(opts, grpc.MaxRecvMsgSize(b.maxMsgSizeBytes))
	}
	return opts
}

func (b *builder) buildGatewayOpts() []grpc.DialOption {
	opts := []grpc.DialOption{}
	if b.isSecure() {
		opts = append(opts, grpc.WithTransportCredentials(clientTLSFromFile(b.certFile)))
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

// WithMaxRecvMsgSize sets the maximum GRPC message size. Default is 4Mb.
//
// Config key: `server.maxMsgSizeBytes`.
func WithMaxRecvMsgSize(maxMsgSizeBytes int) ServerOption {
	return func(b *builder) {
		b.maxMsgSizeBytes = maxMsgSizeBytes
	}
}

// MinSigningKeyBytes is the recommended minimum length for HMAC-SHA256 signing
// keys (CSRF tokens, identity tokens, magic links). A key should be at least as
// long as the hash output; shorter keys reduce the effective security level.
// Prefab logs a startup warning for keys shorter than this.
const MinSigningKeyBytes = 32

// WithCSRFSigningKey sets the key used to sign CSRF tokens. The key should be
// at least MinSigningKeyBytes long.
//
// An empty or whitespace-only key is ignored (with a warning) rather than
// applied: HMAC-signing with an empty key would make every token forgeable.
// The server keeps the key from `server.csrfSigningKey`, or a randomly
// generated one if that is unset.
//
// Config key: `server.csrfSigningKey`.
func WithCSRFSigningKey(signingKey string) ServerOption {
	return func(b *builder) {
		if IsBlankSigningKey(signingKey) {
			log.Println("⚠️  WARNING: WithCSRFSigningKey called with an empty key; ignoring it. " +
				"Set PF__SERVER__CSRF_SIGNING_KEY or server.csrfSigningKey in prefab.yaml for production.")
			return
		}
		b.csrfSigningKey = []byte(signingKey)
	}
}

// WithCRSFSigningKey sets the key used to sign CSRF tokens.
//
// Deprecated: the name is misspelled. Use WithCSRFSigningKey.
func WithCRSFSigningKey(signingKey string) ServerOption {
	return WithCSRFSigningKey(signingKey)
}

// placeholderKeyPrefix marks the development keys in the repository's sample
// prefab.yaml. They are long enough to pass the length check but are public.
const placeholderKeyPrefix = "dev-only-"

// IsBlankSigningKey reports whether a signing key is empty or whitespace only.
// Such a key provides no signing strength and usually means a secret failed to
// render (an unset environment variable or an empty template value).
func IsBlankSigningKey(key string) bool {
	return strings.TrimSpace(key) == ""
}

// WarnIfWeakSigningKey logs a startup warning when an HMAC signing key is
// shorter than MinSigningKeyBytes or is one of the placeholder keys from the
// sample configuration. name describes the key ("CSRF") and configKey is the
// setting that controls it. The key itself is never logged.
func WarnIfWeakSigningKey(name, configKey string, key []byte) {
	if strings.HasPrefix(string(key), placeholderKeyPrefix) {
		log.Printf("⚠️  WARNING: %s signing key is a placeholder from the sample configuration and is publicly known. "+
			"Set %s to a random value, e.g. from `openssl rand -hex 32`.", name, configKey)
		return
	}
	if len(key) < MinSigningKeyBytes {
		log.Printf("⚠️  WARNING: %s signing key is %d bytes; at least %d bytes are recommended for HMAC-SHA256. "+
			"Set a longer %s.", name, len(key), MinSigningKeyBytes, configKey)
	}
}

// resolveCSRFSigningKey returns the configured CSRF signing key, or a randomly
// generated key (with a warning) when none is configured. An empty key would
// HMAC-sign tokens with the empty string, providing no signing strength, so we
// fail safe by generating an ephemeral key instead — mirroring the auth
// plugin's JWT signing key behavior.
func resolveCSRFSigningKey() []byte {
	if key := Config.String("server.csrfSigningKey"); !IsBlankSigningKey(key) {
		return []byte(key)
	}
	log.Println("⚠️  WARNING: Using randomly generated CSRF signing key. " +
		"Tokens will be invalidated on server restart and are not shared across instances. " +
		"Set PF__SERVER__CSRF_SIGNING_KEY or server.csrfSigningKey in prefab.yaml for production.")
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		panic("prefab: failed to generate random CSRF signing key: " + err.Error())
	}
	return key
}

// WithSecurityHeaders sets the security headers that should be set on HTTP
// responses.
//
// Config keys:
// - `server.security.xFramesOptions`
// - `server.security.hstsExpiration`
// - `server.security.hstsIncludeSubdomains`
// - `server.security.hstsPreload`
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
func WithGRPCInterceptor(interceptor grpc.UnaryServerInterceptor) ServerOption {
	return func(b *builder) {
		b.interceptors = append(b.interceptors, interceptor)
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
func WithPlugin(p Plugin) ServerOption {
	return func(b *builder) {
		if so, ok := p.(OptionProvider); ok {
			for _, opt := range so.ServerOptions() {
				opt(b)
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
func WithRequestConfig(injector ConfigInjector) ServerOption {
	return func(b *builder) {
		b.configInjectors = append(b.configInjectors, injector)
	}
}

// Creates credentials from a cert and key file.
// Based on credentials.NewServerTLSFromFile.
func serverTLSFromFile(cert, key string) credentials.TransportCredentials {
	c, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		panic(err)
	}
	tlsConfig := safeTLSConfig()
	tlsConfig.Certificates = []tls.Certificate{c}
	return credentials.NewTLS(tlsConfig)
}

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
	tlsConfig := safeTLSConfig()
	tlsConfig.RootCAs = cp
	return credentials.NewTLS(tlsConfig)
}

// safeTLSConfig returns the base TLS config for servers and clients: TLS 1.2
// minimum and HTTP/2.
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
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS13,
	}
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
			http.Error(w, err.Error(), http.StatusInternalServerError)
			logging.Errorw(r.Context(), "Failed to annotate context", "error", err)
			return
		}

		// The incoming context is also annotated, so that prefab utility functions
		// can be use from within the HTTP handlers as well as gRPC handlers.
		ctx, err = runtime.AnnotateIncomingContext(ctx, gateway, r, name)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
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
