package prefab

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"

	"github.com/dpup/prefab/errors"
	"github.com/dpup/prefab/logging"
	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// ClientStream represents a gRPC client stream that can receive messages.
// This interface is satisfied by all generated gRPC client stream types.
type ClientStream[T proto.Message] interface {
	Recv() (T, error)
	grpc.ClientStream
}

// SSEStreamStarter is a function that starts a gRPC client stream.
// It receives the request context, path/query parameters, and a gRPC client connection.
// It should create a client and call the streaming method, returning the stream.
//
// Example:
//
//	func(ctx context.Context, params map[string]string, cc grpc.ClientConnInterface) (NotesStreamService_StreamUpdatesClient, error) {
//	    client := NewNotesStreamServiceClient(cc)
//	    return client.StreamUpdates(ctx, &StreamRequest{NoteId: params["id"]})
//	}
type SSEStreamStarter[T proto.Message] func(ctx context.Context, params map[string]string, cc grpc.ClientConnInterface) (ClientStream[T], error)

// pathPattern represents a parsed path pattern with parameter extraction.
type pathPattern struct {
	pattern *regexp.Regexp
	params  []string
	prefix  string
}

// parsePathPattern converts a path pattern like "/notes/{id}/updates" into a regex
// that can match requests and extract parameters.
func parsePathPattern(pattern string) (*pathPattern, error) {
	if pattern == "" {
		return nil, errors.NewC("sse: path pattern cannot be empty", codes.InvalidArgument)
	}

	// Extract parameter names and build regex
	var params []string
	var regexPattern strings.Builder
	regexPattern.WriteString("^")

	// Find the prefix (everything before the first parameter)
	prefix := pattern
	if idx := strings.Index(pattern, "{"); idx != -1 {
		prefix = pattern[:idx]
	}

	parts := strings.Split(pattern, "/")
	for i, part := range parts {
		if part == "" {
			continue
		}

		if i > 0 {
			regexPattern.WriteString("/")
		}

		if strings.HasPrefix(part, "{") && strings.HasSuffix(part, "}") {
			// Extract parameter name
			paramName := part[1 : len(part)-1]
			if paramName == "" {
				return nil, errors.NewC("sse: empty parameter name in pattern", codes.InvalidArgument)
			}
			params = append(params, paramName)
			// Match any non-slash characters
			regexPattern.WriteString("([^/]+)")
		} else {
			// Literal path component
			regexPattern.WriteString(regexp.QuoteMeta(part))
		}
	}
	regexPattern.WriteString("$")

	re, err := regexp.Compile(regexPattern.String())
	if err != nil {
		return nil, errors.WrapPrefix(err, "sse: invalid path pattern", 0)
	}

	return &pathPattern{
		pattern: re,
		params:  params,
		prefix:  prefix,
	}, nil
}

// extractParams extracts parameter values from a request path.
func (p *pathPattern) extractParams(path string) (map[string]string, bool) {
	matches := p.pattern.FindStringSubmatch(path)
	if matches == nil {
		return nil, false
	}

	params := make(map[string]string)
	for i, name := range p.params {
		params[name] = matches[i+1]
	}
	return params, true
}

// createSSEHandler creates an HTTP handler that serves Server-Sent Events from a gRPC stream.
func createSSEHandler[T proto.Message](pattern *pathPattern, starter SSEStreamStarter[T], s *Server) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()

		// Only allow GET requests
		if r.Method != http.MethodGet {
			logging.Warnf(ctx, "sse: invalid method %s for path %s", r.Method, r.URL.Path)
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		// Extract path parameters
		params, ok := pattern.extractParams(r.URL.Path)
		if !ok {
			logging.Errorw(ctx, "sse: path does not match pattern", "path", r.URL.Path)
			http.Error(w, "Not found", http.StatusNotFound)
			return
		}

		// Add query parameters to params map
		for key, values := range r.URL.Query() {
			if len(values) > 0 {
				params["query."+key] = values[0]
			}
		}

		// Check if the ResponseWriter supports flushing
		flusher, ok := w.(http.Flusher)
		if !ok {
			logging.Error(ctx, "sse: streaming not supported")
			http.Error(w, "Streaming not supported", http.StatusInternalServerError)
			return
		}

		// Create a context that will be cancelled when the client disconnects
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()

		// Use the shared gRPC client connection
		cc := s.sseClientConn

		// Start the gRPC stream. The request context already carries, as outgoing
		// gRPC metadata, exactly what the gateway forwards for an /api/ request
		// (see httpContextMiddleware, which annotates it with the gateway's own
		// header matcher and metadata annotators). A stream started with ctx is
		// therefore authenticated and authorized as the caller of the SSE
		// endpoint.
		stream, err := starter(ctx, params, cc)
		if err != nil {
			logging.Errorw(ctx, "sse: failed to start stream", "error", err)
			status, msg := sseErrorResponse(err)
			http.Error(w, msg, status)
			return
		}

		logging.Infow(ctx, "sse: client connected", "path", r.URL.Path, "params", params)
		streamMessages(ctx, stream, r, w, flusher)
	})
}

// sseErrorResponse maps an error from the gRPC stream to the HTTP status and
// the text that may be shown to the client of an SSE endpoint.
//
// Only user-presentable text is returned. An error that crossed the internal
// gRPC connection carries the status the server produced, whose message is the
// error's user-presentable message, the same text the gateway returns for a
// unary call. For server-side failure codes, and for errors that are not gRPC
// statuses at all (for example a connection error naming an internal address),
// a generic message is returned instead; the detail is in the server log. The
// text is a single line so it cannot inject SSE fields.
func sseErrorResponse(err error) (int, string) {
	code := codes.Unknown
	msg := ""
	var perr *errors.Error
	if errors.As(err, &perr) {
		code = perr.Code()
		msg = perr.UserPresentableMessage()
	} else if st, ok := status.FromError(err); ok {
		code = st.Code()
		msg = st.Message()
	}
	httpStatus := runtime.HTTPStatusFromCode(code)

	switch code {
	case codes.OK, codes.Unknown, codes.Internal, codes.Unavailable, codes.DataLoss,
		codes.DeadlineExceeded, codes.Canceled, codes.Unimplemented:
		msg = ""
	}
	msg = strings.Join(strings.Fields(msg), " ")
	if msg == "" {
		msg = http.StatusText(httpStatus)
	}
	return httpStatus, msg
}

func streamMessages[T proto.Message](ctx context.Context, stream ClientStream[T], r *http.Request, w http.ResponseWriter, flusher http.Flusher) {
	// Marshal options for JSON conversion
	marshaler := protojson.MarshalOptions{
		EmitUnpopulated: true,
		UseProtoNames:   false,
	}

	// The SSE response is committed when the first message arrives. Until then
	// an error from the stream (typically the caller being rejected by an
	// interceptor) is reported as a regular HTTP error with a matching status.
	started := false
	start := func() {
		if started {
			return
		}
		started = true
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")
		w.Header().Set("X-Accel-Buffering", "no") // Disable nginx buffering
	}

	for {
		msg, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			// Stream completed normally
			logging.Infow(ctx, "sse: stream completed", "path", r.URL.Path)
			if !started {
				// An empty stream is still a valid (empty) event stream.
				start()
				w.WriteHeader(http.StatusOK)
				flusher.Flush()
			}
			return
		}
		if err != nil {
			logging.Errorw(ctx, "sse: stream error", "error", err)
			status, text := sseErrorResponse(err)
			if !started {
				http.Error(w, text, status)
				return
			}
			// Send error as SSE comment (not visible to EventSource API but visible in raw stream)
			fmt.Fprintf(w, ": error: %s\n\n", text)
			flusher.Flush()
			return
		}

		// Convert proto message to JSON
		data, err := marshaler.Marshal(msg)
		if err != nil {
			logging.Errorw(ctx, "sse: failed to marshal message", "error", err)
			continue
		}

		// Write SSE event
		start()
		if _, err := fmt.Fprintf(w, "data: %s\n\n", data); err != nil {
			logging.Errorw(ctx, "sse: failed to write event", "error", err)
			return
		}

		// Flush the data immediately
		flusher.Flush()
	}
}

// WithSSEStream registers a Server-Sent Events endpoint that streams from a gRPC streaming method.
//
// The path can include parameters in curly braces, e.g., "/notes/{id}/updates".
// These parameters will be extracted and passed to the stream starter function.
//
// The starter function receives:
//   - ctx: Request context (cancelled when client disconnects)
//   - params: Map of path and query parameters
//   - cc: gRPC client connection (connected to this server)
//
// The starter function should create a gRPC client and call the streaming method.
//
// Example:
//
//	server := prefab.New(
//	    prefab.WithSSEStream(
//	        "/notes/{id}/updates",
//	        func(ctx context.Context, params map[string]string, cc grpc.ClientConnInterface) (NotesStreamService_StreamUpdatesClient, error) {
//	            client := NewNotesStreamServiceClient(cc)
//	            return client.StreamUpdates(ctx, &StreamRequest{NoteId: params["id"]})
//	        },
//	    ),
//	)
//
// All stream management (reading, cancellation, error handling, SSE formatting) is handled automatically.
//
// Identity and authorization: ctx carries, as outgoing gRPC metadata, what the
// gateway forwards for an /api/ request (identity cookie, Authorization header
// and the allow-listed headers). A stream started with ctx therefore runs as
// the caller of the SSE endpoint, and goes through the same stream interceptors
// as any streaming RPC, including authz enforcement of method annotations.
// Start the stream with ctx; a stream started with another context is
// anonymous.
//
// Errors: if the stream fails before the first event (for example the caller
// is not authorized) the client receives a regular HTTP error with a matching
// status. Later errors are sent as an SSE comment. In both cases only
// user-presentable text is sent; details are logged.
//
// CSRF: SSE endpoints only accept GET and EventSource cannot set headers, so
// in the default "auto" CSRF mode SSE streams are not CSRF-checked. Streaming
// methods exposed over SSE should therefore be read-only. For a stream with
// side effects set csrf_mode "on" on the method and pass the double-submit
// token as the csrf-token query parameter.
//
// Multiple SSE endpoints share a single gRPC client connection for efficiency.
func WithSSEStream[T proto.Message](path string, starter SSEStreamStarter[T]) ServerOption {
	return func(b *builder) {
		pattern, err := parsePathPattern(path)
		if err != nil {
			panic(err)
		}

		// Capture the server reference to access the shared connection
		var server *Server

		// Register a server builder that:
		// 1. Creates the shared SSE client connection if not already created
		// 2. Stores the server reference for handlers
		b.serverBuilders = append(b.serverBuilders, func(s *Server) {
			server = s

			// Create the shared SSE client connection if this is the first SSE endpoint
			if s.sseClientConn == nil {
				_, _, endpoint, opts := s.GatewayArgs()
				conn, err := grpc.NewClient(endpoint, opts...)
				if err != nil {
					panic(fmt.Sprintf("sse: failed to create shared client connection: %v", err))
				}
				s.sseClientConn = conn
				logging.Infow(s.baseContext, "sse: created shared gRPC client connection", "endpoint", endpoint)
			}
		})

		// Register the HTTP handler
		b.handlers = append(b.handlers, handler{
			prefix: pattern.prefix,
			httpHandler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				// Use the server's shared connection
				h := createSSEHandler(pattern, starter, server)
				h.ServeHTTP(w, r)
			}),
		})
	}
}
