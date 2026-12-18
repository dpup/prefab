package prefab

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

// The tests in this file run requests through a real prefab server: HTTP
// request -> gateway mux (header matcher and metadata annotators) -> loopback
// gRPC call -> interceptor chain -> handler. The handler replies with the
// incoming gRPC metadata it saw, so tests can assert on exactly what a service
// would observe.

const (
	gwTestService = "prefabtest.GatewayTest"
	gwTestKey     = "3b9e1f5a7c2d4068e1a3c5f7092b4d6f8a0c2e4b6d8f1a35" // passes ValidateSigningKey
)

// gwTestMethods maps the RPC name to its csrf_mode option ("" leaves the option
// unset, which means "auto").
var gwTestMethods = map[string]string{"Auto": "", "On": "on", "Off": "off"}

var registerGWTestDescriptor = sync.OnceValue(func() error {
	svc := &descriptorpb.ServiceDescriptorProto{Name: proto.String("GatewayTest")}
	for _, name := range []string{"Auto", "On", "Off"} {
		m := &descriptorpb.MethodDescriptorProto{
			Name:       proto.String(name),
			InputType:  proto.String(".google.protobuf.Empty"),
			OutputType: proto.String(".google.protobuf.StringValue"),
		}
		if mode := gwTestMethods[name]; mode != "" {
			m.Options = &descriptorpb.MethodOptions{}
			proto.SetExtension(m.GetOptions(), E_CsrfMode, mode)
		}
		svc.Method = append(svc.Method, m)
	}
	fd, err := protodesc.NewFile(&descriptorpb.FileDescriptorProto{
		Name:       proto.String("prefab_gateway_metadata_test.proto"),
		Package:    proto.String("prefabtest"),
		Syntax:     proto.String("proto3"),
		Dependency: []string{"google/protobuf/empty.proto", "google/protobuf/wrappers.proto"},
		Service:    []*descriptorpb.ServiceDescriptorProto{svc},
	}, protoregistry.GlobalFiles)
	if err != nil {
		return err
	}
	return protoregistry.GlobalFiles.RegisterFile(fd)
})

type gwTestServer interface {
	echo(ctx context.Context) (*wrapperspb.StringValue, error)
}

type gwTestImpl struct{}

// echo returns the incoming metadata as JSON.
func (gwTestImpl) echo(ctx context.Context) (*wrapperspb.StringValue, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	b, err := json.Marshal(md)
	if err != nil {
		return nil, err
	}
	return wrapperspb.String(string(b)), nil
}

func gwTestServiceDesc() *grpc.ServiceDesc {
	desc := &grpc.ServiceDesc{
		ServiceName: gwTestService,
		HandlerType: (*gwTestServer)(nil),
	}
	for name := range gwTestMethods {
		fullMethod := "/" + gwTestService + "/" + name
		desc.Methods = append(desc.Methods, grpc.MethodDesc{
			MethodName: name,
			Handler: func(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
				in := new(emptypb.Empty)
				if err := dec(in); err != nil {
					return nil, err
				}
				h := func(ctx context.Context, _ any) (any, error) {
					return srv.(gwTestServer).echo(ctx)
				}
				if interceptor == nil {
					return h(ctx, in)
				}
				return interceptor(ctx, in, &grpc.UnaryServerInfo{Server: srv, FullMethod: fullMethod}, h)
			},
		})
	}
	return desc
}

// registerGWTestGateway does by hand what generated gateway code does: annotate
// the context from the HTTP request using the server's mux, then invoke the RPC
// over the gateway's client connection.
func registerGWTestGateway(ctx context.Context, mux *runtime.ServeMux, endpoint string, opts []grpc.DialOption) error {
	conn, err := grpc.NewClient(endpoint, opts...)
	if err != nil {
		return err
	}
	go func() {
		<-ctx.Done()
		_ = conn.Close()
	}()
	// A path with only a GET binding, like most read RPCs.
	getOnly := func(w http.ResponseWriter, r *http.Request, _ map[string]string) {
		fullMethod := "/" + gwTestService + "/Auto"
		_, marshaler := runtime.MarshalerForRequest(mux, r)
		rctx, err := runtime.AnnotateContext(r.Context(), mux, r, fullMethod)
		if err != nil {
			runtime.HTTPError(r.Context(), mux, marshaler, w, r, err)
			return
		}
		out := new(wrapperspb.StringValue)
		if err := conn.Invoke(rctx, fullMethod, &emptypb.Empty{}, out); err != nil {
			runtime.HTTPError(rctx, mux, marshaler, w, r, err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, out.GetValue())
	}
	if err := mux.HandlePath(http.MethodGet, "/api/gwtest/getonly", getOnly); err != nil {
		return err
	}
	for name := range gwTestMethods {
		fullMethod := "/" + gwTestService + "/" + name
		h := func(w http.ResponseWriter, r *http.Request, _ map[string]string) {
			_, marshaler := runtime.MarshalerForRequest(mux, r)
			rctx, err := runtime.AnnotateContext(r.Context(), mux, r, fullMethod)
			if err != nil {
				runtime.HTTPError(r.Context(), mux, marshaler, w, r, err)
				return
			}
			out := new(wrapperspb.StringValue)
			if err := conn.Invoke(rctx, fullMethod, &emptypb.Empty{}, out); err != nil {
				runtime.HTTPError(rctx, mux, marshaler, w, r, err)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, out.GetValue())
		}
		for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
			if err := mux.HandlePath(method, "/api/gwtest/"+strings.ToLower(name), h); err != nil {
				return err
			}
		}
	}
	return nil
}

type gwTestEnv struct {
	t      *testing.T
	base   string // http://host:port, or https://host:port with WithTLS
	addr   string // host:port
	server *Server
}

// startGWTestServer starts a real prefab server on a loopback port. The test
// opens the listener itself and hands it to the server (WithListener), so the
// port is held from the moment it is allocated and cannot be taken by another
// process between picking it and serving on it.
func startGWTestServer(t *testing.T, opts ...ServerOption) *gwTestEnv {
	t.Helper()
	require.NoError(t, registerGWTestDescriptor())

	var lc net.ListenConfig
	l, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := l.Addr().String()

	ctx, cancel := context.WithCancel(context.Background())
	all := append([]ServerOption{
		WithContext(ctx),
		WithListener(l),
		WithCSRFSigningKey(gwTestKey),
		WithGRPCService(gwTestServiceDesc(), gwTestImpl{}),
		WithGRPCGateway(registerGWTestGateway),
	}, opts...)
	s := New(all...)

	// Start only returns early when the server failed to come up.
	startErr := make(chan error, 1)
	go func() { startErr <- s.Start() }()
	t.Cleanup(cancel)

	// Ready means an HTTP request went through the gateway and the loopback
	// gRPC connection, not merely that the port accepts connections (it does
	// from the moment the listener is opened).
	e := &gwTestEnv{t: t, base: "http://" + addr, addr: addr, server: s}
	client := &http.Client{Timeout: 2 * time.Second}
	if s.certFile != "" {
		e.base = "https://" + addr
		pemBytes, err := os.ReadFile(s.certFile)
		require.NoError(t, err)
		pool := x509.NewCertPool()
		require.True(t, pool.AppendCertsFromPEM(pemBytes))
		tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
		t.Cleanup(tr.CloseIdleConnections)
		client.Transport = tr
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		select {
		case err := <-startErr:
			require.FailNow(t, "server failed to start", "Start returned: %v", err)
		default:
		}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, e.base+"/api/gwtest/off", nil)
		require.NoError(t, err)
		resp, err := client.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
			err = fmt.Errorf("status %d", resp.StatusCode)
		}
		if time.Now().After(deadline) {
			require.FailNow(t, "server did not become ready", "last error: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	// Registered once the server is serving, so Shutdown always has a server to stop.
	t.Cleanup(func() { _ = s.Shutdown() })
	return e
}

type gwTestResponse struct {
	status int
	body   string
	header http.Header
	md     metadata.MD // metadata seen by the gRPC handler (only on 200)
}

// do sends an HTTP request through the gateway. Header names are sent exactly as
// given (http.Header map assignment, no canonicalization) and each may carry
// several values.
func (e *gwTestEnv) do(method, path string, headers map[string][]string) gwTestResponse {
	e.t.Helper()
	req, err := http.NewRequestWithContext(e.t.Context(), method, e.base+path, strings.NewReader("{}"))
	require.NoError(e.t, err)
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header[k] = v
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(e.t, err)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(e.t, err)
	out := gwTestResponse{status: resp.StatusCode, body: string(body), header: resp.Header}
	if resp.StatusCode == http.StatusOK && method != http.MethodOptions {
		require.NoError(e.t, json.Unmarshal(body, &out.md), "body: %s", body)
	}
	return out
}

func h(kv ...string) map[string][]string {
	out := map[string][]string{}
	for i := 0; i < len(kv); i += 2 {
		out[kv[i]] = append(out[kv[i]], kv[i+1])
	}
	return out
}

// csrfHeaderOK is the documented way for an XHR client to pass CSRF checks.
var csrfHeaderOK = []string{"X-Csrf-Protection", "1"}

func TestGateway_CSRFAutoModeUsesRealHTTPMethod(t *testing.T) {
	e := startGWTestServer(t)

	t.Run("POST without token is rejected", func(t *testing.T) {
		r := e.do(http.MethodPost, "/api/gwtest/auto", nil)
		assert.Equal(t, http.StatusBadRequest, r.status, r.body)
		assert.Contains(t, r.body, "csrf")
	})

	t.Run("GET needs no token", func(t *testing.T) {
		r := e.do(http.MethodGet, "/api/gwtest/auto", nil)
		require.Equal(t, http.StatusOK, r.status, r.body)
		assert.Equal(t, []string{"GET"}, r.md.Get("pf-http-method"))
	})

	t.Run("POST with CSRF header passes and sees one method value", func(t *testing.T) {
		r := e.do(http.MethodPost, "/api/gwtest/auto", h(csrfHeaderOK...))
		require.Equal(t, http.StatusOK, r.status, r.body)
		assert.Equal(t, []string{"POST"}, r.md.Get("pf-http-method"))
	})

	// The original bypass: a second pf-http-method value made the method
	// "unknown", which auto mode treated as a non-browser gRPC client.
	spoofs := map[string]map[string][]string{
		"canonical GET":         h("Grpc-Metadata-Pf-Http-Method", "GET"),
		"lower-case name":       h("grpc-metadata-pf-http-method", "GET"),
		"upper-case name":       h("GRPC-METADATA-PF-HTTP-METHOD", "GET"),
		"mixed-case name":       h("gRPC-mEtAdAtA-pF-hTtP-mEtHoD", "GET"),
		"empty value":           h("Grpc-Metadata-Pf-Http-Method", ""),
		"same value as real":    h("Grpc-Metadata-Pf-Http-Method", "POST"),
		"two spoofed values":    {"Grpc-Metadata-Pf-Http-Method": {"GET", "GET"}},
		"HEAD":                  h("Grpc-Metadata-Pf-Http-Method", "HEAD"),
		"OPTIONS":               h("Grpc-Metadata-Pf-Http-Method", "OPTIONS"),
		"bare header":           h("Pf-Http-Method", "GET"),
		"method override":       h("X-Http-Method-Override", "GET"),
		"spoofed csrf header":   h("Grpc-Metadata-Pf-Header-X-Csrf-Protection", "1"),
		"spoofed gateway csrf":  h("Grpc-Metadata-Grpcgateway-X-Csrf-Protection", "1"),
		"spoofed bare csrf key": h("Grpc-Metadata-X-Csrf-Protection", "1"),
		"prefixed csrf header":  h("Pf-Header-X-Csrf-Protection", "1"),
	}
	for name, headers := range spoofs {
		for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
			t.Run("spoof/"+name+"/"+method, func(t *testing.T) {
				r := e.do(method, "/api/gwtest/auto", headers)
				assert.Equal(t, http.StatusBadRequest, r.status, "CSRF must still be enforced: %s", r.body)
				assert.Contains(t, r.body, "csrf")
			})
		}
	}

	t.Run("spoofed method does not reach the service", func(t *testing.T) {
		headers := h(csrfHeaderOK...)
		headers["Grpc-Metadata-Pf-Http-Method"] = []string{"GET"}
		r := e.do(http.MethodPost, "/api/gwtest/auto", headers)
		require.Equal(t, http.StatusOK, r.status, r.body)
		assert.Equal(t, []string{"POST"}, r.md.Get("pf-http-method"))
	})

	t.Run("explicit modes", func(t *testing.T) {
		assert.Equal(t, http.StatusBadRequest, e.do(http.MethodGet, "/api/gwtest/on", nil).status)
		assert.Equal(t, http.StatusBadRequest,
			e.do(http.MethodGet, "/api/gwtest/on", h("Grpc-Metadata-Pf-Header-X-Csrf-Protection", "1")).status)
		assert.Equal(t, http.StatusOK, e.do(http.MethodGet, "/api/gwtest/on", h(csrfHeaderOK...)).status)
		assert.Equal(t, http.StatusOK, e.do(http.MethodPost, "/api/gwtest/off", nil).status)
	})
}

func TestGateway_CSRFHeaderRequiresDocumentedValue(t *testing.T) {
	e := startGWTestServer(t)

	for _, v := range []string{"", "0", "true", "yes", "11", " ", "1,1", "1, 1"} {
		t.Run(fmt.Sprintf("value %q", v), func(t *testing.T) {
			r := e.do(http.MethodPost, "/api/gwtest/auto", h("X-Csrf-Protection", v))
			assert.Equal(t, http.StatusBadRequest, r.status, r.body)
			assert.Contains(t, r.body, "csrf")
		})
	}
	t.Run("mixed values fail closed", func(t *testing.T) {
		r := e.do(http.MethodPost, "/api/gwtest/auto", map[string][]string{"X-Csrf-Protection": {"1", "nope"}})
		assert.Equal(t, http.StatusBadRequest, r.status, r.body)
	})
	t.Run("documented value", func(t *testing.T) {
		for _, name := range []string{"X-CSRF-Protection", "x-csrf-protection", "X-Csrf-Protection"} {
			r := e.do(http.MethodPost, "/api/gwtest/auto", h(name, "1"))
			assert.Equal(t, http.StatusOK, r.status, "%s: %s", name, r.body)
		}
	})
}

func TestGateway_CSRFDoubleSubmit(t *testing.T) {
	e := startGWTestServer(t)
	token := GenerateCSRFToken([]byte(gwTestKey))
	cookie := "pf-ct=" + token
	q := "?csrf-token=" + url.QueryEscape(token)

	t.Run("query param and cookie", func(t *testing.T) {
		r := e.do(http.MethodPost, "/api/gwtest/auto"+q, h("Cookie", cookie))
		assert.Equal(t, http.StatusOK, r.status, r.body)
	})
	t.Run("cookie only", func(t *testing.T) {
		r := e.do(http.MethodPost, "/api/gwtest/auto", h("Cookie", cookie))
		assert.Equal(t, http.StatusBadRequest, r.status, r.body)
	})
	t.Run("token cannot be supplied as metadata header", func(t *testing.T) {
		r := e.do(http.MethodPost, "/api/gwtest/auto", h("Cookie", cookie, "Grpc-Metadata-Csrf-Token", token))
		assert.Equal(t, http.StatusBadRequest, r.status, r.body)
	})
	t.Run("cookie cannot be supplied as metadata header", func(t *testing.T) {
		r := e.do(http.MethodPost, "/api/gwtest/auto"+q, h("Grpc-Metadata-Grpcgateway-Cookie", cookie))
		assert.Equal(t, http.StatusBadRequest, r.status, r.body)
	})
	t.Run("injected token does not shadow the real one", func(t *testing.T) {
		other := GenerateCSRFToken([]byte(gwTestKey))
		r := e.do(http.MethodPost, "/api/gwtest/auto"+q, h("Cookie", cookie, "Grpc-Metadata-Csrf-Token", other))
		require.Equal(t, http.StatusOK, r.status, r.body)
		assert.Equal(t, []string{token}, r.md.Get("csrf-token"))
	})
}

func TestGateway_IncomingHeaderAllowList(t *testing.T) {
	e := startGWTestServer(t,
		WithIncomingHeaders("X-Tenant", "Grpc-Metadata-X-Request-Id"),
	)
	post := func(headers map[string][]string) metadata.MD {
		t.Helper()
		headers["X-Csrf-Protection"] = []string{"1"}
		r := e.do(http.MethodPost, "/api/gwtest/auto", headers)
		require.Equal(t, http.StatusOK, r.status, r.body)
		return r.md
	}

	t.Run("allow-listed header is forwarded with prefix", func(t *testing.T) {
		md := post(h("X-Tenant", "acme"))
		assert.Equal(t, []string{"acme"}, md.Get("pf-header-x-tenant"))
	})

	t.Run("allow-listed header cannot be duplicated via Grpc-Metadata", func(t *testing.T) {
		md := post(h("X-Tenant", "acme", "Grpc-Metadata-Pf-Header-X-Tenant", "evil"))
		assert.Equal(t, []string{"acme"}, md.Get("pf-header-x-tenant"))
	})

	t.Run("allow-listed header cannot be injected via Grpc-Metadata", func(t *testing.T) {
		md := post(h("Grpc-Metadata-Pf-Header-X-Tenant", "evil"))
		assert.Empty(t, md.Get("pf-header-x-tenant"))
	})

	t.Run("headers off the allow-list are not forwarded", func(t *testing.T) {
		md := post(h(
			"X-Other", "1",
			"Grpc-Metadata-X-Other", "2",
			"Grpc-Metadata-Pf-Header-X-Other", "3",
			"Grpc-Metadata-Grpcgateway-X-Other", "4",
			"Grpc-Metadata-Pf-Anything", "5",
			"Grpc-Metadata-", "6",
			"Grpc-Metadata-X-Forwarded-For", "10.0.0.1",
			"Grpc-Metadata-X-Forwarded-Host", "evil.example",
		))
		for k, v := range md {
			assert.NotContains(t, k, "x-other", "unexpected metadata %s=%v", k, v)
			assert.NotContains(t, k, "pf-anything")
			assert.NotEmpty(t, k)
		}
		assert.NotContains(t, strings.Join(md.Get("x-forwarded-for"), ","), "10.0.0.1")
		assert.NotContains(t, strings.Join(md.Get("x-forwarded-host"), ","), "evil.example")
	})

	t.Run("authorization is forwarded but cannot be injected", func(t *testing.T) {
		md := post(h("Authorization", "Bearer real"))
		assert.Equal(t, []string{"Bearer real"}, md.Get("authorization"))
		assert.Equal(t, []string{"Bearer real"}, md.Get("grpcgateway-authorization"))

		md = post(h("Authorization", "Bearer real", "Grpc-Metadata-Authorization", "Bearer evil",
			"Grpc-Metadata-Grpcgateway-Authorization", "Bearer evil"))
		assert.Equal(t, []string{"Bearer real"}, md.Get("authorization"))
		assert.Equal(t, []string{"Bearer real"}, md.Get("grpcgateway-authorization"))

		md = post(h("Grpc-Metadata-Authorization", "Bearer evil"))
		assert.Empty(t, md.Get("authorization"))
	})

	t.Run("cookies and permanent headers are forwarded but cannot be injected", func(t *testing.T) {
		md := post(h("Cookie", "a=b", "Grpc-Metadata-Grpcgateway-Cookie", "pf-id=evil",
			"Origin", "https://app.example.com", "Grpc-Metadata-Grpcgateway-Origin", "https://evil.example"))
		assert.Equal(t, []string{"a=b"}, md.Get("grpcgateway-cookie"))
		assert.Equal(t, []string{"https://app.example.com"}, md.Get("grpcgateway-origin"))
		assert.NotEmpty(t, md.Get("grpcgateway-user-agent"))
	})

	t.Run("explicitly allow-listed Grpc-Metadata header is forwarded unprefixed", func(t *testing.T) {
		md := post(h("Grpc-Metadata-X-Request-Id", "abc"))
		assert.Equal(t, []string{"abc"}, md.Get("x-request-id"))
	})
}

func TestGateway_ReservedMetadataPassthroughFailsAtStartup(t *testing.T) {
	for _, hdr := range []string{
		"Grpc-Metadata-Pf-Http-Method",
		"grpc-metadata-pf-header-x-csrf-protection",
		"Grpc-Metadata-Grpcgateway-Cookie",
		"Grpc-Metadata-Authorization",
		"Grpc-Metadata-Csrf-Token",
		"Grpc-Metadata-X-Forwarded-For",
		"Grpc-Metadata-X-Forwarded-Proto",
		"grpc-metadata-forwarded",
		" GRPC-METADATA-X-REAL-IP ",
		"Grpc-Metadata-Grpc-Timeout",
		"Grpc-Metadata-",
	} {
		t.Run(hdr, func(t *testing.T) {
			assert.Panics(t, func() { New(WithIncomingHeaders(hdr)) })
		})
		t.Run(hdr+" via CORS", func(t *testing.T) {
			assert.Panics(t, func() {
				New(WithSecurityHeaders(&SecurityHeaders{
					CORSOrigins:      []string{"https://app.example.com"},
					CORSAllowHeaders: []string{hdr},
				}))
			})
		})
	}
}

// A native gRPC caller controls all of its metadata. These tests pin down what
// that means for CSRF auto mode.
func TestDirectGRPC_CSRFAutoMode(t *testing.T) {
	e := startGWTestServer(t)
	conn, err := grpc.NewClient(e.addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	defer conn.Close()

	call := func(method string, kv ...string) error {
		ctx := metadata.AppendToOutgoingContext(t.Context(), kv...)
		return conn.Invoke(ctx, "/"+gwTestService+"/"+method, &emptypb.Empty{}, new(wrapperspb.StringValue))
	}

	t.Run("no metadata needs no token", func(t *testing.T) {
		require.NoError(t, call("Auto"))
	})
	t.Run("claiming an unsafe HTTP method enforces CSRF", func(t *testing.T) {
		err := call("Auto", "pf-http-method", "POST")
		assert.Equal(t, codes.FailedPrecondition, status.Code(err), "%v", err)
	})
	t.Run("ambiguous method fails closed", func(t *testing.T) {
		for _, kv := range [][]string{
			{"pf-http-method", "GET", "pf-http-method", "GET"},
			{"pf-http-method", "GET", "pf-http-method", "POST"},
			{"pf-http-method", "POST", "pf-http-method", "GET"},
			{"pf-http-method", ""},
			{"pf-http-method", "get"},
			{"pf-http-method", "GET "},
		} {
			err := call("Auto", kv...)
			assert.Equal(t, codes.FailedPrecondition, status.Code(err), "%v: %v", kv, err)
		}
	})
	t.Run("csrf header metadata satisfies the check", func(t *testing.T) {
		require.NoError(t, call("Auto", "pf-http-method", "POST", "pf-header-x-csrf-protection", "1"))
	})
	t.Run("mode on always enforces", func(t *testing.T) {
		assert.Equal(t, codes.FailedPrecondition, status.Code(call("On")))
	})
}

// The X-CSRF-Protection shortcut is only as strong as the CORS policy: a
// cross-site page can send the header only if a preflight allows it.
func TestGateway_CSRFHeaderAndCORS(t *testing.T) {
	const app = "https://app.example.com"
	const evil = "https://evil.example"
	preflight := func(origin string) map[string][]string {
		return h("Origin", origin,
			"Access-Control-Request-Method", "POST",
			"Access-Control-Request-Headers", "content-type,x-csrf-protection")
	}

	t.Run("allow-listed origin with credentials", func(t *testing.T) {
		e := startGWTestServer(t, WithSecurityHeaders(&SecurityHeaders{
			CORSOrigins:          []string{app},
			CORSAllowHeaders:     []string{"Content-Type", "X-Csrf-Protection"},
			CORSAllowCredentials: true,
		}))

		// The allow-listed origin may send the header.
		r := e.do(http.MethodOptions, "/api/gwtest/auto", preflight(app))
		assert.Equal(t, app, r.header.Get("Access-Control-Allow-Origin"))
		assert.Contains(t, r.header.Get("Access-Control-Allow-Headers"), "X-Csrf-Protection")
		assert.Equal(t, "true", r.header.Get("Access-Control-Allow-Credentials"))

		// Any other origin fails the preflight, so its page can never attach the
		// header.
		r = e.do(http.MethodOptions, "/api/gwtest/auto", preflight(evil))
		assert.Empty(t, r.header.Get("Access-Control-Allow-Origin"))
		assert.Empty(t, r.header.Get("Access-Control-Allow-Headers"))

		// What it can send without a preflight is a "simple" request carrying the
		// victim's cookies. That needs the token, not just the cookie.
		token := GenerateCSRFToken([]byte(gwTestKey))
		simple := map[string][]string{
			"Origin":       {evil},
			"Content-Type": {"text/plain"},
			"Cookie":       {"pf-ct=" + token},
		}
		r = e.do(http.MethodPost, "/api/gwtest/auto", simple)
		assert.Equal(t, http.StatusBadRequest, r.status, r.body)
		assert.Empty(t, r.header.Get("Access-Control-Allow-Origin"))

		// With the token (which the hostile page cannot read) it passes.
		r = e.do(http.MethodPost, "/api/gwtest/auto?csrf-token="+url.QueryEscape(token), simple)
		assert.Equal(t, http.StatusOK, r.status, r.body)
	})

	t.Run("wildcard origin never allows credentials", func(t *testing.T) {
		e := startGWTestServer(t, WithSecurityHeaders(&SecurityHeaders{
			CORSOrigins:      []string{"*"},
			CORSAllowHeaders: []string{"X-Csrf-Protection"},
		}))
		r := e.do(http.MethodOptions, "/api/gwtest/auto", preflight(evil))
		assert.Equal(t, "*", r.header.Get("Access-Control-Allow-Origin"))
		// Without this header a browser refuses to send (or expose) a
		// credentialed request, so the shortcut cannot be combined with the
		// victim's cookies.
		assert.Empty(t, r.header.Get("Access-Control-Allow-Credentials"))
	})
}

func TestNew_RejectsUnsafeSecurityHeadersAtStartup(t *testing.T) {
	tests := map[string]struct {
		headers *SecurityHeaders
		err     error
	}{
		"wildcard origin with credentials": {
			headers: &SecurityHeaders{CORSOrigins: []string{"*"}, CORSAllowCredentials: true},
			err:     ErrCORSWildcardCredentials,
		},
		"wildcard among other origins with credentials": {
			headers: &SecurityHeaders{CORSOrigins: []string{"https://app.example.com", "*"}, CORSAllowCredentials: true},
			err:     ErrCORSWildcardCredentials,
		},
		"hsts preload with short expiration": {
			headers: &SecurityHeaders{HSTSExpiration: time.Hour, HSTSIncludeSubdomains: true, HSTSPreload: true},
			err:     ErrBadHSTSExpiration,
		},
		"hsts preload without includeSubDomains": {
			headers: &SecurityHeaders{HSTSExpiration: DefaultHSTSExpiration, HSTSPreload: true},
			err:     ErrHSTSPreloadSubdomains,
		},
		"hsts expiration under a second": {
			headers: &SecurityHeaders{HSTSExpiration: 31536000}, // Nanoseconds, not seconds.
			err:     ErrHSTSExpirationTooShort,
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			require.ErrorIs(t, tt.headers.Validate(), tt.err)
			assert.PanicsWithValue(t,
				"prefab: invalid security headers (server.security.*, WithSecurityHeaders): "+tt.err.Error(),
				func() { New(WithSecurityHeaders(tt.headers)) })
		})
	}
	require.NoError(t, (&SecurityHeaders{CORSOrigins: []string{"*"}}).Validate())
	require.NoError(t, (&SecurityHeaders{CORSOrigins: []string{"https://a.example"}, CORSAllowCredentials: true}).Validate())
}

func TestCSRFRequiredForMethods(t *testing.T) {
	skip := [][]string{nil, {}, {"GET"}, {"HEAD"}, {"OPTIONS"}}
	enforce := [][]string{
		{"POST"}, {"PUT"}, {"PATCH"}, {"DELETE"}, {"CONNECT"}, {"TRACE"},
		{""}, {"get"}, {" GET"}, {"GET,GET"}, {"UNKNOWN"},
		{"GET", "GET"}, {"GET", "POST"}, {"POST", "GET"}, {"GET", ""}, {"", ""},
	}
	for _, m := range skip {
		assert.False(t, csrfRequiredForMethods(m), "%q", m)
	}
	for _, m := range enforce {
		assert.True(t, csrfRequiredForMethods(m), "%q", m)
	}
}

// grpc-gateway lets a form-encoded POST choose its method with
// X-HTTP-Method-Override. With that enabled, `pf-http-method` would be whatever
// the client asked for and CSRF auto mode would be skipped for "GET".
func TestGateway_HTTPMethodOverrideIsDisabled(t *testing.T) {
	e := startGWTestServer(t)
	const form = "application/x-www-form-urlencoded"

	for _, override := range []string{"GET", "get", "HEAD", "OPTIONS"} {
		for _, name := range []string{"X-Http-Method-Override", "x-http-method-override", "X-HTTP-METHOD-OVERRIDE"} {
			t.Run(override+"/"+name, func(t *testing.T) {
				r := e.do(http.MethodPost, "/api/gwtest/auto", h("Content-Type", form, name, override))
				assert.Equal(t, http.StatusBadRequest, r.status, "CSRF must still be enforced: %s", r.body)
				assert.Contains(t, r.body, "csrf")
			})
		}
	}

	t.Run("the service sees the real method", func(t *testing.T) {
		r := e.do(http.MethodPost, "/api/gwtest/auto",
			h("Content-Type", form, "X-Http-Method-Override", "GET", "X-Csrf-Protection", "1"))
		require.Equal(t, http.StatusOK, r.status, r.body)
		assert.Equal(t, []string{"POST"}, r.md.Get("pf-http-method"))
	})

	// grpc-gateway also routes a form-encoded POST to a GET binding when the
	// path has no POST binding. The method stays POST, so CSRF is enforced.
	t.Run("form POST to a GET-only binding is still a POST", func(t *testing.T) {
		require.Equal(t, http.StatusOK, e.do(http.MethodGet, "/api/gwtest/getonly", nil).status)

		r := e.do(http.MethodPost, "/api/gwtest/getonly", h("Content-Type", form))
		assert.Equal(t, http.StatusBadRequest, r.status, r.body)
		assert.Contains(t, r.body, "csrf")

		r = e.do(http.MethodPost, "/api/gwtest/getonly", h("Content-Type", form, "X-Http-Method-Override", "GET"))
		assert.Equal(t, http.StatusBadRequest, r.status, r.body)

		r = e.do(http.MethodPost, "/api/gwtest/getonly", h("Content-Type", form, "X-Csrf-Protection", "1"))
		require.Equal(t, http.StatusOK, r.status, r.body)
		assert.Equal(t, []string{"POST"}, r.md.Get("pf-http-method"))
	})
}

func TestIsGRPCContentType(t *testing.T) {
	for ct, want := range map[string]bool{
		"application/grpc":                  true,
		"application/grpc+proto":            true,
		"application/grpc+json":             true,
		"APPLICATION/GRPC":                  true,
		"Application/gRPC+Proto":            true,
		" application/grpc ; charset=utf-8": true,
		"application/grpc;foo=bar":          true,

		"":                                    false,
		"application/grpc-web":                false,
		"application/grpc-web+proto":          false,
		"application/grpcfoo":                 false,
		"application/json":                    false,
		"text/plain; application/grpc":        false,
		"text/plain;charset=application/grpc": false,
		"multipart/form-data; boundary=application/grpc":           false,
		"application/x-www-form-urlencoded;application/grpc+proto": false,
		"x-application/grpc":           false,
		"text/plain, application/grpc": false,
	} {
		assert.Equal(t, want, isGRPCContentType(ct), "%q", ct)
	}
}

// Requests whose Content-Type merely mentions application/grpc are served by
// the HTTP mux. These are content types a cross-site page can send without a
// CORS preflight, so they must not reach the gRPC server, which applies no CSRF
// check to callers that send no `pf-http-method`.
func TestServer_GRPCRoutingUsesMediaType(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	e := startGWTestServer(t, WithHTTPHandlerFunc("/"+gwTestService+"/", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Header.Get("Content-Type"))
		mu.Unlock()
		_, _ = io.WriteString(w, "http mux")
	}))

	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	client := &http.Client{Transport: &http.Transport{Protocols: protocols}}
	defer client.CloseIdleConnections()

	post := func(ct string) (*http.Response, string) {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, e.base+"/"+gwTestService+"/Auto",
			strings.NewReader("\x00\x00\x00\x00\x00")) // one empty gRPC message
		require.NoError(t, err)
		req.Header.Set("Content-Type", ct)
		req.Header.Set("Cookie", "pf-id=victim")
		resp, err := client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp, string(body)
	}

	for _, ct := range []string{
		"text/plain; application/grpc",
		"text/plain;charset=application/grpc",
		"multipart/form-data; boundary=application/grpc",
		"application/x-www-form-urlencoded;application/grpc+proto",
		"application/grpc-web",
		"application/grpc-web+proto",
	} {
		t.Run("http mux/"+ct, func(t *testing.T) {
			resp, body := post(ct)
			require.Equal(t, 2, resp.ProtoMajor, "the request must be HTTP/2 to exercise the routing")
			assert.Equal(t, "http mux", body)
			assert.Empty(t, resp.Header.Get("Grpc-Status"))
			assert.Empty(t, resp.Trailer.Get("Grpc-Status"))
		})
	}
	mu.Lock()
	assert.Len(t, seen, 6)
	mu.Unlock()

	for _, ct := range []string{"application/grpc", "application/grpc+proto", "application/grpc; charset=utf-8"} {
		t.Run("grpc server/"+ct, func(t *testing.T) {
			resp, body := post(ct)
			assert.NotEqual(t, "http mux", body)
			assert.Equal(t, "0", resp.Header.Get("Grpc-Status")+resp.Trailer.Get("Grpc-Status"), "body %q", body)
		})
	}
}

func TestWithListener(t *testing.T) {
	listen := func(t *testing.T, addr string) net.Listener {
		t.Helper()
		var lc net.ListenConfig
		l, err := lc.Listen(t.Context(), "tcp", addr)
		require.NoError(t, err)
		t.Cleanup(func() { _ = l.Close() })
		return l
	}

	t.Run("host, port and gateway endpoint come from the listener", func(t *testing.T) {
		l := listen(t, "127.0.0.1:0")
		// Host and port options must not win over the listener.
		s := New(WithCSRFSigningKey(gwTestKey), WithHost("example.invalid"), WithPort(1), WithListener(l))
		_, _, endpoint, _ := s.GatewayArgs()
		assert.Equal(t, l.Addr().String(), endpoint)
		assert.Equal(t, "127.0.0.1", s.host)
		assert.Equal(t, l.Addr().(*net.TCPAddr).Port, s.port)
	})

	t.Run("wildcard listener is dialed on localhost", func(t *testing.T) {
		l := listen(t, ":0")
		s := New(WithCSRFSigningKey(gwTestKey), WithListener(l))
		_, _, endpoint, _ := s.GatewayArgs()
		assert.Equal(t, fmt.Sprintf("localhost:%d", l.Addr().(*net.TCPAddr).Port), endpoint)
	})

	t.Run("unix socket", func(t *testing.T) {
		path := t.TempDir() + "/prefab.sock"
		var lc net.ListenConfig
		l, err := lc.Listen(t.Context(), "unix", path)
		require.NoError(t, err)
		t.Cleanup(func() { _ = l.Close() })
		s := New(WithCSRFSigningKey(gwTestKey), WithListener(l))
		_, _, endpoint, _ := s.GatewayArgs()
		assert.Equal(t, "unix://"+path, endpoint)
	})

	t.Run("without a listener the endpoint is host:port", func(t *testing.T) {
		s := New(WithCSRFSigningKey(gwTestKey), WithHost("0.0.0.0"), WithPort(1234))
		_, _, endpoint, _ := s.GatewayArgs()
		assert.Equal(t, "localhost:1234", endpoint)
	})

	t.Run("Start reports a listener that cannot accept", func(t *testing.T) {
		l := listen(t, "127.0.0.1:0")
		require.NoError(t, l.Close())
		s := New(WithCSRFSigningKey(gwTestKey), WithListener(l))
		errc := make(chan error, 1)
		go func() { errc <- s.Start() }()
		select {
		case err := <-errc:
			require.Error(t, err)
		case <-time.After(10 * time.Second):
			t.Fatal("Start did not return an error for a closed listener")
		}
	})

	t.Run("serves gateway requests end to end", func(t *testing.T) {
		e := startGWTestServer(t)
		r := e.do(http.MethodGet, "/api/gwtest/auto", nil)
		require.Equal(t, http.StatusOK, r.status, r.body)
	})
}
