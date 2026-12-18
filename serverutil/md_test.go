package serverutil

import (
	"net/http"
	"testing"

	"google.golang.org/grpc/metadata"
)

func TestHeaderMatcher(t *testing.T) {
	tests := []struct {
		name           string
		headers        []string
		key            string
		expectedResult string
		expectedMatch  bool
	}{
		{
			name:           "Default header not present in setup args",
			headers:        []string{"Content-Type", "Accept"},
			key:            "Authorization",
			expectedResult: "grpcgateway-Authorization",
			expectedMatch:  true,
		},
		{
			name:           "Empty list of headers",
			headers:        []string{},
			key:            "Any-Key",
			expectedResult: "",
			expectedMatch:  false,
		},
		{
			name:           "Key with different case",
			headers:        []string{"X-Request-Id"},
			key:            "x-request-id",
			expectedResult: MetadataHeaderPrefix + "X-Request-Id",
			expectedMatch:  true,
		},
		{
			name:           "Key with non-standard capitalization",
			headers:        []string{"X-Custom-Header"},
			key:            "X-CUSTOM-HEADER",
			expectedResult: MetadataHeaderPrefix + "X-Custom-Header",
			expectedMatch:  true,
		},
		{
			name:           "Key with lowercase",
			headers:        []string{"x-custom-header"},
			key:            "x-custom-header",
			expectedResult: MetadataHeaderPrefix + "X-Custom-Header",
			expectedMatch:  true,
		},
		{
			name:           "Empty string as input key",
			headers:        []string{"Content-Type"},
			key:            "",
			expectedResult: "",
			expectedMatch:  false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			matcher := HeaderMatcher(tt.headers)
			result, match := matcher(tt.key)

			if result != tt.expectedResult || match != tt.expectedMatch {
				t.Errorf("HeaderMatcher(%v)(%v) = %v, %v, want %v, %v", tt.headers, tt.key, result, match, tt.expectedResult, tt.expectedMatch)
			}
		})
	}
}

func TestHttpMethodAndMetadataAnnotator(t *testing.T) {
	req, err := http.NewRequest("POST", "/some/path", nil)
	if err != nil {
		t.Fatal(err)
	}

	md := HttpMetadataAnnotator(t.Context(), req)
	ctx := metadata.NewIncomingContext(t.Context(), md)

	if method := HTTPMethod(ctx); method != "POST" {
		t.Errorf("Expected HTTP method 'POST', got '%s'", method)
	}

	if method := HTTPMethod(t.Context()); method != "" {
		t.Errorf("Expected no HTTP method, got '%s'", method)
	}
}

func TestHttpHeader(t *testing.T) {
	tests := []struct {
		name            string
		contextMetadata metadata.MD
		header          string
		want            string
	}{
		{
			name:            "application specific headers",
			contextMetadata: metadata.MD{MetadataHeaderPrefix + "test-header": []string{"test-value"}},
			header:          "test-header",
			want:            "test-value",
		},
		{
			name:            "application specific headers, case insensitive",
			contextMetadata: metadata.MD{MetadataHeaderPrefix + "test-header": []string{"test-value"}},
			header:          "Test-Header",
			want:            "test-value",
		},
		{
			name:            "permanent header via runtime",
			contextMetadata: metadata.MD{"grpcgateway-authorization": []string{"auth-value"}},
			header:          "authorization",
			want:            "auth-value",
		},
		{
			name:            "non-header metadata ignored",
			contextMetadata: metadata.MD{"other-metadata": []string{"other-value"}},
			header:          "other-metadata",
			want:            "",
		},
		{
			name:            "no metadata",
			contextMetadata: metadata.MD{},
			header:          "missing-header",
			want:            "",
		},
		{
			name:            "multiple values, first returned",
			contextMetadata: metadata.MD{MetadataHeaderPrefix + "multi-header": []string{"first-value", "second-value"}},
			header:          "multi-header",
			want:            "first-value",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := metadata.NewIncomingContext(t.Context(), tt.contextMetadata)
			if got := HTTPHeader(ctx, tt.header); got != tt.want {
				t.Errorf("HttpHeader() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestHeaderMatcher_DropsClientChosenMetadataKeys(t *testing.T) {
	matcher := HeaderMatcher([]string{
		"X-Tenant",
		" x-padded ",
		"Grpc-Metadata-X-Request-Id",
		// Reserved keys are ignored even when listed.
		"Grpc-Metadata-Pf-Http-Method",
		"Grpc-Metadata-Authorization",
		"Grpc-Metadata-",
		"",
	})

	forwarded := map[string]string{
		"X-Tenant":                   "pf-header-X-Tenant",
		"x-tenant":                   "pf-header-X-Tenant",
		"X-Padded":                   "pf-header-X-Padded",
		"Grpc-Metadata-X-Request-Id": "x-request-id",
		"grpc-metadata-x-request-id": "x-request-id",
		"GRPC-METADATA-X-REQUEST-ID": "x-request-id",
		"Cookie":                     "grpcgateway-Cookie",
		"Authorization":              "grpcgateway-Authorization",
		"Origin":                     "grpcgateway-Origin",
		"If-None-Match":              "grpcgateway-If-None-Match",
	}
	for in, want := range forwarded {
		got, ok := matcher(in)
		if !ok || got != want {
			t.Errorf("matcher(%q) = %q, %v; want %q, true", in, got, ok, want)
		}
	}

	dropped := []string{
		"",
		"X-Other",
		"Pf-Http-Method",
		"Pf-Header-X-Tenant",
		"Grpc-Metadata-",
		"Grpc-Metadata-Pf-Http-Method",
		"grpc-metadata-pf-http-method",
		"GRPC-METADATA-PF-HTTP-METHOD",
		"Grpc-Metadata-Pf-Header-X-Tenant",
		"Grpc-Metadata-Pf-Header-X-Csrf-Protection",
		"Grpc-Metadata-Grpcgateway-Cookie",
		"Grpc-Metadata-Grpcgateway-Authorization",
		"Grpc-Metadata-Authorization",
		"Grpc-Metadata-Csrf-Token",
		"Grpc-Metadata-X-Tenant",
		"Grpc-Metadata-X-Forwarded-For",
		"Grpc-Metadata-X-Request-Id-Bin",
		"Grpc-Metadata-Grpc-Metadata-X-Request-Id",
	}
	for _, in := range dropped {
		if got, ok := matcher(in); ok {
			t.Errorf("matcher(%q) = %q, true; want dropped", in, got)
		}
	}
}

func TestIsReservedMetadataKey(t *testing.T) {
	reserved := []string{
		"", " ", "pf-http-method", "PF-HTTP-METHOD", "Pf-Header-X", "pf-", "pf-anything",
		"grpcgateway-cookie", "Grpcgateway-Authorization", "grpc-timeout", "grpc-metadata-x",
		"authorization", "Authorization", "cookie", "csrf-token", "x-forwarded-for",
		"x-forwarded-host", "x-forwarded-proto", "X-Forwarded-Proto", " forwarded ", "Forwarded",
		"x-real-ip", "X-Real-IP\t", "content-type", "user-agent", "host", "te", "connection",
		"prefab-gateway-tls", "Prefab-Gateway-Tls",
	}
	for _, k := range reserved {
		if !IsReservedMetadataKey(k) {
			t.Errorf("IsReservedMetadataKey(%q) = false, want true", k)
		}
	}
	for _, k := range []string{"x-request-id", "traceparent", "pfx", "x-pf-thing", "tenant"} {
		if IsReservedMetadataKey(k) {
			t.Errorf("IsReservedMetadataKey(%q) = true, want false", k)
		}
	}
}

func TestValidateIncomingHeaders(t *testing.T) {
	if err := ValidateIncomingHeaders([]string{"X-Tenant", "x-csrf-protection", "Grpc-Metadata-X-Request-Id", "", "Authorization"}); err != nil {
		t.Errorf("unexpected error: %v", err)
	}
	for _, h := range []string{
		"Grpc-Metadata-Pf-Http-Method",
		"grpc-metadata-pf-header-x-csrf-protection",
		" Grpc-Metadata-Grpcgateway-Cookie ",
		"Grpc-Metadata-X-Forwarded-Proto",
		"grpc-metadata-forwarded",
		"GRPC-METADATA-X-REAL-IP ",
		"grpc-metadata- pf-http-method",
		"Grpc-Metadata-Pf-Http-Method ",
		"GRPC-METADATA-AUTHORIZATION",
		"Grpc-Metadata-",
	} {
		if err := ValidateIncomingHeaders([]string{"X-Ok", h}); err == nil {
			t.Errorf("ValidateIncomingHeaders(%q) = nil, want error", h)
		}
	}
}

func TestHTTPMethods(t *testing.T) {
	ctx := metadata.NewIncomingContext(t.Context(), metadata.Pairs("pf-http-method", "GET", "pf-http-method", "POST"))
	if got := HTTPMethods(ctx); len(got) != 2 {
		t.Errorf("HTTPMethods = %v, want two values", got)
	}
	if got := HTTPMethod(ctx); got != "" {
		t.Errorf("HTTPMethod = %q, want empty for ambiguous metadata", got)
	}
	if got := HTTPMethods(t.Context()); len(got) != 0 {
		t.Errorf("HTTPMethods = %v, want none", got)
	}
}

func TestHTTPHeaderValues(t *testing.T) {
	ctx := metadata.NewIncomingContext(t.Context(), metadata.Pairs(
		"pf-header-x-tenant", "a", "pf-header-x-tenant", "b", "grpcgateway-origin", "https://x.example"))
	if got := HTTPHeaderValues(ctx, "X-Tenant"); len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Errorf("HTTPHeaderValues = %v", got)
	}
	if got := HTTPHeaderValues(ctx, "Origin"); len(got) != 0 {
		t.Errorf("HTTPHeaderValues must not read permanent headers, got %v", got)
	}
}
