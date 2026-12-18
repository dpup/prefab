package auth

import (
	"context"
	"testing"
	"time"

	"github.com/dpup/prefab"
	"github.com/dpup/prefab/logging"
	"github.com/dpup/prefab/serverutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func TestValidateRedirectURI(t *testing.T) {
	const address = "https://api.example.com"
	allowlist := []string{"https://app.example.com", "http://localhost:3000"}

	allowed := []string{
		"",
		"/",
		"/dashboard",
		"/dashboard?tab=1&x=y",
		"/dashboard#section",
		"/a/b/../c",
		"/path?next=https://evil.example/", // an absolute URL inside the query is just data
		"https://api.example.com",
		"https://api.example.com/welcome?x=1",
		"HTTPS://API.EXAMPLE.COM/welcome",
		"https://app.example.com/after-login",
		"http://localhost:3000/after-login",
		"https://api.example.com:443/welcome", // default port is the same origin
		"https://app.example.com:443/",
	}
	for _, uri := range allowed {
		t.Run("allow "+uri, func(t *testing.T) {
			assert.NoError(t, ValidateRedirectURI(uri, address, allowlist))
		})
	}

	rejected := []string{
		// Other origins.
		"https://evil.example/",
		"https://evil.example",
		"http://api.example.com/",       // scheme downgrade is a different origin
		"https://api.example.com:8443/", // different port is a different origin
		"http://localhost:3001/",
		"https://app.example.com.evil.example/",
		"https://evil.example/https://app.example.com",
		// Host disguised with userinfo.
		"https://app.example.com@evil.example/",
		"https://user:pass@app.example.com/",
		// Non-ASCII and percent-encoded hosts. Go lowercases U+0130 to "i" but
		// browsers map it to a different IDN host, so these must never match
		// the ASCII origin they resemble.
		"https://ap\u0130.example.com/",
		"https://AP\u0130.EXAMPLE.COM/",
		"https://ap%C4%B0.example.com/",
		"https://app.example.com%2eevil.example/",
		"https://app\uff0eexample\uff0ecom/",
		"https://app.example.com./",
		"http://api.example.com:443/",
		// Scheme-relative and browser-normalized variants.
		"//evil.example/",
		"///evil.example/",
		`/\evil.example/`,
		`\\evil.example/`,
		`https:\\evil.example/`,
		"/\t/evil.example/",
		"/\n/evil.example/",
		"\t//evil.example/",
		// Non-http schemes.
		"javascript:alert(1)",
		"data:text/html,<script>alert(1)</script>",
		"ftp://app.example.com/",
		"app.example.com://x",
		// Not a path and not absolute.
		"dashboard",
		"evil.example",
		"./dashboard",
		"../dashboard",
		"?token=x",
		"https:evil.example",
		"https:///evil.example",
		"http://",
		"%2f%2fevil.example",
		"/\x00",
	}
	for _, uri := range rejected {
		t.Run("reject "+uri, func(t *testing.T) {
			err := ValidateRedirectURI(uri, address, allowlist)
			require.Error(t, err)
			require.ErrorIs(t, err, ErrInvalidRedirect)
			assert.Equal(t, codes.InvalidArgument, status.Code(err))
		})
	}
}

func TestValidateRedirectURI_noAllowlist(t *testing.T) {
	const address = "http://localhost:8000"

	require.NoError(t, ValidateRedirectURI("/dashboard", address, nil))
	require.NoError(t, ValidateRedirectURI("http://localhost:8000/dashboard", address, nil))
	require.ErrorIs(t, ValidateRedirectURI("https://app.example.com/", address, nil), ErrInvalidRedirect)

	// Malformed or empty allowlist entries never widen what is accepted.
	for _, bad := range []string{"", "*", "app.example.com", "://", "https://"} {
		require.ErrorIs(t, ValidateRedirectURI("https://app.example.com/", address, []string{bad}), ErrInvalidRedirect, bad)
		require.ErrorIs(t, ValidateRedirectURI("//app.example.com/", address, []string{bad}), ErrInvalidRedirect, bad)
	}
}

// A rejected redirect must stop the login before any provider runs: the
// magic-link provider would otherwise email a token appended to the attacker's
// URL.
func TestLogin_rejectsDisallowedRedirectBeforeHandler(t *testing.T) {
	ctx := logging.With(t.Context(), logging.NewDevLogger())
	ctx = serverutil.WithAddress(ctx, "http://localhost:8000")

	for _, uri := range []string{"https://evil.example/", "//evil.example/", `/\evil.example`} {
		t.Run(uri, func(t *testing.T) {
			svc := &impl{}
			called := false
			svc.AddLoginHandler("test-provider", func(ctx context.Context, req *LoginRequest) (*LoginResponse, error) {
				called = true
				return &LoginResponse{RedirectUri: req.RedirectUri}, nil
			})

			resp, err := svc.Login(ctx, &LoginRequest{Provider: "test-provider", RedirectUri: uri})
			require.ErrorIs(t, err, ErrInvalidRedirect)
			assert.Nil(t, resp)
			assert.False(t, called, "the login handler must not run for a rejected redirect")
		})
	}
}

func TestLogin_allowsConfiguredRedirectOrigin(t *testing.T) {
	ctx := logging.With(t.Context(), logging.NewDevLogger())
	ctx = serverutil.WithAddress(ctx, "http://localhost:8000")

	svc := &impl{redirectAllowlist: []string{"https://app.example.com"}}
	svc.AddLoginHandler("test-provider", func(ctx context.Context, req *LoginRequest) (*LoginResponse, error) {
		return &LoginResponse{RedirectUri: req.RedirectUri}, nil
	})

	resp, err := svc.Login(ctx, &LoginRequest{Provider: "test-provider", RedirectUri: "https://app.example.com/welcome"})
	require.NoError(t, err)
	assert.Equal(t, "https://app.example.com/welcome", resp.RedirectUri)
}

// A disallowed logout redirect is ignored rather than rejected: the user must
// still be logged out, and is sent to the server address instead.
func TestLogout_ignoresDisallowedRedirect(t *testing.T) {
	const key = "0123456789abcdef0123456789abcdef"

	logout := func(t *testing.T, svc *impl, redirectUri string) *LogoutResponse {
		t.Helper()
		ctx := logging.With(t.Context(), logging.NewDevLogger())
		ctx = serverutil.WithAddress(ctx, "http://localhost:8000")
		ctx = injectSigningKey([]byte(key))(ctx)
		ctx = WithBlockist(ctx, NewMemoryBlocklist())
		token, err := IdentityToken(ctx, Identity{Subject: "1", Provider: "test", AuthTime: time.Now()})
		require.NoError(t, err)
		ctx = metadata.NewIncomingContext(ctx, metadata.Pairs("grpcgateway-cookie", IdentityTokenCookieName+"="+token))
		ctx = grpc.NewContextWithServerTransportStream(ctx, &fakeTransportStream{})

		resp, err := svc.Logout(ctx, &LogoutRequest{RedirectUri: redirectUri})
		require.NoError(t, err)
		return resp
	}

	t.Run("disallowed target falls back to the server address", func(t *testing.T) {
		for _, uri := range []string{"https://evil.example/", "//evil.example/", `/\evil.example`} {
			assert.Equal(t, "http://localhost:8000", logout(t, &impl{}, uri).RedirectUri, uri)
		}
	})

	t.Run("allowed targets are honored", func(t *testing.T) {
		assert.Equal(t, "/bye", logout(t, &impl{}, "/bye").RedirectUri)

		svc := &impl{redirectAllowlist: []string{"https://app.example.com"}}
		assert.Equal(t, "https://app.example.com/bye", logout(t, svc, "https://app.example.com/bye").RedirectUri)
	})
}

func TestParseRedirectOrigin(t *testing.T) {
	valid := map[string]string{
		"https://app.example.com":       "https://app.example.com",
		"https://app.example.com/":      "https://app.example.com",
		"HTTPS://App.Example.COM":       "https://app.example.com",
		"https://app.example.com:443":   "https://app.example.com",
		"http://localhost:3000":         "http://localhost:3000",
		"http://localhost:80":           "http://localhost",
		"https://xn--bcher-kva.example": "https://xn--bcher-kva.example",
	}
	for entry, want := range valid {
		got, err := ParseRedirectOrigin(entry)
		require.NoError(t, err, entry)
		assert.Equal(t, want, got, entry)
	}

	for _, entry := range []string{
		"", "*", "app.example.com", "localhost:3000", "//app.example.com",
		"ftp://app.example.com", "myapp://callback", "https://", "://",
		"https://user@app.example.com", "https://app.example.com/path",
		"https://app.example.com?x=1", "https://app.example.com#x",
		"https://b\u00fccher.example", "https://*.example.com%2f",
	} {
		_, err := ParseRedirectOrigin(entry)
		require.Error(t, err, entry)
	}
}

func TestPlugin_Init_rejectsMalformedRedirectAllowlist(t *testing.T) {
	for _, entry := range []string{"app.example.com", "*", "https://app.example.com/path", "myapp://callback"} {
		p := Plugin(WithRedirectAllowlist("https://ok.example.com", entry))
		err := p.Init(t.Context(), &prefab.Registry{})
		require.Error(t, err, entry)
		assert.Contains(t, err.Error(), "invalid redirect origin")
	}
}

func TestPlugin_redirectAllowlistReachesService(t *testing.T) {
	p := Plugin(WithRedirectAllowlist("https://app.example.com"))
	require.NoError(t, p.Init(t.Context(), &prefab.Registry{}))
	assert.Equal(t, []string{"https://app.example.com"}, p.authService.redirectAllowlist)
}

// fakeTransportStream lets handlers that set response headers run outside a
// real gRPC server.
type fakeTransportStream struct{}

func (*fakeTransportStream) Method() string               { return "/test" }
func (*fakeTransportStream) SetHeader(metadata.MD) error  { return nil }
func (*fakeTransportStream) SendHeader(metadata.MD) error { return nil }
func (*fakeTransportStream) SetTrailer(metadata.MD) error { return nil }
