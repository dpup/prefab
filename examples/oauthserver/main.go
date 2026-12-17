// Package main demonstrates the OAuth plugin with a complete example server.
//
// This example shows:
// - Setting up an OAuth authorization server
// - Registering OAuth clients
// - The built-in consent page shown before a code is issued
// - Protecting endpoints with OAuth scopes
// - Using the authorization code flow
//
// To test:
// 1. Run: go run ./examples/oauthserver
// 2. Visit: http://localhost:8000
// 3. Click "Start OAuth Flow" to test the authorization code flow
// 4. Or use curl to test the client credentials flow:
//
//	curl -X POST http://localhost:8000/oauth/token \
//	  -d "grant_type=client_credentials" \
//	  -d "client_id=demo-client" \
//	  -d "client_secret=demo-secret" \
//	  -d "scope=read"
package main

import (
	"encoding/json"
	"fmt"
	"html"
	"log"
	"net/http"
	"time"

	"github.com/dpup/prefab"
	"github.com/dpup/prefab/plugins/auth"
	"github.com/dpup/prefab/plugins/auth/fakeauth"
	"github.com/dpup/prefab/plugins/oauth"
)

func main() {
	// Create OAuth plugin with demo clients. Neither client is marked Trusted,
	// so the plugin shows its consent page before issuing a code. Use
	// WithConsentPage to render your own page, or set Trusted on first-party
	// clients to skip the prompt.
	//
	// A client is granted only the scopes it lists in Scopes; a client that
	// lists none is granted none. WithDefinedScopes names every scope this
	// server issues, so a misspelt scope in a client fails at startup.
	oauthPlugin := oauth.NewBuilder().
		WithDefinedScopes("read", "write", "admin").
		// A confidential client for server-to-server communication
		WithClient(oauth.Client{
			ID:           "demo-client",
			Secret:       "demo-secret",
			Name:         "Demo Client",
			RedirectURIs: []string{"http://localhost:8000/callback"},
			Scopes:       []string{"read", "write", "admin"},
			Public:       false,
		}).
		// A public client for SPAs or mobile apps
		WithClient(oauth.Client{
			ID:           "public-client",
			Name:         "Public Client",
			RedirectURIs: []string{"http://localhost:3000/callback", "http://127.0.0.1:3000/callback"},
			Scopes:       []string{"read", "write"},
			Public:       true,
		}).
		WithAccessTokenExpiry(time.Hour).
		WithRefreshTokenExpiry(7 * 24 * time.Hour).
		WithIssuer("http://localhost:8000").
		Build()

	server := prefab.New(
		// Example only: sign with random keys that last as long as this process.
		// A real server sets auth.signingKey (PF__AUTH__SIGNING_KEY) and the
		// other signing keys instead, and refuses to start without them.
		prefab.WithEphemeralSigningKeys(),
		prefab.WithPlugin(auth.Plugin()),
		prefab.WithPlugin(fakeauth.Plugin()),
		prefab.WithPlugin(oauthPlugin),
		prefab.WithHTTPHandler("/", homeHandler()),
		prefab.WithHTTPHandler("/callback", callbackHandler()),
		prefab.WithHTTPHandler("/api/public", publicHandler()),
		prefab.WithHTTPHandler("/api/protected", protectedHandler()),
		prefab.WithHTTPHandler("/api/admin", adminHandler()),
		prefab.WithHTTPHandler("/api/machine", machineHandler()),
		prefab.WithHTTPHandler("/api/userinfo", userinfoHandler()),
	)

	log.Println("Starting OAuth example server on http://localhost:8000")
	log.Println("Visit http://localhost:8000 to test the OAuth flow")

	if err := server.Start(); err != nil {
		log.Fatalf("Server error: %v", err)
	}
}

// homeHandler serves a simple HTML page for testing OAuth flows.
func homeHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}

		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(homePageHTML))
	})
}

const homePageHTML = `<!DOCTYPE html>
<html>
<head>
    <title>OAuth Example Server</title>
    <style>
        body { font-family: system-ui, sans-serif; max-width: 800px; margin: 50px auto; padding: 20px; }
        h1 { color: #333; }
        .section { margin: 20px 0; padding: 20px; border: 1px solid #ddd; border-radius: 8px; }
        .btn { display: inline-block; padding: 10px 20px; background: #007bff; color: white; text-decoration: none; border-radius: 4px; margin: 5px; }
        .btn:hover { background: #0056b3; }
        .btn-secondary { background: #6c757d; }
        .btn-secondary:hover { background: #545b62; }
        pre { background: #f5f5f5; padding: 10px; overflow-x: auto; border-radius: 4px; }
        code { font-family: monospace; }
    </style>
</head>
<body>
    <h1>OAuth2 Example Server</h1>

    <div class="section">
        <h2>Step 1: Sign in as a demo user</h2>
        <p>The authorization code flow requires an authenticated session. This demo uses
        the <code>fakeauth</code> plugin which mints a session cookie for a canned identity.
        In a real deployment you'd use Google, magic link, password, etc.</p>
        <button class="btn" onclick="fakeLogin()">Log in as demo user</button>
        <pre id="login-result"></pre>
    </div>

    <div class="section">
        <h2>Step 2: Start the authorization code flow</h2>
        <p>This initiates an authorization request. The server will show you a consent page before issuing a code:</p>
        <a class="btn" href="/oauth/authorize?client_id=demo-client&response_type=code&redirect_uri=http://localhost:8000/callback&scope=read%20write&state=test123">
            Start OAuth Flow
        </a>
        <p><small>Requests read + write scopes on behalf of demo-client.</small></p>
    </div>

    <div class="section">
        <h2>Alternative: Client Credentials Flow</h2>
        <p>For server-to-server auth. No user involved, so no consent step:</p>
        <button class="btn" onclick="testClientCredentials()">Get Token</button>
        <pre id="token-result"></pre>
    </div>

    <div class="section">
        <h2>Test Protected Endpoints</h2>
        <p>Paste an access token to test the protected endpoints:</p>
        <input type="text" id="access-token" placeholder="Access Token" style="width: 100%; padding: 8px; margin: 10px 0;">
        <br>
        <button class="btn btn-secondary" onclick="testEndpoint('/api/public')">Public API</button>
        <button class="btn btn-secondary" onclick="testEndpoint('/api/protected')">Protected API</button>
        <button class="btn btn-secondary" onclick="testEndpoint('/api/admin')">Admin API</button>
        <button class="btn btn-secondary" onclick="testEndpoint('/api/userinfo')">User Info</button>
        <pre id="api-result"></pre>
    </div>

    <div class="section">
        <h2>OAuth Metadata</h2>
        <a class="btn btn-secondary" href="/.well-known/oauth-authorization-server" target="_blank">
            View Metadata
        </a>
    </div>

    <script>
        async function fakeLogin() {
            const result = document.getElementById('login-result');
            result.textContent = 'Logging in...';
            try {
                const response = await fetch('/api/auth/login', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                        'x-csrf-protection': '1',
                    },
                    body: JSON.stringify({ provider: 'fakeauth' }),
                });
                const data = await response.json();
                result.textContent = JSON.stringify(data, null, 2);
            } catch (err) {
                result.textContent = 'Error: ' + err.message;
            }
        }

        async function testClientCredentials() {
            const result = document.getElementById('token-result');
            result.textContent = 'Loading...';

            try {
                const response = await fetch('/oauth/token', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/x-www-form-urlencoded',
                    },
                    body: new URLSearchParams({
                        grant_type: 'client_credentials',
                        client_id: 'demo-client',
                        client_secret: 'demo-secret',
                        scope: 'read write'
                    })
                });

                const data = await response.json();
                result.textContent = JSON.stringify(data, null, 2);

                if (data.access_token) {
                    document.getElementById('access-token').value = data.access_token;
                }
            } catch (err) {
                result.textContent = 'Error: ' + err.message;
            }
        }

        async function testEndpoint(endpoint) {
            const result = document.getElementById('api-result');
            const token = document.getElementById('access-token').value;

            result.textContent = 'Loading...';

            try {
                const headers = {};
                if (token) {
                    headers['Authorization'] = 'Bearer ' + token;
                }

                const response = await fetch(endpoint, { headers });
                const data = await response.json();
                result.textContent = JSON.stringify(data, null, 2);
            } catch (err) {
                result.textContent = 'Error: ' + err.message;
            }
        }
    </script>
</body>
</html>`

// callbackHandler handles the OAuth redirect callback.
func callbackHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		code := html.EscapeString(r.URL.Query().Get("code"))
		state := html.EscapeString(r.URL.Query().Get("state"))
		errorCode := html.EscapeString(r.URL.Query().Get("error"))
		errorDesc := html.EscapeString(r.URL.Query().Get("error_description"))

		htmlContent := fmt.Sprintf(`<!DOCTYPE html>
<html>
<head>
    <title>OAuth Callback</title>
    <style>
        body { font-family: system-ui, sans-serif; max-width: 800px; margin: 50px auto; padding: 20px; }
        pre { background: #f5f5f5; padding: 10px; overflow-x: auto; border-radius: 4px; }
        .btn { display: inline-block; padding: 10px 20px; background: #007bff; color: white; text-decoration: none; border-radius: 4px; }
        .error { color: red; }
        .success { color: green; }
    </style>
</head>
<body>
    <h1>OAuth Callback</h1>

    %s

    <p><a href="/" class="btn">Back to Home</a></p>

    <script>
        async function exchangeCode() {
            const code = '%s';
            if (!code) return;

            const result = document.getElementById('exchange-result');
            result.textContent = 'Exchanging code for token...';

            try {
                const response = await fetch('/oauth/token', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/x-www-form-urlencoded',
                    },
                    body: new URLSearchParams({
                        grant_type: 'authorization_code',
                        code: code,
                        client_id: 'demo-client',
                        client_secret: 'demo-secret',
                        redirect_uri: 'http://localhost:8000/callback'
                    })
                });

                const data = await response.json();
                result.textContent = JSON.stringify(data, null, 2);
            } catch (err) {
                result.textContent = 'Error: ' + err.message;
            }
        }

        if ('%s') {
            exchangeCode();
        }
    </script>
</body>
</html>`,
			func() string {
				if errorCode != "" {
					return fmt.Sprintf(`<div class="error">
        <h2>Error</h2>
        <p><strong>Error:</strong> %s</p>
        <p><strong>Description:</strong> %s</p>
    </div>`, errorCode, errorDesc)
				}
				if code != "" {
					return fmt.Sprintf(`<div class="success">
        <h2>Authorization Successful!</h2>
        <p><strong>Code:</strong> <code>%s</code></p>
        <p><strong>State:</strong> <code>%s</code></p>

        <h3>Exchange Code for Token</h3>
        <pre id="exchange-result">Click button or wait...</pre>
    </div>`, code, state)
				}
				return `<p>No authorization code received.</p>`
			}(),
			code, code)

		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(htmlContent))
	})
}

func publicHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(w, map[string]interface{}{
			"message": "This is a public endpoint",
			"time":    time.Now().Format(time.RFC3339),
		})
	})
}

func protectedHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()

		identity, err := auth.IdentityFromContext(ctx)
		if err != nil {
			jsonError(w, http.StatusUnauthorized, "Authentication required")
			return
		}

		// Model A: scopes constrain delegated OAuth access only. A first-party
		// cookie session is not an OAuth request, so it skips this check and
		// retains full access by design. For an OAuth-only endpoint where scope
		// is the authorization boundary, use oauth.RequireScope instead (see
		// machineHandler below), which fails closed for cookie sessions.
		if oauth.IsOAuthRequest(ctx) {
			if !oauth.HasScope(ctx, "read") {
				jsonError(w, http.StatusForbidden, "Missing 'read' scope")
				return
			}
		}

		jsonResponse(w, map[string]interface{}{
			"message":   "This is a protected endpoint",
			"subject":   identity.Subject,
			"provider":  identity.Provider,
			"is_oauth":  oauth.IsOAuthRequest(ctx),
			"client_id": oauth.OAuthClientIDFromContext(ctx),
			"scopes":    oauth.OAuthScopesFromContext(ctx),
		})
	})
}

func adminHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()

		identity, err := auth.IdentityFromContext(ctx)
		if err != nil {
			jsonError(w, http.StatusUnauthorized, "Authentication required")
			return
		}

		if oauth.IsOAuthRequest(ctx) {
			if !oauth.HasScope(ctx, "admin") {
				jsonError(w, http.StatusForbidden, "Missing 'admin' scope")
				return
			}
		}

		jsonResponse(w, map[string]interface{}{
			"message":   "This is an admin endpoint",
			"subject":   identity.Subject,
			"is_oauth":  oauth.IsOAuthRequest(ctx),
			"client_id": oauth.OAuthClientIDFromContext(ctx),
			"scopes":    oauth.OAuthScopesFromContext(ctx),
		})
	})
}

// machineHandler demonstrates Model B: an OAuth-only endpoint where the scope
// is the authorization boundary. RequireScope fails closed — a first-party
// cookie session (no bearer token) is rejected with ErrOAuthRequired rather than
// silently allowed.
func machineHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()

		if err := oauth.RequireScope(ctx, "read"); err != nil {
			jsonError(w, http.StatusForbidden, err.Error())
			return
		}

		jsonResponse(w, map[string]interface{}{
			"message":   "This is an OAuth-only (machine-to-machine) endpoint",
			"client_id": oauth.OAuthClientIDFromContext(ctx),
			"scopes":    oauth.OAuthScopesFromContext(ctx),
		})
	})
}

func userinfoHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()

		identity, err := auth.IdentityFromContext(ctx)
		if err != nil {
			jsonError(w, http.StatusUnauthorized, "Authentication required")
			return
		}

		jsonResponse(w, map[string]interface{}{
			"subject":        identity.Subject,
			"email":          identity.Email,
			"email_verified": identity.EmailVerified,
			"name":           identity.Name,
			"provider":       identity.Provider,
			"session_id":     identity.SessionID,
			"auth_time":      identity.AuthTime.Format(time.RFC3339),
			"is_oauth":       oauth.IsOAuthRequest(ctx),
			"oauth_client":   oauth.OAuthClientIDFromContext(ctx),
			"oauth_scopes":   oauth.OAuthScopesFromContext(ctx),
		})
	})
}

func jsonResponse(w http.ResponseWriter, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(data)
}

func jsonError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error": message,
	})
}
