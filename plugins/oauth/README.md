# OAuth2 Plugin

The OAuth plugin turns your Prefab server into an OAuth2 authorization server. It supports standard OAuth2 flows for authorizing third-party applications to access user resources.

## Quick Start

```go
import (
    "github.com/dpup/prefab"
    "github.com/dpup/prefab/plugins/auth"
    "github.com/dpup/prefab/plugins/oauth"
)

oauthPlugin := oauth.NewBuilder().
    WithClient(oauth.Client{
        ID:           "my-app",
        Secret:       "secret-key",
        Name:         "My Application",
        RedirectURIs: []string{"https://myapp.com/callback"},
        Scopes:       []string{"read", "write"},
    }).
    Build()

server := prefab.New(
    prefab.WithPlugin(auth.Plugin()),
    prefab.WithPlugin(oauthPlugin),
)
```

The OAuth plugin requires the auth plugin to authenticate users during the authorization flow. Run the full working demo at [examples/oauthserver](../../examples/oauthserver) to see every flow end-to-end, including a consent page with CSRF-protected approval.

The snippet above is the bare minimum for local development. See the [Integration Checklist](#integration-checklist) below for what to configure before taking this to production.

## Integration Checklist

Before going to production, make sure you've done the following:

- [ ] **Set `oauth.issuer`** to your public HTTPS URL (e.g., `https://api.example.com`). Without this, metadata falls back to request-derived URLs, which can be poisoned by a spoofed `Host` header and may advertise `http://` behind a TLS-terminating proxy.
- [ ] **Register every redirect URI exactly** — no wildcards. URIs containing control characters or missing a scheme are rejected at registration (`WithClient` will panic).
- [ ] **Keep `oauth.enforcePkce` enabled** (the default). It requires public clients to use `S256` PKCE and rejects the `plain` method (which provides no protection). Only disable it if you have a specific reason and understand the authorization-code interception risk.
- [ ] **Use a persistent `TokenStore`** (see [Storage](#storage)). The default in-memory store loses all tokens on restart and doesn't scale past a single instance.
- [ ] **Decide how consent works.** The default treats any authenticated user's request as approval. If you register third-party clients, supply a `WithUserAuthorizationHandler` that interposes an explicit consent step (see [Consent](#consent)).
- [ ] **Store client secrets hashed.** Generate secrets with `oauth.GenerateClientSecret()` and persist only the stored form it returns (see [Client secrets](#client-secrets)). Confidential clients must have a non-empty secret — `WithClient` panics if `Public: false` and `Secret` is empty.
- [ ] **Require `state` on all authorization requests** from your clients as a CSRF defense (OAuth 2.0 §10.12).

## OAuth Flows

### Authorization Code Flow

Standard OAuth2 flow for web and mobile applications. Users authorize access, receive an authorization code, then exchange it for an access token.

1. Redirect user to `/oauth/authorize`:
   ```
   /oauth/authorize?client_id=my-app&response_type=code&redirect_uri=https://myapp.com/callback&scope=read&state=random
   ```

2. User authenticates and authorizes the application

3. Server redirects to callback with authorization code:
   ```
   https://myapp.com/callback?code=AUTH_CODE&state=random
   ```

4. Exchange code for access token:
   ```bash
   curl -X POST http://localhost:8000/oauth/token \
     -d "grant_type=authorization_code" \
     -d "code=AUTH_CODE" \
     -d "client_id=my-app" \
     -d "client_secret=secret-key" \
     -d "redirect_uri=https://myapp.com/callback"
   ```

Response:
```json
{
  "access_token": "ACCESS_TOKEN",
  "token_type": "Bearer",
  "expires_in": 3600,
  "refresh_token": "REFRESH_TOKEN"
}
```

### PKCE (Proof Key for Code Exchange)

Required for public clients (mobile apps, SPAs) when `oauth.enforcePkce` is enabled, which is the default. PKCE prevents authorization code interception attacks.

When enforcement is on, **only the `S256` method is accepted**. The `plain` method sets `code_challenge == code_verifier` and provides no protection against an attacker who can observe the authorization request — it's explicitly rejected. Requests without `code_challenge_method` are also rejected (the underlying library would otherwise default them to `plain`).

1. Generate code verifier and challenge:
   ```javascript
   const verifier = base64url(randomBytes(32));
   const challenge = base64url(sha256(verifier));
   ```

2. Authorization request includes challenge:
   ```
   /oauth/authorize?client_id=my-app&response_type=code&redirect_uri=...&code_challenge=CHALLENGE&code_challenge_method=S256
   ```

3. Token request includes verifier:
   ```bash
   curl -X POST http://localhost:8000/oauth/token \
     -d "grant_type=authorization_code" \
     -d "code=AUTH_CODE" \
     -d "client_id=my-app" \
     -d "code_verifier=VERIFIER"
   ```

### Client Credentials Flow

For server-to-server authentication without user involvement.

```bash
curl -X POST http://localhost:8000/oauth/token \
  -d "grant_type=client_credentials" \
  -d "client_id=my-app" \
  -d "client_secret=secret-key" \
  -d "scope=read"
```

### Refresh Tokens

Exchange a refresh token for a new access token. **The client must authenticate** — the refresh token alone is not sufficient credential. Confidential clients send `client_secret`; public clients are authenticated by `client_id` only.

```bash
curl -X POST http://localhost:8000/oauth/token \
  -d "grant_type=refresh_token" \
  -d "refresh_token=REFRESH_TOKEN" \
  -d "client_id=my-app" \
  -d "client_secret=secret-key"
```

The refreshed token's scope is capped at the original grant's scope — clients cannot escalate scope via refresh. Omitting `scope` retains the original scope; passing a subset is allowed.

Refresh tokens rotate on use (the old refresh token is invalidated and a new one is issued). A `refresh_token` in the response replaces any previous one; revoking either the access or refresh token invalidates both.

## Configuration

### Builder Options

```go
oauth.NewBuilder().
    WithClient(client).                             // Add OAuth client
    WithAccessTokenExpiry(time.Hour).               // Default: 1 hour
    WithRefreshTokenExpiry(7 * 24 * time.Hour).     // Default: 14 days
    WithAuthCodeExpiry(10 * time.Minute).           // Default: 10 minutes
    WithIssuer("https://api.example.com").          // Token issuer URL
    WithEnforcePKCE(true).                          // Require PKCE for public clients
    WithClientStore(customStore).                   // Custom client storage
    WithTokenStore(customStore).                    // Custom token storage
    WithLegacyRawTokenLookup(false).                // Migration aid, see "Tokens at rest"
    WithUserAuthorizationHandler(consentHandler).   // Custom consent/approval logic
    Build()
```

### Config Keys

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `oauth.enforcePkce` | bool | `true` | Require PKCE (`S256`) for public clients |
| `oauth.issuer` | string | `address` config | Token issuer URL |
| `oauth.legacyRawTokenLookup` | bool | `false` | Migration aid: also look up codes and tokens by raw value, for token stores written before v0.7.0. See [Tokens at rest](#tokens-at-rest) |

## Client Types

`WithClient` validates each registered client and **panics at startup** if the configuration is invalid. This surfaces bootstrap mistakes immediately rather than at the first request. The validation rules are:

- `ID` must be non-empty.
- Confidential clients (`Public: false`) must have a non-empty `Secret`.
- Public clients (`Public: true`) must not have a `Secret`.
- Each `RedirectURIs` entry must be an absolute URL with a scheme and must not contain control characters (`\r`, `\n`, `\t`, `\0`). Newline-containing URIs are rejected specifically to prevent smuggling extra callbacks past the allow-list.

### Confidential Clients

Server-side applications that can securely store a client secret.

```go
oauth.Client{
    ID:           "server-app",
    Secret:       "secret-key",
    RedirectURIs: []string{"https://app.com/callback"},
    Scopes:       []string{"read", "write"},
    Public:       false,
}
```

### Client secrets

`Client.Secret` holds either the secret itself or a hash of it. Store the hash: a copy of the client table (a backup, a replica, an injection bug elsewhere) then no longer contains working credentials.

```go
secret, stored, err := oauth.GenerateClientSecret()
if err != nil {
    return err
}
// Show `secret` to the client's owner once. Persist only `stored`.
err = oauthPlugin.AddClient(oauth.Client{
    ID:           "partner-app",
    Secret:       stored, // "sha256:" + base64url(SHA-256(secret))
    RedirectURIs: []string{"https://partner.example.com/callback"},
})
```

- `GenerateClientSecret` returns a 256-bit random secret and its stored form. `HashClientSecret(secret)` produces the stored form for a secret you already have.
- The plugin recognises the `sha256:` prefix when it verifies a client: it hashes the presented secret and compares in constant time. Presenting the stored value itself does not authenticate.
- The prefix `sha256:` is reserved: a `Secret` that begins with it is never treated as a plaintext secret.
  - `sha256:` followed by anything other than a well-formed digest (43 base64url characters) is rejected by `Client.Validate`. `WithClient` panics at startup and the built-in `ClientStore` refuses the client. If a custom `ClientStore` returns such a value, the client never authenticates.
  - `sha256:` followed by 43 base64url characters is taken to be a digest. A plaintext secret of exactly that shape cannot be told apart from one, so it is not reported: the client simply stops authenticating (`invalid_client`). Issue that client a new secret, or store `"sha256:" + oauth.TokenDigest(secret)` to keep the old one (`HashClientSecret` returns such a value unchanged).
- A `Secret` without the prefix is compared as the secret itself, so existing `ClientStore` rows keep working. To migrate them, rewrite each row's secret as `oauth.HashClientSecret(row.Secret)`; clients keep using the same secret.
- Clients declared with `WithClient` are hashed automatically before they are written to the `ClientStore`, so a persistent store never receives their plaintext secret. `GetClient` returns the stored form for them.
- The hash is a single unsalted SHA-256. That is sound for generated secrets, which cannot be guessed, and weak for short or human-chosen ones, which can. Always generate client secrets.

### Public Clients

Browser-based or mobile applications that cannot securely store secrets. Use PKCE for security.

```go
oauth.Client{
    ID:           "mobile-app",
    Secret:       "",  // No secret for public clients
    RedirectURIs: []string{"myapp://callback"},
    Scopes:       []string{"read"},
    Public:       true,
}
```

Public clients:
- Cannot authenticate with a client secret
- Should use PKCE when `oauth.enforcePkce` is enabled
- Tokens are still secure when PKCE is used correctly

## Consent

The `/oauth/authorize` endpoint does not render a consent UI. By default, any authenticated user's request is treated as an approval — safe only when all registered clients are first-party (you trust every client equally, e.g., your own apps and internal services).

For multi-tenant or third-party setups, supply a custom `UserAuthorizationHandler` that enforces an explicit consent step. The handler can redirect the browser to your consent page, verify a signed approval token on return, and then resolve the user's subject:

```go
oauth.NewBuilder().
    WithUserAuthorizationHandler(func(w http.ResponseWriter, r *http.Request) (string, error) {
        identity, err := auth.IdentityFromContext(r.Context())
        if err != nil {
            return "", err
        }

        // Check for a valid consent token (double-submit cookie pattern).
        submitted := r.FormValue("consent")
        cookie, cookieErr := r.Cookie("oauth-consent-csrf")
        if submitted != "" && cookieErr == nil && submitted == cookie.Value {
            if err := prefab.VerifyCSRFToken(submitted, signingKey); err == nil {
                return identity.Subject, nil
            }
        }

        // No valid approval — redirect to the consent page with the
        // original authorize params preserved.
        http.Redirect(w, r, "/consent?"+r.URL.RawQuery, http.StatusFound)
        return "", nil
    }).
    Build()
```

The consent page mints a CSRF token via `prefab.GenerateCSRFToken`, sets it as a cookie, and embeds it as a hidden form field. On approval, the form POSTs back to a handler that replays the authorize request with the consent token attached. See [examples/oauthserver](../../examples/oauthserver) for a full working implementation.

## Authentication and Scope-Based Authorization

### How the server picks an identity

When a request arrives, the auth plugin walks a chain of identity extractors and uses the first one that produces an identity:

1. **`Authorization: Bearer <opaque-token>`** — resolved by the OAuth plugin. If the token is valid, the request is authenticated as the OAuth subject and the scopes are exposed via `oauth.HasScope`, `oauth.OAuthScopesFromContext`, etc. **If the bearer is unknown or expired, the request is rejected with 401 — the server does not fall back to cookie authentication.** This prevents a revoked OAuth token from silently being treated as unauthenticated.
2. **`Authorization: Bearer <jwt>`** — resolved by the auth plugin's JWT header extractor.
3. **`Cookie: __Host-pf-id=<jwt>`** (`pf-id` on http://localhost) — resolved by the auth plugin's cookie extractor.

Net: a request with both a cookie and a Bearer is authenticated by the Bearer. Only requests with no Bearer fall back to the cookie.

### Checking scopes

There are two distinct authorization models, and they need different guards.
Choosing the wrong one is the most common footgun, because scopes are only ever
present on OAuth-bearer requests — a first-party session cookie carries none.

**Model A — scopes constrain delegated (third-party) access.** A user
authenticated directly via their session cookie is exercising their own full
authority and is not limited by scopes; scopes only restrict what a delegated
OAuth client may do on their behalf. Guard with `IsOAuthRequest` + `HasScope`:

```go
func protectedHandler(w http.ResponseWriter, r *http.Request) {
    ctx := r.Context()

    // Verify the request is authenticated (bearer or cookie).
    identity, err := auth.IdentityFromContext(ctx)
    if err != nil {
        http.Error(w, "Unauthorized", http.StatusUnauthorized)
        return
    }

    // If (and only if) the request is using OAuth, enforce the required scope.
    // Cookie sessions intentionally retain full access here.
    if oauth.IsOAuthRequest(ctx) {
        if !oauth.HasScope(ctx, "read") {
            http.Error(w, "Missing 'read' scope", http.StatusForbidden)
            return
        }
    }

    // Handle request using identity.Subject.
}
```

**Model B — the endpoint is OAuth-only and scope is the authorization
boundary** (e.g. a machine-to-machine API). Here the `if oauth.IsOAuthRequest`
guard above would **fail open** for any logged-in cookie user. Use the
fail-closed `RequireScope`, which rejects both non-OAuth requests and OAuth
requests missing the scope:

```go
func machineHandler(w http.ResponseWriter, r *http.Request) {
    if err := oauth.RequireScope(r.Context(), "read"); err != nil {
        // ErrOAuthRequired (cookie/no bearer) or ErrMissingScope.
        http.Error(w, err.Error(), http.StatusForbidden)
        return
    }
    // ...
}
```

Related fail-closed guards: `oauth.RequireOAuth(ctx)` (bearer required, any
scope) and `oauth.RequireAnyScope(ctx, "read", "write")`.

Scope helper functions:

```go
oauth.HasScope(ctx, "read")              // Check single scope
oauth.HasAnyScope(ctx, "read", "write")  // Check any of multiple scopes
oauth.HasAllScopes(ctx, "read", "write") // Check all scopes present
oauth.IsOAuthRequest(ctx)                // Check if OAuth token was used
```

Scopes are space-separated strings, per RFC 6749 §3.3.

## Token Management

### Token Revocation (RFC 7009)

Revoke an access or refresh token:

```bash
curl -X POST http://localhost:8000/oauth/revoke \
  -u "client_id:client_secret" \
  -d "token=ACCESS_TOKEN" \
  -d "token_type_hint=access_token"
```

Clients can only revoke their own tokens. The endpoint returns 200 OK even if the token doesn't exist (per RFC 7009).

### Token Introspection (RFC 7662)

Check token status and metadata:

```bash
curl -X POST http://localhost:8000/oauth/introspect \
  -u "client_id:client_secret" \
  -d "token=ACCESS_TOKEN"
```

Response for active token:
```json
{
  "active": true,
  "client_id": "my-app",
  "scope": "read write",
  "sub": "user123",
  "exp": 1234567890,
  "iat": 1234564290,
  "token_type": "Bearer",
  "iss": "https://api.example.com"
}
```

Response for inactive token:
```json
{
  "active": false
}
```

Clients can only introspect their own tokens.

## OAuth Server Metadata

The plugin exposes OAuth server metadata at `/.well-known/oauth-authorization-server` per RFC 8414:

```bash
curl http://localhost:8000/.well-known/oauth-authorization-server
```

Response includes:
- Endpoint URLs (authorization, token, revocation, introspection)
- Supported grant types and response types
- Supported authentication methods
- Supported PKCE methods

## Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/oauth/authorize` | GET | Authorization endpoint (user approval) |
| `/oauth/token` | POST | Token endpoint (exchange codes, refresh tokens) |
| `/oauth/revoke` | POST | Revoke access or refresh tokens |
| `/oauth/introspect` | POST | Check token status and metadata |
| `/.well-known/oauth-authorization-server` | GET | OAuth server metadata |

## Error Responses

OAuth errors are returned as JSON following RFC 6749 §5.2:

```json
{
  "error": "invalid_client",
  "error_description": "Client authentication failed"
}
```

| Error code | When |
|------------|------|
| `invalid_request` | Malformed request, missing required parameter, unsupported grant type |
| `invalid_client` | Unknown client, wrong secret, public client misconfigured with a secret |
| `invalid_grant` | Bad/expired authorization code, invalid refresh token, PKCE verifier mismatch |
| `invalid_scope` | Requested scope not permitted for the client; refresh tried to escalate scope |
| `access_denied` | User denied consent, or redirect URI not in the client's allow list |
| `unauthorized_client` | Client not allowed to use this grant type |

For the authorization endpoint, errors are delivered as a redirect to the client's `redirect_uri` with `error=` and `state=` query parameters (when the redirect URI is valid; otherwise the response is a plain 400).

## Storage

### In-Memory Storage (Default — dev only)

Clients and tokens are stored in memory. This is the default if you don't supply a `ClientStore` or `TokenStore`. Suitable for development, tests, and single-instance deployments where token persistence isn't required.

```go
oauthPlugin := oauth.NewBuilder().
    WithClient(client).
    Build()
```

Caveats — none of these are appropriate for production:

- All tokens are lost on restart. Any user holding an access token at restart time must reauthorize.
- No horizontal scaling: each server instance has its own independent token store, so clients may authenticate on one instance and get rejected on another.
- Expired entries are swept on each `Create` to bound memory use, but there is no persistent rate limiting, audit trail, or replication.

### Persistent Storage

Implement `ClientStore` and `TokenStore` interfaces to persist clients and tokens:

```go
type ClientStore interface {
    GetClient(ctx context.Context, clientID string) (*Client, error)
    CreateClient(ctx context.Context, client *Client) error
    UpdateClient(ctx context.Context, client *Client) error
    DeleteClient(ctx context.Context, clientID string) error
    ListClientsByUser(ctx context.Context, userID string) ([]*Client, error)
}

type TokenStore interface {
    Create(ctx context.Context, info TokenInfo) error
    GetByCode(ctx context.Context, code string) (TokenInfo, error)
    GetByAccess(ctx context.Context, access string) (TokenInfo, error)
    GetByRefresh(ctx context.Context, refresh string) (TokenInfo, error)
    RemoveByCode(ctx context.Context, code string) error
    RemoveByAccess(ctx context.Context, access string) error
    RemoveByRefresh(ctx context.Context, refresh string) error
}
```

#### Tokens at rest

A `TokenStore` never receives an authorization code, access token or refresh token. The plugin replaces each one with `oauth.TokenDigest(value)`, the unpadded base64url SHA-256 digest (43 characters), before it calls the store: in the `Code`, `Access` and `Refresh` fields of the `TokenInfo` passed to `Create`, and in the key passed to every `GetBy…` and `RemoveBy…` method. A read of the token table therefore yields digests, which cannot be presented as tokens. This applies to every store, including the built-in in-memory one.

A plain SHA-256 is the right function here. Codes and tokens are random values with 122 bits of entropy generated by the server, so there is nothing to brute-force and a salt or slow hash would add cost without adding protection, while a deterministic digest can be indexed for lookup.

What a `TokenStore` implementation has to do:

- Store the `Code`, `Access` and `Refresh` values it is given and match lookups against them exactly (case-sensitive, no prefix matching). Do not hash them again.
- Return records with those three fields exactly as stored, and return an error when nothing matches.
- Size the columns for 43 characters. Columns that held the earlier 48-character tokens are already large enough.

Nothing else changes: the interface, the other `TokenInfo` fields and the call sequence are the same as before v0.7.0. If your own code queries the store with a token a caller presented, pass `oauth.TokenDigest(token)`.

The identity `SessionID` of an OAuth-authenticated request is derived from the access token's digest (`oauth.SessionIDForTokenDigest`). It is stable for the life of the access token and changes when the token is refreshed.

#### Ending a token or a grant

- **`/oauth/revoke` is the way to end a grant.** The client presents its access or refresh token; both records are removed, so neither token works again. See [Token Revocation](#token-revocation-rfc-7009).
- **Server side**, remove the grant's records through `GetTokenStore()` (they are keyed by digest), or block the access token's session through the auth plugin's blocklist:

  ```go
  info, err := oauthPlugin.GetTokenStore().GetByAccess(ctx, oauth.TokenDigest(token))
  // ...
  err = auth.MaybeBlock(ctx, oauth.SessionIDForTokenDigest(info.Access))
  ```

  A blocked access token fails with `auth.ErrRevoked` and contributes no scopes. The refresh token issued with it is refused with `invalid_grant` and the grant's records are removed the next time it is presented. If the blocklist cannot be read, both the access token and the refresh are refused (the refresh with `503 temporarily_unavailable`) and nothing is removed. A block applies to one access token: it must be placed on the grant's current access token, not on one that has already been rotated away by a refresh. This needs a blocklist to be configured (`auth.WithBlocklist`, or a registered storage plugin); without one `auth.MaybeBlock` does nothing.
- **`Logout` does not end OAuth tokens.** The auth plugin's logout endpoint acts on the identity cookie only. Called with an OAuth bearer token it blocks nothing, and signing a user out of the browser leaves the tokens their clients hold valid until they expire or are revoked.

#### Upgrading a store that holds raw tokens

Stores written by v0.6.x and earlier are keyed by the raw token. After upgrading, those rows no longer match, so every outstanding code, access token and refresh token stops working unless you choose one of the following:

1. **Let them lapse (default).** Do nothing. Clients holding an old access token get `401` and those holding an old refresh token get `invalid_grant`; users authorize again. Old rows can be deleted once they have expired: access tokens after 1 hour, refresh tokens after 14 days, codes after 10 minutes (the defaults; see `WithAccessTokenExpiry`, `WithRefreshTokenExpiry`, `WithAuthCodeExpiry`).
2. **Re-hash once.** Before starting the new version, rewrite the three columns in place: `code = TokenDigest(code)`, `access = TokenDigest(access)`, `refresh = TokenDigest(refresh)` for every non-empty value. In PostgreSQL, for example: `rtrim(translate(encode(sha256(convert_to(access, 'UTF8')), 'base64'), '+/', '-_'), '=')`. No token is invalidated. Run it exactly once: hashing a row twice makes it unreachable.
3. **Fall back for a while.** Set `oauth.legacyRawTokenLookup: true` (or `WithLegacyRawTokenLookup(true)`). A lookup that finds nothing under the digest is retried with the raw value, and each hit logs a warning naming the client. Refreshing a legacy token writes its replacement hashed and removes the legacy row, so the store drains as clients refresh. Switch the option off after one refresh-token lifetime (14 days by default) and delete what remains. Digest-shaped values are never used for the raw lookup, so a digest read from the store cannot be presented as a token.

   What the fallback costs while it is on: the remaining legacy rows are still usable bearer tokens to anyone who can read the store, and the store is sent the raw value of any presented code or token whose digest matches no record of any kind. That covers every pre-upgrade token (which the store already holds raw), and values nothing knows: garbage, and tokens issued by this version whose records are gone because they expired and were deleted, were rotated, or were revoked. A token issued by this version that still has a record is never sent to the store raw, whether it is used, presented as the wrong kind of token, rotated or revoked.

   What the fallback requires of a custom `TokenStore`: its `GetBy…` methods must report "no such record" with an error that satisfies `errors.Is(err, oauth.ErrInvalidGrant)`, as the built-in store does. The raw lookup happens only after the digest lookups for all three kinds missed that way. Any other error (a timeout, a dropped connection, a driver's own "no rows" error) is treated as the store being unavailable: the raw value is not sent, the request fails (`503 temporarily_unavailable` on a refresh, `Unavailable` for a bearer token) and a warning is logged. A store that reports misses with its own error therefore never reaches its legacy rows; wrap or replace that error with `oauth.ErrInvalidGrant`.

Configure with custom stores:

```go
oauthPlugin := oauth.NewBuilder().
    WithClientStore(myClientStore).
    WithTokenStore(myTokenStore).
    Build()
```

## Dynamic Client Management

Add clients at runtime:

```go
// Get OAuth plugin from registry
oauthPlugin := registry.Get(oauth.PluginName).(*oauth.OAuthPlugin)

// Add client dynamically
if err := oauthPlugin.AddClient(oauth.Client{
    ID:           "new-client",
    Secret:       "new-secret",
    RedirectURIs: []string{"https://new.com/callback"},
    Scopes:       []string{"read"},
    CreatedBy:    "user123",
}); err != nil {
    return err
}
```

Or use the client store directly:

```go
store := oauthPlugin.GetClientStore()
store.CreateClient(ctx, &oauth.Client{...})
```

## Example

See [examples/oauthserver](../../examples/oauthserver) for a complete working example with:
- Authorization code flow
- Client credentials flow
- Scope-based endpoint protection
- Interactive web interface for testing

Run the example:
```bash
go run ./examples/oauthserver
```

Then visit http://localhost:8000 to test the OAuth flows.

## Security Considerations

- **Client secrets**: Generate them with `GenerateClientSecret`, persist only the hashed form, and never commit them to version control. Confidential clients must set a non-empty secret; public clients must not.
- **Tokens at rest**: Token stores hold SHA-256 digests of codes and tokens, never the values themselves. Leave `oauth.legacyRawTokenLookup` off outside a migration window.
- **PKCE**: Enable `oauth.enforcePkce` for public clients. Only the S256 method is accepted when enforcement is on.
- **Redirect URIs**: Whitelist exact URIs, never use wildcards. Control characters and relative URLs are rejected at registration.
- **HTTPS**: Use HTTPS in production for all OAuth endpoints. Set `oauth.issuer` explicitly to a stable https URL so metadata doesn't depend on request headers.
- **Scopes**: Grant minimum necessary scopes for each client. Scope allowlists are enforced on all grant types; refresh tokens cannot escalate scope beyond the original grant.
- **Consent**: The plugin does not render a consent UI. When integrating the `/oauth/authorize` endpoint with third-party clients, interpose your own approval step so an authenticated user's session cannot be used to issue tokens to an attacker-registered client without explicit approval.
- **Token expiry**: Use short-lived access tokens and longer refresh tokens. Revoking either side of a grant invalidates both.
