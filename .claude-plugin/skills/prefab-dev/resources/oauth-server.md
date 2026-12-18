# OAuth Server

Prefab can act as an OAuth2 authorization server, allowing third-party applications to authenticate users and access protected resources with scoped permissions.

## Basic Setup

```go
import (
    "github.com/dpup/prefab"
    "github.com/dpup/prefab/plugins/auth"
    "github.com/dpup/prefab/plugins/oauth"
)

func main() {
    oauthPlugin := oauth.NewBuilder().
        WithClient(oauth.Client{
            ID:           "my-app",
            Secret:       "client-secret",
            Name:         "My Application",
            RedirectURIs: []string{"https://myapp.com/callback"},
            Scopes:       []string{"read", "write"},
        }).
        WithAccessTokenExpiry(time.Hour).
        WithRefreshTokenExpiry(14 * 24 * time.Hour).
        WithIssuer("https://auth.example.com").
        Build()

    server := prefab.New(
        prefab.WithPlugin(auth.Plugin()),
        prefab.WithPlugin(oauthPlugin),
    )

    if err := server.Start(); err != nil {
        log.Fatal(err)
    }
}
```

## OAuth Endpoints

The plugin automatically registers these endpoints:

| Endpoint | Description |
|----------|-------------|
| `/oauth/authorize` | Authorization endpoint; shows the consent page |
| `/oauth/token` | Token endpoint for exchanging codes/credentials |
| `/oauth/revoke` | Token revocation (RFC 7009) |
| `/oauth/introspect` | Token introspection (RFC 7662) |
| `/.well-known/oauth-authorization-server` | Server metadata (RFC 8414) |

## Client Configuration

### Confidential Clients (Server-side apps)

```go
oauth.Client{
    ID:           "server-app",
    Secret:       "strong-secret-here",
    Name:         "Server Application",
    RedirectURIs: []string{"https://app.example.com/callback"},
    Scopes:       []string{"read", "write", "admin"},
    Public:       false,
}
```

### Client Secrets

Store a hash of the client secret, not the secret. `Client.Secret` accepts either form; the plugin recognises the `sha256:` prefix and verifies in constant time. The prefix is reserved: a plaintext secret must not begin with `sha256:`. If it does, `Client.Validate` rejects it (`WithClient` panics at startup), unless it happens to be followed by exactly 43 base64url characters, in which case it is taken for a digest and the client silently stops authenticating.

```go
secret, stored, err := oauth.GenerateClientSecret() // 256-bit random secret
// Show `secret` to the client owner once; persist only `stored`.
client := oauth.Client{ID: "partner-app", Secret: stored}

// For a secret you already have (e.g. migrating existing rows):
stored = oauth.HashClientSecret(existingSecret)
```

Clients passed to `WithClient` are hashed automatically before they reach the `ClientStore`. The hash is unsalted SHA-256, which is only appropriate for generated, high-entropy secrets: never use human-chosen client secrets.

### Public Clients (SPAs, Mobile apps)

```go
oauth.Client{
    ID:           "spa-app",
    Secret:       "",  // No secret for public clients
    Name:         "Single Page App",
    RedirectURIs: []string{
        "http://localhost:3000/callback",
        "https://spa.example.com/callback",
    },
    Scopes:       []string{"read", "write"},
    Public:       true,
}
```

### Trusted (First-party) Clients and Consent

`/oauth/authorize` never issues a code just because the user is signed in. Unless the client has `Trusted: true`, the plugin shows a consent page and issues the code only after the user approves via a CSRF-protected POST. Consent is not remembered: it is asked on every authorization request.

```go
oauth.Client{
    ID:           "our-web-app",
    Secret:       stored,
    RedirectURIs: []string{"https://app.example.com/callback"},
    Trusted:      true, // first-party only: no consent prompt
}
```

- `Trusted` defaults to `false` (ask). Set it only for clients you operate; never from user input or for third-party/user-registered clients.
- The approval is bound to the user, the browser, and the exact `client_id`, `redirect_uri`, `scope`, `state` and PKCE challenge shown, expires after 10 minutes, and is accepted only from a POST body.
- The signing key is taken from `WithConsentSigningKey`, then `oauth.consentSigningKey`, then the server's CSRF signing key (`prefab.WithCSRFSigningKey` or `server.csrfSigningKey`), and a separate key is derived from it. One of them is required: without any, the server does not start (`Server.Start()` returns an error naming them), including for a server that only uses client credentials or `Trusted` clients. Use the same value on all instances. To rotate it, give a list (`WithConsentSigningKeys(new, old)`, or `oauth.consentSigningKeys` / `PF__OAUTH__CONSENT_SIGNING_KEYS="new,old"`; `oauth.consentSigningKey` itself is always one key): the first key signs and all verify, and a consent key derived from the CSRF key follows a CSRF key list (`prefab.WithCSRFSigningKeys`). `prefab.WithEphemeralSigningKeys()` (loopback `address` only) is the development escape hatch.
- A consent form works once: after an approval or denial is accepted, resubmitting the same form (even with its cookie) shows the page again. Used forms are remembered per process, at most 50 per user within the form lifetime; beyond that the user (only) gets `429` with `Retry-After`.
- The endpoint is for a browser session. A request with an `Authorization` header (OAuth access token, identity JWT as bearer, API key) or a delegated identity is refused with `access_denied`, on the GET and on the consent POST, for `Trusted` clients too, before any `WithUserAuthorizationHandler` runs. This is about the `Authorization` header only: the identity cookie is a bearer credential too, so a script holding a user's session cookie (or an identity JWT sent as that cookie) can obtain grants as the user's browser can. Those grants outlive the session's logout until revoked (`/oauth/revoke`, deleting the records, or blocking the session of the access token).
- `WithConsentPage(func(w, r, c oauth.ConsentRequest))` renders your own page: POST to `c.FormAction` with every `c.FormFields` entry as a hidden field plus `oauth.ConsentDecisionField` set to `oauth.ConsentApprove` or `oauth.ConsentDeny`. Use `html/template`, keep `frame-ancestors 'none'`, and never auto-submit.
- `WithUserAuthorizationHandler` only resolves who the user is (e.g. redirect to login and return `""`). It does not grant consent. It runs on the GET and on the consent POST, after the client and redirect URI are validated.

### Authorization Request Rules

- `redirect_uri` is required and must exactly equal a registered URI. Unknown clients and unregistered URIs get a `400`, never a redirect.
- Other errors are redirected to the validated URI with `error` and `state`.
- PKCE is enforced by default (`oauth.enforcePkce`): public clients must send an `S256` challenge, and `plain` is refused for every client. The value may be `true`/`false`, `1`/`0`, `t`/`f`, `yes`/`no`, `on`/`off` (any case); a missing key enforces, and anything else is a startup error naming the key (a warning only when `WithEnforcePKCE` is used, which wins).
- Codes are single use and bound to client, redirect URI and PKCE verifier. Single use holds across instances only if the `TokenStore` implements the optional `oauth.CodeConsumer` (`ConsumeCode(ctx, digest) (TokenInfo, error)`: atomic delete-and-return, `oauth.ErrInvalidGrant` when absent). A `TokenStore` must report a missing record with `oauth.ErrInvalidGrant`; any other error becomes a 500.
- Redirect URIs must be absolute, without spaces, control characters or a fragment, and not `javascript:`, `data:`, `vbscript:` or `file:`. Custom app schemes and loopback `http://` are fine. The response is appended to the registered URI; its existing query is kept as is.

### Scope Validation

Clients can only be granted scopes listed in their `Scopes` field. **If `Scopes` is empty the client is granted no scopes** (before v0.7.0 an empty list allowed every scope): a request naming a scope fails with `invalid_scope`, and a request with no scope yields a token with no scopes, which fails every `RequireScope` check.

- Always list `Scopes` on a client that needs any. `Scopes: []string{"read write"}` is rejected at registration; list each scope as its own entry.
- `AllowAnyScope: true` is the explicit opt-in to "any scope". Avoid it: the client can then obtain every scope the application checks. It cannot be combined with `Scopes`, logs a startup warning for `WithClient` clients, and is `false` for clients from a `ClientStore` that does not persist it. Never set it from user input.
- `WithDefinedScopes("read", "write", ...)` optionally declares the server's full scope set: nothing outside it is ever granted, `Build` panics if a `WithClient` client lists an undefined (e.g. misspelt) scope, and the set is published as `scopes_supported`.
- A request is granted exactly what it asks for or fails with `invalid_scope`; scopes are never silently dropped. Scopes are separated by spaces only, are case-sensitive and match exactly (no wildcards). Tabs, newlines, non-ASCII, `"` and `\` are rejected; a comma is part of a scope name, not a separator. Duplicates and extra spaces are normalised away.
- The consent page shows exactly the scopes that will be granted and the approval is bound to them.
- Refresh: the new token gets the grant's scope cut down to what the client may be granted now (and to the requested scope, if one is sent). After removing a scope from a client its refreshes succeed without that scope (downscoped, logged with `client_id`), and the scope does not come back to existing grants if the client is given it again. `invalid_scope` only when the request names a scope outside that intersection, or when the grant had scopes and none is left: so a client with no `Scopes` and no `AllowAnyScope` cannot refresh a grant that has scopes. Already-issued access tokens keep their scopes until they expire.
- Limits: `scope` at most 1,000 bytes and 50 distinct scopes (`invalid_scope`), for every client; request bodies to the token, authorize, revoke and introspect endpoints at most 64 KB (`413`).
- `HasScope`, `HasAnyScope`, `HasAllScopes`, `RequireScope` and `RequireAnyScope` take one scope name per argument and fail closed: no token, no scopes, an empty name or an empty list of names never passes.

## Issuer

The issuer and all metadata endpoint URLs come from configuration, never from request headers (`Host`, `X-Forwarded-*`). Precedence: `WithIssuer`, then `oauth.issuer`, then the server's `address`. Startup fails unless the result is an http(s) origin: scheme, host and optional port, with no path, query, fragment or credentials. Scheme and host are lower-cased.

```yaml
oauth:
  issuer: https://auth.example.com
```

## Supported Grant Types

- **Authorization Code**: For user-facing applications
- **Client Credentials**: For server-to-server communication
- **Refresh Token**: For refreshing expired access tokens

## Using OAuth Scopes in Handlers

```go
func (s *Server) GetData(ctx context.Context, req *pb.GetDataRequest) (*pb.Data, error) {
    // Check if this is an OAuth request
    if oauth.IsOAuthRequest(ctx) {
        // Verify required scope
        if !oauth.HasScope(ctx, "read") {
            return nil, errors.NewC("insufficient_scope", codes.PermissionDenied)
        }
    }

    // Get the OAuth client ID if needed
    clientID := oauth.OAuthClientIDFromContext(ctx)

    // Get all scopes
    scopes := oauth.OAuthScopesFromContext(ctx)

    // ... handle request
}
```

The plugin checks the bearer token when the request starts and attaches its client ID and scopes to the context. Guarantee: on a context produced by the server's request config injectors, if `auth.IdentityFromContext` ever accepts the request's OAuth access token, then `IsOAuthRequest` is true and the client ID and scopes are that token's, for every call before or after on that context and contexts derived from it, unless the application itself replaced them with `WithOAuthClientID`/`WithOAuthScopes` or replaced the bearer in the metadata. The attributes stay for the whole request (also after the token expires or is revoked mid-stream); `auth.IdentityFromContext` re-checks the token on every call. A token that is not accepted when the request starts, including because the token store or blocklist failed at that moment, does not authenticate that request at all.

The oauth plugin can be registered before or after `auth.Plugin()`. On v0.7.0 exactly it had to come after: registered first, access tokens authenticated as the user but lost their client ID and scopes, so `if oauth.IsOAuthRequest(ctx) { ... }` checks were skipped.

### Scope Helper Functions

```go
// Check single scope
oauth.HasScope(ctx, "read")

// Check if any scope matches
oauth.HasAnyScope(ctx, "read", "write")

// Check if all scopes present
oauth.HasAllScopes(ctx, "read", "write")

// Check if request is via OAuth
oauth.IsOAuthRequest(ctx)

// Parse/format scope strings
scopes := oauth.ParseScopes("read write admin")  // []string{"read", "write", "admin"}
str := oauth.FormatScopes(scopes)                 // "read write admin"
```

## Custom Storage

By default, clients and tokens are stored in memory. For production, implement custom storage.

### Custom Client Store

Implement `oauth.ClientStore` to persist clients in your database:

```go
type ClientStore interface {
    GetClient(ctx context.Context, clientID string) (*Client, error)
    CreateClient(ctx context.Context, client *Client) error
    UpdateClient(ctx context.Context, client *Client) error
    DeleteClient(ctx context.Context, clientID string) error
    ListClientsByUser(ctx context.Context, userID string) ([]*Client, error)
}
```

Example implementation:

```go
type PostgresClientStore struct {
    db *sql.DB
}

func (s *PostgresClientStore) GetClient(ctx context.Context, clientID string) (*oauth.Client, error) {
    var client oauth.Client
    var redirectURIs, scopes string

    err := s.db.QueryRowContext(ctx, `
        SELECT id, secret, name, redirect_uris, scopes, public, created_by, created_at
        FROM oauth_clients WHERE id = $1
    `, clientID).Scan(
        &client.ID, &client.Secret, &client.Name,
        &redirectURIs, &scopes,
        &client.Public, &client.CreatedBy, &client.CreatedAt,
    )
    if err == sql.ErrNoRows {
        return nil, oauth.ErrInvalidClient
    }
    if err != nil {
        return nil, err
    }

    client.RedirectURIs = strings.Split(redirectURIs, ",")
    client.Scopes = strings.Split(scopes, " ")
    return &client, nil
}

func (s *PostgresClientStore) CreateClient(ctx context.Context, client *oauth.Client) error {
    _, err := s.db.ExecContext(ctx, `
        INSERT INTO oauth_clients (id, secret, name, redirect_uris, scopes, public, created_by, created_at)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
    `,
        client.ID, client.Secret, client.Name,
        strings.Join(client.RedirectURIs, ","),
        strings.Join(client.Scopes, " "),
        client.Public, client.CreatedBy, client.CreatedAt,
    )
    return err
}

// ... implement UpdateClient, DeleteClient, ListClientsByUser
```

### Custom Token Store

Implement `oauth.TokenStore` to persist tokens:

```go
type TokenStore interface {
    Create(ctx context.Context, info TokenInfo) error
    RemoveByCode(ctx context.Context, code string) error
    RemoveByAccess(ctx context.Context, access string) error
    RemoveByRefresh(ctx context.Context, refresh string) error
    GetByCode(ctx context.Context, code string) (TokenInfo, error)
    GetByAccess(ctx context.Context, access string) (TokenInfo, error)
    GetByRefresh(ctx context.Context, refresh string) (TokenInfo, error)
}
```

**The store never sees a raw token.** Before every call the plugin replaces authorization codes, access tokens and refresh tokens with `oauth.TokenDigest(value)` (unpadded base64url SHA-256, 43 characters), both in `TokenInfo.Code`/`Access`/`Refresh` and in the key passed to `GetBy…`/`RemoveBy…`. An implementation stores and matches those values exactly as given and must not hash them again. Application code that queries the store with a caller's token must pass `oauth.TokenDigest(token)`.

Stores written before v0.7.0 hold raw tokens, which no longer match. Either let the old tokens expire (default lifetimes: access 1 hour, refresh 14 days, code 10 minutes), re-hash the three columns once with `TokenDigest`, or set `oauth.legacyRawTokenLookup: true` / `WithLegacyRawTokenLookup(true)` for one refresh-token lifetime (off by default; each fallback hit is logged). While the fallback is on, the store is sent the raw value of any presented token whose digest matches no record: pre-upgrade tokens and unknown or already removed values, never a token that has a hashed record. The fallback fires only when the store reported the misses with `oauth.ErrInvalidGrant`; any other store error fails the request as unavailable and nothing is sent raw.

**Ending a grant.** Clients call `/oauth/revoke`, which removes the access and refresh records. Server side, remove the records through `GetTokenStore()` or block the access token's session with `auth.Block(ctx, oauth.SessionIDForTokenDigest(info.Access), expiresAt)` (pass the time the refresh token expires, `info.RefreshCreateAt.Add(info.RefreshExpiresIn)`): the access token then fails with `auth.ErrRevoked` and its refresh token is refused and removed. `Logout` does not end OAuth tokens; it only acts on the identity cookie.

The `TokenInfo` struct contains all token data:

```go
type TokenInfo struct {
    ClientID            string
    UserID              string
    Scope               string
    Code                string
    CodeCreateAt        time.Time
    CodeExpiresIn       time.Duration
    CodeChallenge       string
    CodeChallengeMethod string
    Access              string
    AccessCreateAt      time.Time
    AccessExpiresIn     time.Duration
    Refresh             string
    RefreshCreateAt     time.Time
    RefreshExpiresIn    time.Duration
    RedirectURI         string
}
```

Example Redis implementation:

```go
type RedisTokenStore struct {
    client *redis.Client
}

func (s *RedisTokenStore) Create(ctx context.Context, info oauth.TokenInfo) error {
    data, _ := json.Marshal(info)

    pipe := s.client.Pipeline()

    if info.Code != "" {
        pipe.Set(ctx, "oauth:code:"+info.Code, data, info.CodeExpiresIn)
    }
    if info.Access != "" {
        pipe.Set(ctx, "oauth:access:"+info.Access, data, info.AccessExpiresIn)
    }
    if info.Refresh != "" {
        pipe.Set(ctx, "oauth:refresh:"+info.Refresh, data, info.RefreshExpiresIn)
    }

    _, err := pipe.Exec(ctx)
    return err
}

func (s *RedisTokenStore) GetByAccess(ctx context.Context, access string) (oauth.TokenInfo, error) {
    data, err := s.client.Get(ctx, "oauth:access:"+access).Bytes()
    if err == redis.Nil {
        return oauth.TokenInfo{}, oauth.ErrInvalidGrant
    }
    if err != nil {
        return oauth.TokenInfo{}, err
    }

    var info oauth.TokenInfo
    if err := json.Unmarshal(data, &info); err != nil {
        return oauth.TokenInfo{}, err
    }
    return info, nil
}

// ... implement remaining methods
```

### Using Custom Stores

```go
oauthPlugin := oauth.NewBuilder().
    WithClientStore(&PostgresClientStore{db: db}).
    WithTokenStore(&RedisTokenStore{client: redisClient}).
    WithClient(oauth.Client{...}).  // Static clients still work
    Build()
```

## Dynamic Client Registration

Add clients at runtime:

```go
// Get the plugin from registry
oauthPlugin := registry.Get("oauth").(*oauth.OAuthPlugin)

// Add a new client
if err := oauthPlugin.AddClient(oauth.Client{
    ID:           "new-client",
    Secret:       stored, // from oauth.GenerateClientSecret()
    Name:         "Dynamically Registered App",
    RedirectURIs: []string{"https://newapp.com/callback"},
    Scopes:       []string{"read"},
    CreatedBy:    userID,
    CreatedAt:    time.Now(),
}); err != nil {
    return err
}

// Or use the store directly for full CRUD
store := oauthPlugin.GetClientStore()
store.CreateClient(ctx, &client)
store.UpdateClient(ctx, &client)
store.DeleteClient(ctx, clientID)
clients, _ := store.ListClientsByUser(ctx, userID)
```

## Token Expiration Configuration

```go
oauth.NewBuilder().
    WithAccessTokenExpiry(time.Hour).           // Access tokens valid for 1 hour
    WithRefreshTokenExpiry(14 * 24 * time.Hour). // Refresh tokens valid for 2 weeks
    WithAuthCodeExpiry(10 * time.Minute).        // Auth codes valid for 10 minutes
    Build()
```

## Testing OAuth Flows

### Client Credentials Flow

```bash
curl -X POST http://localhost:8080/oauth/token \
  -d "grant_type=client_credentials" \
  -d "client_id=my-app" \
  -d "client_secret=client-secret" \
  -d "scope=read write"
```

### Authorization Code Flow

1. Redirect user to authorize endpoint:
```
http://localhost:8080/oauth/authorize?
  client_id=my-app&
  response_type=code&
  redirect_uri=https://myapp.com/callback&
  scope=read%20write&
  state=random-state
```

   For a client that is not `Trusted`, the server responds with a consent page; the user approves and is redirected to the callback with `code` and `state`.

2. After user authorizes, exchange code for token:
```bash
curl -X POST http://localhost:8080/oauth/token \
  -d "grant_type=authorization_code" \
  -d "code=AUTH_CODE_HERE" \
  -d "client_id=my-app" \
  -d "client_secret=client-secret" \
  -d "redirect_uri=https://myapp.com/callback"
```

### Using Access Tokens

```bash
curl -H "Authorization: Bearer ACCESS_TOKEN" \
  http://localhost:8080/api/protected
```

## Example: Complete OAuth Server

See `examples/oauthserver/main.go` for a complete working example with:
- Multiple client configurations
- Protected endpoints with scope checks
- Interactive web UI for testing flows
