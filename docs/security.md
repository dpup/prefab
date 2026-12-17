# Security in Prefab

Prefab includes several security features to help you build secure web applications.

## CSRF Protection

Prefab provides built-in CSRF protection that can be controlled at the route level using proto options:

```proto
rpc CreateResource(Request) returns (Response) {
  option (csrf_mode) = "on";  // CSRF protection required
  option (google.api.http) = {
    post: "/api/resources"
    body: "*"
  };
}
```

CSRF mode values:
- `"on"`: CSRF protection is always required
- `"off"`: No CSRF protection required
- `"auto"` (default): CSRF protection required for non-safe methods (POST, PUT, DELETE, etc.)

### CSRF Implementation

Prefab implements CSRF protection in two ways:

1. **X-CSRF-Protection header**: For XHR/fetch requests, set the header to `1`:
   ```javascript
   fetch("/api/resources", {
     method: "POST",
     headers: {
       "Content-Type": "application/json",
       "X-CSRF-Protection": "1",
     },
     credentials: "include",
     body: JSON.stringify(data),
   });
   ```
   The value must be exactly `1`. Any other value is treated as if the header
   were missing.

2. **Double-submit cookie**: For form submissions and full-page navigation,
   pass the token in the `csrf-token` query parameter:
   ```html
   <form action="/api/resources?csrf-token=${token}" method="post">
     <!-- form fields -->
     <button type="submit">Submit</button>
   </form>
   ```

   Request the token from `/api/meta/config`. It is also stored in a cookie,
   named `__Host-pf-ct` on HTTPS deployments and `pf-ct` on http://localhost
   (see [Cookies](#cookies)); the endpoint works the same in both.

## Cookies

Prefab issues two cookies: the identity cookie (session) and the CSRF cookie.

| Cookie   | HTTPS deployment | http://localhost | Attributes                                 |
| -------- | ---------------- | ---------------- | ------------------------------------------ |
| Identity | `__Host-pf-id`   | `pf-id`          | `HttpOnly`, `SameSite=Lax`, `Path=/`       |
| CSRF     | `__Host-pf-ct`   | `pf-ct`          | readable by JS, `SameSite=Lax`, `Path=/`   |

Neither cookie ever has a `Domain` attribute.

### When cookies are Secure

Cookies are `Secure`, and use the `__Host-` names, when any of these is true:

- `address` is an `https://` URL,
- the server terminates TLS itself (`server.tls.*` / `prefab.WithTLS`),
- `server.security.secureCookies: true` is set (or `prefab.WithSecureCookies(true)`,
  or `PF__SERVER__SECURITY__SECURE_COOKIES=true`),
- `address` is anything else that is not an `http://` URL for a loopback host,
  such as `http://app.example.com` or `http://10.0.0.5:8000` (see below),
- `address` is a localhost URL but the request carries `X-Forwarded-Proto: https`
  (a safety net for a proxy in front of a server whose `address` was never set;
  prefab logs a warning, fix the `address`).

Cookies are not `Secure` only when `address` is an `http://` URL for a loopback
host (`localhost`, `*.localhost`, `127.0.0.1`, `[::1]`), which is the
development default, or when `server.security.secureCookies: false` is set
(which logs a warning at startup).

For an `http://` address on a host that is not loopback, with no TLS and no
explicit setting, prefab cannot tell a TLS-terminating proxy from a plain-http
deployment. It fails closed: cookies are `Secure`, and a warning at startup
names `server.security.secureCookies`. If the service really is reached over
plain http, browsers will not store those cookies and nobody can sign in until
you set `server.security.secureCookies: false`. The server never refuses to
start because of this; the only cookie setting that stops it is a
`secureCookies` value that is not a boolean.

One mistake is not caught by configuration alone: a production deployment
behind a TLS-terminating proxy whose `address` was left at the
`http://localhost:8000` default. If the proxy sends `X-Forwarded-Proto: https`,
cookies are `Secure` as described above. If it does not, **cookies are issued
without `Secure`**. Prefab logs a warning, once per server, when a request to
such a server has a `Host` or `X-Forwarded-Host` that is not loopback or carries
any `X-Forwarded-*` or `Forwarded` header, but it does not change the cookie.
Always set `address` to the public URL in production.

```yaml
# Behind a TLS-terminating proxy or load balancer: set the public URL.
address: https://app.example.com

# Or, if `address` cannot be https, say so explicitly:
server:
  security:
    secureCookies: true
```

`secureCookies: false` is for services that browsers really reach over plain
http. Never set it on a deployment that is served over HTTPS.

### The `__Host-` prefix

Browsers only accept a `__Host-` cookie when it is `Secure`, has `Path=/` and has
no `Domain`, so it can only have been set by the exact host over HTTPS. Without
the prefix, any sibling subdomain (or a plain-http page on the same host) can
set `pf-id` for the parent domain and plant a session of its choosing ("cookie
tossing"). For that reason a secure deployment reads only the `__Host-` names;
a cookie called `pf-id` or `pf-ct` is ignored there.

Client code does not need the cookie names: request the CSRF token from
`/api/meta/config` and send credentials with `credentials: "include"`. Server
code can use `auth.IdentityCookieName(ctx)` and `prefab.CSRFCookieName(ctx)`.

### SameSite

Both cookies are `SameSite=Lax`.

- The identity cookie cannot be `Strict`: magic-link and Google logins end with
  a redirect that started on another site (the mail client, accounts.google.com).
  Browsers do not send `Strict` cookies on such a redirect chain, so the user
  would land on the application signed out, as would anyone following a link to
  it. `Lax` keeps the cookie off cross-site POSTs, fetches and iframes, but a
  cross-site top-level `GET` navigation does carry the session, so `GET`
  endpoints must not change state.
- The CSRF cookie gains nothing from `Strict`: it is only checked together with
  the `csrf-token` request parameter, which another site cannot know, and `Lax`
  already keeps it off cross-site POSTs. `Strict` would withhold it when a user
  arrives from another site, causing a new token to be issued on that
  navigation and invalidating the one held by the user's other tabs.

### Google login

The server-side Google flow adds a third, short-lived cookie:
`__Host-pf-google-oauth` (`pf-google-oauth` on http://localhost), `HttpOnly`,
`SameSite=Lax`, 5 minutes. It holds a random secret that ties the login to the
browser that started it:

- the OAuth `state` only verifies together with the cookie, so a callback URL
  taken from one browser is rejected in another (login CSRF / session fixation);
- the secret is the PKCE `code_verifier`, so the authorization code can only be
  redeemed by that browser;
- the cookie is cleared when the code is exchanged, so the state cannot be used
  again. Prefab stores nothing server-side: someone holding a copy of both the
  state and the cookie could present them again within the 5 minutes, but would
  also need an unused authorization code issued for that same PKCE challenge,
  which Google only hands to the browser being redirected.

The request that starts the login (`/api/auth/login` with `provider: google`)
must be able to store the cookie: with `fetch`, pass `credentials: 'include'`.
The `redirect_uri` is validated when the login starts and cannot be changed
afterwards.

Only the most recently started login per browser can complete, because
starting one replaces the cookie. Starting a login is a plain `GET`, so another
site can cancel a visitor's login in progress by navigating their browser to
the login URL; the visitor sees "invalid oauth state" and has to start again.
This is a nuisance only: the replacement login is bound to the same browser
and still requires signing in at Google, so it cannot sign the visitor in as
someone else.

A Google `idtoken` sent over HTTP is only accepted in a `POST`, which is CSRF
protected. `GET`, `HEAD` and requests whose method is ambiguous (for example a
`Grpc-Metadata-Pf-Http-Method` header) are rejected. Native GRPC callers, which
are not browsers and carry no HTTP method, may send one.

The redirect to Google is logged without its query string, so the `state` and
PKCE challenge do not end up in logs.

### Caching

Every response from the auth service (`/api/auth/login`, `/api/auth/logout`,
`/api/auth/me`, `/api/auth/assume`), the CSRF token endpoint (`/api/meta/config`)
and login provider callbacks is sent with `Cache-Control: no-store` and
`Pragma: no-cache`, including redirects and errors. The gateway forces these
headers onto every response under `/api/auth/` and `/api/meta/`, so they are
also present on responses produced before a handler runs: a CSRF rejection, a
malformed request body, an unknown path or an unsupported method. In addition,
any other gateway (`/api/...`) response that sets a cookie is forced to
`no-store`. To mark your
own responses, call `serverutil.SendNoStore(ctx)` from a GRPC handler or
`serverutil.SetNoStore(w)` from an HTTP handler.

### The CSRF header and CORS

The header check works because a page on another site cannot add a custom
header to a request unless the server approves it in a CORS preflight. Your
CORS configuration therefore decides who may use the shortcut:

- **Same-origin frontends** need no CORS configuration. Leave
  `x-csrf-protection` out of `corsAllowHeaders`.
- **Frontends on another origin** must list the header in
  `server.security.corsAllowHeaders`. Every origin in
  `server.security.corsOrigins` can then pass CSRF checks with the header alone,
  using the visitor's cookies if `corsAllowCredentials` is set. Only list
  origins you would trust with a logged-in user's session.
- **Wildcard origin (`corsOrigins: ["*"]`)** cannot be combined with
  `corsAllowCredentials`; the server refuses to start
  (`ErrCORSWildcardCredentials`). Browsers will not attach cookies to a
  wildcard-CORS request, so listing `x-csrf-protection` alongside `*` does not
  expose cookie-authenticated users. It does let any website call the API
  without cookies, so do not use a wildcard for a server that trusts callers
  by network location.

Clients that authenticate with an `Authorization` header are not at risk from
CSRF, but in `auto` mode they still have to send `X-CSRF-Protection: 1` on
non-safe methods when they call through the Gateway.

```yaml
server:
  security:
    corsOrigins:
      - https://app.example.com   # trusted: may act for logged-in users
    corsAllowHeaders:
      - content-type
      - x-csrf-protection
    corsAllowCredentials: true
```

### How `auto` mode decides

The Gateway records the HTTP method of each request in gRPC metadata
(`pf-http-method`), and the CSRF interceptor acts on it:

| Request | `auto` mode |
|---------|-------------|
| Through the Gateway, `GET`, `HEAD` or `OPTIONS` | not checked |
| Through the Gateway, any other method | checked |
| Native gRPC client (no `pf-http-method` metadata) | not checked |
| `pf-http-method` present more than once, empty or unrecognized | checked |

Trust model:

- An HTTP client cannot set, replace or duplicate `pf-http-method`; it is always
  the method on the request line. The Gateway does not forward client-chosen
  metadata keys (see below), and the Gateway's `X-HTTP-Method-Override` header
  is disabled, so a form-encoded `POST` cannot ask to be treated as a `GET`.
- The client does choose which method it sends, and so which binding handles
  the request. Two consequences:
  - A form-encoded `POST` to a path that only has a `GET` binding is still
    routed to that RPC (a gRPC Gateway fallback). It is recorded as `POST` and
    is CSRF-checked.
  - An RPC with a `GET` binding can be called with `GET`, and `auto` mode does
    not check `GET`. "Safe method" is a promise the RPC has to keep: an RPC that
    changes state must not have a `GET` binding, or must set
    `csrf_mode = "on"`. See the known limitation below.
- A native gRPC client is not a browser. It chooses all of its own metadata,
  including `pf-http-method`, `pf-header-*` and `grpcgateway-cookie`, and can
  only present credentials it already holds, so there is no CSRF to prevent.
  Treat `serverutil.HTTPMethod` and `serverutil.HTTPHeader` as a description of
  the request, never as proof that it came through the Gateway.
- Browsers cannot make native gRPC requests cross-site: `application/grpc` is
  not a content type a form or a no-CORS `fetch` can send. The server hands a
  request to the gRPC server only when it is HTTP/2 and its media type is
  exactly `application/grpc` or `application/grpc+<codec>` (case-insensitive,
  parameters ignored). A content type that merely contains that text, such as
  `text/plain; application/grpc`, is served as ordinary HTTP.
- The interceptor covers unary RPCs. Use `csrf_mode = "on"` for an RPC that
  must always be checked, whatever the transport.

### Known limitation: `GET` bindings on login and logout

The auth plugin's `AuthService` exposes `Login` and `Logout` on both `GET` and
`POST` (`/api/auth/login`, `/api/auth/logout`). Both use `auto` mode, so the
`GET` forms are **not** CSRF-checked:

- **Logout CSRF.** Any page can sign a visitor out by navigating to, or
  embedding (`<img src=...>`), `GET /api/auth/logout`.
- **Login CSRF.** Any page can navigate a visitor to
  `GET /api/auth/login?provider=...&...` with credentials or a token the
  attacker chose, signing the visitor in to the attacker's account. What the
  visitor then does (saving a payment method, uploading a document) lands in
  that account. The parameters travel in the URL, so they also reach access
  logs and browser history.

The `GET` bindings exist because some login providers complete in a top-level
navigation (magic links, OAuth callbacks), where a `POST` with a CSRF header is
not possible. They are unchanged in this release. Until they are narrowed:

- Do not treat "the user is signed in" as proof of who is at the keyboard for
  sensitive actions; re-check identity (show the account, ask for the password
  again) before, for example, attaching a payment method.
- If your application does not need them, block `GET /api/auth/login` and
  `GET /api/auth/logout` at your proxy and use the `POST` bindings with
  `X-CSRF-Protection: 1`.
- In your own services, never put a `GET` binding on an RPC that changes state.

## HTTP Headers and gRPC Metadata

The Gateway forwards a limited set of HTTP request headers to gRPC handlers:

| HTTP header | gRPC metadata key | Read with |
|-------------|-------------------|-----------|
| On the allow-list (`server.incomingHeaders`, `WithIncomingHeaders`, plus everything in `corsAllowHeaders`) | `pf-header-<name>` | `serverutil.HTTPHeader(ctx, name)` |
| Permanent HTTP headers: `Authorization`, `Cookie`, `Origin`, `User-Agent`, `If-None-Match`, ... | `grpcgateway-<name>` (and `authorization`) | `serverutil.HTTPHeader(ctx, name)` |
| Anything else, including `Grpc-Metadata-*` | not forwarded | |

Unlike a stock gRPC Gateway, prefab does **not** forward `Grpc-Metadata-<key>`
headers as metadata `<key>`. That pass-through lets the client pick the
metadata key, which would let it forge the keys above. If a client needs to
send a specific bare metadata key, allow-list the full header name:

```yaml
server:
  incomingHeaders:
    - x-tenant                     # serverutil.HTTPHeader(ctx, "x-tenant")
    - grpc-metadata-x-request-id   # metadata key "x-request-id"
```

Keys reserved by prefab, the Gateway or gRPC (`pf-*`, `grpcgateway-*`,
`grpc-*`, `authorization`, `cookie`, `csrf-token`, `x-forwarded-for`,
`x-forwarded-host`, `x-forwarded-proto`, `forwarded`, `x-real-ip`,
`content-type`, `user-agent`, `host`, `te`, `connection`) cannot be
allow-listed this way; the server refuses to start. The check ignores case and
surrounding whitespace; `serverutil.IsReservedMetadataKey` is the single source
of this list.

Request headers are always chosen by the client. The allow-list controls which
headers handlers can see; it does not make their values trustworthy.

## Security Headers

Prefab can be configured to set security headers:

```yaml
server:
  security:
    # Prevent iframe embedding
    xFrameOptions: DENY
    
    # HTTP Strict Transport Security
    hstsExpiration: 31536000s
    hstsIncludeSubdomains: true
    hstsPreload: true
    
    # Cross-Origin Resource Sharing
    corsOrigins:
      - https://app.example.com
    corsAllowedMethods:
      - GET
      - POST
    corsAllowHeaders:
      - x-csrf-protection
    corsAllowCredentials: true
    corsMaxAge: 72h
```

You can also configure these headers programmatically:

```go
s := prefab.New(
    prefab.WithSecurityHeaders(prefab.SecurityHeaders{
        XFrameOptions:       "DENY",
        HStsExpiration:      31536000 * time.Second,
        HStsIncludeSubdomains: true,
        HStsPreload:         true,
        CORSOrigins:         []string{"https://app.example.com"},
        // other options...
    }),
)
```

## Authentication Security

When using authentication plugins, follow these security practices:

1. **Use strong signing keys**:
   ```yaml
   auth:
     signingKey: your-strong-secret-key
   ```
   Signing keys (`auth.signingKey`, `auth.magiclink.signingKey`,
   `server.csrfSigningKey`) should be at least 32 random bytes, for example from
   `openssl rand -hex 32`, and each should have its own value. Prefab logs a
   startup warning for shorter keys.

2. **Set appropriate token expiration**:
   ```yaml
   auth:
     expiration: 1h  # Short-lived tokens for sensitive operations
   ```

3. **Enable token revocation** with a storage plugin:
   ```go
   s := prefab.New(
       prefab.WithPlugin(storage.Plugin(store)),
       prefab.WithPlugin(auth.Plugin()),
   )
   ```

4. **Use HTTPS in production** to protect tokens and cookies, and set `address`
   to the public `https://` URL so cookies are issued `Secure` with the
   `__Host-` prefix (see [Cookies](#cookies)).

5. **Allowlist redirect targets on other origins.** The `redirect_uri` accepted
   by login and logout must be a path on the server (`/dashboard`) or an
   absolute URL on the server's own `address`. If your frontend is served from
   a different origin, list it explicitly:
   ```yaml
   auth:
     redirectAllowlist:
       - https://app.example.com
   ```
   or `auth.Plugin(auth.WithRedirectAllowlist("https://app.example.com"))`.
   Entries are exact `http(s)` origins (scheme, host and port); there are no
   wildcards, and internationalized hosts must be written in punycode. A
   malformed entry fails at startup. On login anything else is rejected with
   `InvalidArgument`, because login providers append credentials to the redirect
   target (magic-link tokens) and the server sends it in a `Location` header. On
   logout a disallowed target is ignored and the user is sent to the server
   address.

## TLS Configuration

Prefab's built-in TLS config sets only the protocol versions (TLS 1.2 minimum)
and ALPN, and otherwise inherits Go's defaults. Since Go 1.24 those defaults
include the hybrid post-quantum key exchange `X25519MLKEM768`, so servers and
clients built on prefab negotiate it automatically.

If your application builds its own `tls.Config` (for outbound clients, or a
custom listener), do not set `CurvePreferences` unless you have to: setting it
without including `tls.X25519MLKEM768` silently disables the hybrid key
exchange.
