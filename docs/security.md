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

   Tokens are signed with `server.csrfSigningKey`. If no key is configured,
   signed tokens are turned off: `/api/meta/config` returns an empty
   `csrfToken`, no `pf-ct` cookie is set, and a request can only pass the CSRF
   check with the `X-CSRF-Protection` header. A plain HTML form cannot send
   that header, so form posts need the key; the server logs a warning at
   startup when it is missing. See [Signing keys](#signing-keys).

### Streaming RPCs and SSE

Streaming RPCs (server-streaming, client-streaming and bidirectional) run through the same interceptor chain as unary RPCs: request config and identity injection, logging with panic recovery, CSRF, and then the interceptors registered by plugins and the application. In particular the authz plugin enforces `(prefab.authz.*)` annotations on streaming methods (see [authz.md](authz.md#streaming-rpcs)). Before v0.7.0 streaming RPCs ran with no interceptors at all.

When you add your own interceptor, register it for both kinds of RPC:

```go
prefab.WithGRPCInterceptors(myUnaryInterceptor, myStreamInterceptor)
```

`WithGRPCInterceptor` registers a unary interceptor only. If streaming methods exist, the server logs one startup warning that names each such interceptor (by function name, and by plugin when a plugin registered it) and lists the streaming methods, because whatever those interceptors enforce is not enforced on streams. If an interceptor really has nothing to do for streams, pass `prefab.StreamPassthrough` as the stream half.

With the authz plugin, consider [strict mode](authz.md#strict-mode-require-annotations) (`authz.RequireAnnotations()`), which denies any RPC that has neither an authz annotation nor an explicit public marker.

**CSRF on streams.** The same `csrf_mode` rules apply, through one shared code path. In `auto` mode verification is skipped only when the request has no `pf-http-method` metadata at all (a native gRPC client) or exactly one value that is `GET`, `HEAD` or `OPTIONS`. Any other method, and a duplicated, empty or unrecognised value, is verified.

**Panics.** A panic in a unary or streaming handler (or in an interceptor behind the logging interceptor) is recovered. The client receives `Internal` with the fixed message `internal server error`, over gRPC, the Gateway and SSE alike; the panic value and stack trace are written to the server log (`error.panic`, `error.message`, `error.stack_trace`) and never sent to the client.

**Methods without a proto descriptor.** A service registered from a hand-written `grpc.ServiceDesc` has no method options. Its methods, unary or streaming, run CSRF in the default `auto` mode and are unannotated as far as authz is concerned. (Before v0.7.0 a unary call to such a method panicked in the CSRF interceptor.)

**CSRF and SSE.** SSE endpoints (`prefab.WithSSEStream`) only accept `GET`, and `EventSource` cannot set request headers, so SSE streams are not CSRF-checked in the default `auto` mode. This is safe as long as the streaming method behind an SSE endpoint is read-only, like any other `GET`: a cross-site page can at most open the stream, it cannot read it unless your CORS policy allows that origin with credentials, and the identity cookie is `SameSite=Lax` so it is not sent on cross-site `EventSource` requests at all. If opening a stream has side effects, set `csrf_mode = "on"` on the streaming method and have the client pass the double-submit token in the query string (`new EventSource("/events?csrf-token=" + token)`), which is forwarded together with the `pf-ct` cookie.

**Identity on SSE.** An SSE endpoint forwards the caller's credentials (identity cookie, `Authorization` header and the allow-listed headers, exactly what the gateway forwards for `/api/` requests) to the streaming method, provided the stream is started with the context passed to the starter function. The stream is authenticated and authorized as the caller. A caller rejected before the first event gets a normal HTTP error (`401`, `403`, ...) rather than an event stream, and error text sent to SSE clients is limited to user-presentable messages.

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
- The same check runs for unary and streaming RPCs. Use `csrf_mode = "on"` for
  an RPC that must always be checked, whatever the transport.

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
navigation (OAuth callbacks), where a `POST` with a CSRF header is not
possible. The bindings are unchanged in this release, with one exception:
the magiclink provider refuses a magic-link token that arrives in a `GET`
(links are redeemed from the plugin's confirmation page or by `POST`, see
[Authentication Security](#authentication-security)). Until they are narrowed:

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

Prefab sets response headers on Gateway responses and on every handler
registered with the server (static files, `WithHTTPHandler`, ...).

| Header | Default | Config key (`server.security.`) |
|--------|---------|---------------------------------|
| `X-Content-Type-Options` | `nosniff` (always) | |
| `Referrer-Policy` | `strict-origin-when-cross-origin` (always) | |
| `X-Frame-Options` | `SAMEORIGIN` | `xFrameOptions`: `DENY`, `SAMEORIGIN` or `NONE` |
| `Strict-Transport-Security` | `max-age=31536000` when the server terminates TLS itself, otherwise not sent. `includeSubDomains` only when you set `hstsIncludeSubdomains: true` | `hstsExpiration`, `hstsIncludeSubdomains`, `hstsPreload` |
| `Content-Security-Policy` | not sent | `contentSecurityPolicy` |
| `Cross-Origin-Opener-Policy` | not sent | `crossOriginOpenerPolicy` |
| `Cross-Origin-Resource-Policy` | not sent | `crossOriginResourcePolicy` |
| `Permissions-Policy` | not sent | `permissionsPolicy` |

```yaml
server:
  security:
    xFrameOptions: DENY

    # HTTP Strict Transport Security
    hstsExpiration: 8760h          # one year
    hstsIncludeSubdomains: true
    hstsPreload: true              # requires at least one year

    # Not sent unless set. See the recommendations below.
    contentSecurityPolicy: "default-src 'self'; frame-ancestors 'none'"
    crossOriginOpenerPolicy: same-origin
    crossOriginResourcePolicy: same-origin
    permissionsPolicy: "camera=(), microphone=(), geolocation=()"

    # Cross-Origin Resource Sharing
    corsOrigins:
      - https://app.example.com
    corsAllowMethods:
      - GET
      - POST
    corsAllowHeaders:
      - x-csrf-protection
    corsAllowCredentials: true
    corsMaxAge: 72h
```

Or programmatically. `WithSecurityHeaders` replaces the configured headers as a
whole; a field left at its zero value gets the same default as an unset config
key.

```go
s := prefab.New(
    prefab.WithSecurityHeaders(&prefab.SecurityHeaders{
        XFramesOptions:        prefab.XFramesOptionsDeny,
        HSTSExpiration:        365 * 24 * time.Hour,
        HSTSIncludeSubdomains: true,
        ContentSecurityPolicy: "default-src 'self'; frame-ancestors 'none'",
        CORSOrigins:           []string{"https://app.example.com"},
    }),
)
```

An invalid policy stops the server at startup:

- an `xFrameOptions` value other than `DENY`, `SAMEORIGIN` or `NONE`, or the
  old and new spellings of the key set to different values;
- `hstsPreload` without `hstsIncludeSubdomains`, or with an expiration under
  one year;
- an `hstsExpiration` or `corsMaxAge` that is not `0` or a duration of at least
  one second with a unit. `hstsExpiration: 31536000` (no unit) is read as 31
  milliseconds and `1y` is not a Go duration; neither is accepted. Write
  `8760h`;
- a wildcard CORS origin with credentials, or control characters in a header
  value.

A key that is present but empty (`hstsExpiration:` with nothing after it, an
empty string, or an empty environment variable) is treated as not set, so the
default applies. Turning a header off takes an explicit value:
`xFrameOptions: NONE`, `hstsExpiration: 0`.

### X-Frame-Options

The default `SAMEORIGIN` lets your own pages frame each other and stops other
sites from framing them (clickjacking). Use `DENY` if nothing should be framed.
If other sites are meant to embed your pages, set `xFrameOptions: NONE`
(`prefab.XFramesOptionsNone`) and name the allowed sites with
`contentSecurityPolicy: "frame-ancestors https://partner.example"`.

`server.security.xFramesOptions` is the old spelling of the key. It still works
and logs a deprecation warning. If both spellings are set they must agree,
otherwise the server refuses to start. Values are case-insensitive and
surrounding whitespace is ignored, in configuration and in code.

### HSTS

When prefab terminates TLS itself (`server.tls.certFile`/`keyFile` or
`WithTLS`) and `hstsExpiration` is not set, it sends
`Strict-Transport-Security: max-age=31536000`. Browsers that see it refuse
plain HTTP for that host for a year.

`includeSubDomains` is never added on its own, in configuration or in a
`SecurityHeaders` struct. It extends the policy to every subdomain of the
host, including ones this server knows nothing about, and cannot be undone
quickly. Turn it on with `hstsIncludeSubdomains: true` once every subdomain
is served over HTTPS.

| Goal | Configuration |
|------|---------------|
| Different max-age | `hstsExpiration: 720h` |
| Cover subdomains | `hstsIncludeSubdomains: true` |
| Preload list | `hstsPreload: true` with `hstsIncludeSubdomains: true` and at least one year (the default, or `hstsExpiration: 8760h`). Anything less is a startup error. |
| No HSTS | `hstsExpiration: 0`, or `HSTSExpiration: prefab.HSTSDisabled` |
| Behind a TLS-terminating proxy or load balancer | not sent by default; set `hstsExpiration` (or send the header from the proxy) |

`hstsExpiration` is a duration with a unit and is sent in whole seconds. The
smallest accepted value is `1s`; `max-age=0` would tell browsers to forget the
policy, so prefab never sends it.

### Headers that are off by default

These depend on the application, and a wrong value breaks a frontend, so
prefab sends them only when configured. Recommended starting points:

| Header | Recommended value | What it can break |
|--------|-------------------|-------------------|
| `contentSecurityPolicy` | JSON-only API: `default-src 'none'; frame-ancestors 'none'`. Server that also serves a frontend: start from `default-src 'self'; frame-ancestors 'none'` and add the sources the frontend needs. | Inline scripts and styles, third-party scripts, fonts and analytics that the policy does not list. |
| `crossOriginOpenerPolicy` | `same-origin` | Popup flows that use `window.opener` across origins (some OAuth and payment popups). Use `same-origin-allow-popups` for those. |
| `crossOriginResourcePolicy` | `same-origin`, or `same-site` when a sibling subdomain loads your resources | Other sites embedding your images, scripts or downloads. |
| `permissionsPolicy` | `camera=(), microphone=(), geolocation=()` plus any other feature you do not use | Features you disable. |

The policy applies to every response from the server. If the API and a
frontend need different policies, serve them from different hosts or set the
header in the frontend's own handler.

Not implemented: prefab does not mask CSRF tokens per response, so the usual
BREACH considerations apply to gzip-compressed responses that contain both a
secret and attacker-controlled input.

## HTTP Server Limits

One HTTP server carries plain HTTP, the Gateway, SSE and gRPC (HTTP/2, or h2c
without TLS).

| Config key | Option | Default | Meaning |
|------------|--------|---------|---------|
| `server.readHeaderTimeout` | `WithReadHeaderTimeout` | `10s` | Time allowed to send the request headers. Protects against slow-header (Slowloris) connections. |
| `server.idleTimeout` | `WithIdleTimeout` | `120s` | How long an idle keep-alive connection, or an HTTP/2 connection with no open streams, is kept. |
| `server.maxHeaderBytes` | `WithMaxHeaderBytes` | `1048576` | Maximum size of the request headers, in bytes as a whole number (`1MB` is rejected). At least `4096`: the Gateway's own loopback requests pass through the same limit. |
| `server.readTimeout` | `WithReadTimeout` | `0` (none) | Hard limit for reading a whole request, body included. |
| `server.writeTimeout` | `WithWriteTimeout` | `0` (none) | Hard limit for writing a response. |
| `server.maxMsgSizeBytes` | `WithMaxRecvMsgSize` | 4 MiB | Maximum gRPC message size. |

Durations need a unit (`10s`, `2m`); `0` turns a timeout off. A bare number, a
negative value or an unknown unit (`1d`) is rejected at startup. A key that is
present but empty is treated as not set and gets the default. Configuration
is validated before options are applied, so an invalid config value stops the
server even if an option would have replaced it.

**Read and write timeouts are off by default on purpose.** They are absolute
deadlines per request (per stream on HTTP/2), not idle timeouts. A
`writeTimeout` of `30s` ends every SSE stream (`WithSSEStream`),
server-streaming gRPC call and large download after 30 seconds, however active
it is; a `readTimeout` does the same to uploads and client-streaming calls.
Set them only if every endpoint on the server finishes within the limit.
Otherwise bound slow request bodies per handler (`http.MaxBytesReader`,
`http.NewResponseController(w).SetReadDeadline`) or at a reverse proxy.

## Signing keys

Prefab signs with three HMAC-SHA256 keys:

| Key | Config key | Environment variable | Option | Needed when |
| --- | --- | --- | --- | --- |
| Identity tokens | `auth.signingKey` | `PF__AUTH__SIGNING_KEY` | `auth.WithSigningKey` | the auth plugin is registered |
| Magic links | `auth.magiclink.signingKey` | `PF__AUTH__MAGICLINK__SIGNING_KEY` | `magiclink.WithSigningKey` | the magiclink plugin is registered |
| CSRF tokens | `server.csrfSigningKey` | `PF__SERVER__CSRF_SIGNING_KEY` | `prefab.WithCSRFSigningKey` | you use signed CSRF tokens (form posts) |

Generate each one separately and supply it through the environment or your
secret store, not a committed file:

```bash
export PF__AUTH__SIGNING_KEY="$(openssl rand -hex 32)"
export PF__AUTH__MAGICLINK__SIGNING_KEY="$(openssl rand -hex 32)"
export PF__SERVER__CSRF_SIGNING_KEY="$(openssl rand -hex 32)"
```

(Generate the values once and store them. A new key on every start logs
everyone out.)

Each of these keys, and the OAuth consent key, also has a **list form** under
a config key of its own (`auth.signingKeys`, with an S), of which the first
key signs and all verify. That is how a key is replaced without invalidating
what the previous one signed: see
[Rotating a signing key](#rotating-a-signing-key).

**The server refuses to start** when a key it needs is unusable. There is no
built-in key and no silent fallback:

- A key that is needed but **not set** is an error from `Server.Start()` (auth,
  magic link, and the OAuth server's consent key: the oauth plugin needs
  `oauth.consentSigningKey`, `oauth.WithConsentSigningKey` or the CSRF key
  above, from which it derives one; see the
  [OAuth README](../plugins/oauth/README.md#consent)).
- A key that is set but **blank** or **shorter than 32 bytes**
  (`prefab.MinSigningKeyBytes`), or that is plainly a **placeholder or a
  mistake**, is an error. For the CSRF key the error is a panic from
  `prefab.New()`, like other configuration errors; for plugin keys it is
  returned from `Server.Start()`. Exactly this is refused, beyond blank and
  short keys:
  - the sample keys prefab itself has shipped: the three `dev-only-...` values
    from the v0.6.2 sample `prefab.yaml` and the demo key in
    `examples/oauthserver` (compared without case, surrounding whitespace or
    quotes);
  - a value that was never rendered: the key is, or starts with, `${...}`,
    `$(...)`, `{{...}}`, `<%...%>`, `<...>` or `%...%`, and fewer than 12 other
    characters follow. The same characters inside a key mean nothing: a
    generated password may well contain `$(` or `{{`;
  - a key made of placeholder words and little else:
    `changeme-changeme-changeme-changeme`,
    `my-secret-key-for-testing-change-me`, `your-256-bit-secret` repeated,
    `ThisIsNotASecureKeyPleaseChangeIt`. The words (`changeme`, `secret`,
    `password`, `example`, `default`, `test`, `placeholder`, `todo`,
    `undefined`, `qwerty`, ... and padding such as `my`, `key`, `for`, `jwt`,
    `signing`; the list is `placeholderWords` in `signingkey.go`) and the
    separators between them are taken out, and the key is refused when fewer
    than 12 other characters are left. A word only matches a whole run of
    letters and digits, never part of a longer word (`exchange`, `protesting`),
    and names of environments are not in the list. So a label on a random
    value is fine (`production-<64 hex>`, `secret_<64 hex>`,
    `myapp_production_<64 hex>`), and so is a passphrase that happens to
    contain `secret` or `default`;
  - filler: more than half of the key is one byte, it has fewer than 8
    different byte values (5 for a key of decimal digits), it is a shorter
    sequence repeated (`0123456789abcdef0123456789abcdef`, a phrase written
    twice), or it is mostly an alphabet or counting sequence
    (`abcdefghijklmnopqrstuvwxyz123456`, `00112233445566778899aabbccddeeff`).

  **These checks catch placeholders and obvious mistakes. They are not a test
  of key strength.** A famous phrase, a keyboard walk, the SHA-256 of
  `password`, a hex string copied from a tutorial or a sentence you made up all
  pass if they are 32 bytes long. Nothing can tell those from a random key by
  looking at them, so generate keys with a tool: `openssl rand -hex 32` or
  `openssl rand -base64 32`.

  The checks are deliberately conservative, because a key refused by mistake
  stops a production server from starting. Keys from a random source are not
  refused in practice, in any common form: hex, base64, base64url, raw bytes,
  UUIDs, a label followed by a random value, generated passwords with symbols,
  diceware passphrases of 32 characters or more. The worst case is the
  shortest hex key (32 characters), refused about once in 30 million for
  having fewer than 8 different characters. If it happens, the error says why:
  generate another.
- An environment variable that is set but empty counts as "set but blank", so
  a secret that failed to render stops the server instead of being ignored.
- The error names the config key, the environment variable and the option, and
  never includes the key (it may quote the word or marker that gave it away,
  such as `"secret"` or `"${"`).
- Plugin keys are read when the server starts (plugin `Init`), not when
  `auth.Plugin()` or `magiclink.Plugin()` is called, so configuration loaded
  with `prefab.LoadConfigFile` after constructing the plugin is honoured. A key
  passed to `WithSigningKey` still wins over configuration.

The CSRF key is the one key that may be left unset: a server that only uses the
`X-CSRF-Protection` header does not sign anything. Without the key, signed CSRF
tokens are disabled rather than signed with a generated key (see
[CSRF Implementation](#csrf-implementation)); CSRF checks themselves stay on.
The exception is a server with the oauth plugin and no consent key of its own,
which must set the CSRF key or `oauth.consentSigningKey`.

### Rotating a signing key

A signing key can be replaced without signing users out, breaking the magic
links in their inboxes or rejecting the consent pages they have open. (CSRF
tokens are the exception: browsers that hold a token from the old key lose it
at the last step, see below.) Each key has a list form: **the first key
signs, every key in the list verifies.**

| Key | List config key | Environment (comma-separated) | Option |
| --- | --- | --- | --- |
| Identity tokens | `auth.signingKeys` | `PF__AUTH__SIGNING_KEYS` | `auth.WithSigningKeys(new, old)` |
| Magic links | `auth.magiclink.signingKeys` | `PF__AUTH__MAGICLINK__SIGNING_KEYS` | `magiclink.WithSigningKeys(new, old)` |
| CSRF tokens | `server.csrfSigningKeys` | `PF__SERVER__CSRF_SIGNING_KEYS` | `prefab.WithCSRFSigningKeys(new, old)` |
| OAuth consent forms | `oauth.consentSigningKeys` | `PF__OAUTH__CONSENT_SIGNING_KEYS` | `WithConsentSigningKeys(new, old)` on the OAuth builder |

```bash
# The list form has its own variable, with an S at the end.
export PF__AUTH__SIGNING_KEYS="5f0c...new,9a1e...old"
```

```yaml
auth:
  signingKeys: # in a file: a list, or the same comma-separated string
    - 5f0c...new
    - 9a1e...old
```

The list has a config key of its own because the existing one,
`auth.signingKey` / `PF__AUTH__SIGNING_KEY`, is and stays exactly one key:

- A comma in it is part of the key, as it always was. If the value looks like
  `<key>,<key>` (every comma-separated part would be a valid key by itself)
  the server logs a warning at startup that it is being used as one key, and
  names the plural variable. It never logs the key.
- A YAML list under it is a startup error that names the plural key. v0.7.0
  would have started with such a value, using its text form (`[5f0c... 9a1e...]`)
  as the key, which is why the list form could not share the name.
- Set one of the two forms, not both: with both set the server does not start,
  because it would not be clear which key signs.

Keys in the comma-separated form cannot contain a comma or leading or trailing
whitespace (hex and base64 keys never do).

**The procedure.** Three deployments, in this order:

1. **Add the new key after the current one** (`old,new`), moving the value
   from the singular variable to the plural one, and deploy that to every
   instance. Nothing changes yet: the old key still signs. Every instance can
   now verify the new key.
2. **Move the new key to the front** (`new,old`) and deploy. New tokens are
   signed with the new key; tokens signed with the old key are still accepted.
3. **Remove the old key** (`new`, in either variable) once nothing signed with
   it is still in use, and deploy.

How long to wait before step 3:

| Key | Wait for | Because |
| --- | --- | --- |
| Identity tokens | `auth.expiration` (24h by default), or the longer of that and `auth.delegation.expiration` | a session lasts as long as its token |
| Magic links | `auth.magiclink.expiration` | a link is good until it expires |
| OAuth consent forms | about 10 minutes | a consent form's lifetime |
| CSRF tokens | waiting does not help browsers that stay active; see below | a token is kept, and its cookie extended, for as long as its key is listed |

**CSRF tokens do not migrate.** A browser keeps the token it has: every load
of `/api/meta/config` sends the same token back and extends its cookie by 6
hours, as long as some listed key verifies it. So a browser that got its
token from the old key and keeps using the application still holds that token
at step 3, however long you wait. When the old key is removed, **each such
browser has one failed form post** (the request is refused with a CSRF error;
nothing is accepted that should not be), and gets a new token the next time it
loads `/api/meta/config`. Browsers that were idle for more than 6 hours, and
browsers that first arrived during step 2, are unaffected, as are requests
that use the `X-CSRF-Protection` header and no token. Applications whose
forms cannot tolerate that should reload the token before submitting, or
retry once after fetching a new one.

**Why the order matters.** With more than one instance, a deployment is never
instantaneous: for a while some instances run the old configuration and some
the new. If the new key went straight to the front, the instances already
deployed would sign tokens that the others cannot verify yet, and users would
be signed out, or see CSRF failures, at random depending on which instance
answered. Step 1 exists so that every instance can verify the new key before
any instance signs with it. Step 3 is separate from step 2 for the mirror
reason: remove the old key too early and whatever it signed stops working.
With a single instance, steps 1 and 2 can be one deployment.

A rotation in response to a **leaked key** is different: the point is that
what the old key signed must stop working. Replace the key outright (the new
key alone, no list) and accept that every user signs in again. A stolen
*token* does not need a new key: revoke it (logout, or `auth.Block` with its
session ID).

**What is checked at startup.** Every key in a list goes through the same
validation as a single key (see above). In addition the server does not start
when a list is empty, has an empty entry, lists the same key twice, or has
more than 8 keys (`prefab.MaxSigningKeys`; a rotation needs two). An empty
item in the comma-separated form (`"$NEW,$OLD"` with `NEW` unset) is refused,
not skipped: skipping it would quietly make the old key the signing key. No
magic-link key may be an identity token key, in any position of either list.
With [ephemeral keys](#ephemeral-keys-for-development-and-tests) a key that is
not set is still replaced by one random key.

**Upgrade every instance before configuring a list, and before rolling
back, put the key back in the singular variable.** v0.7.0 does not know the
plural keys and ignores them. Tokens themselves are compatible in both
directions, so upgrading with the key you already have (in the singular
variable) is safe to do instance by instance. What a v0.7.0 instance does
when only the plural key is set, for example after a rollback in the middle
of a rotation:

| Key | v0.7.0 with only the plural key set |
| --- | --- |
| `auth.signingKeys` | does not start: "the identity token signing key is not set" |
| `auth.magiclink.signingKeys` | does not start: "the magic-link signing key is not set" |
| `server.csrfSigningKeys` | starts **without a CSRF key**: signed CSRF tokens are disabled (a startup warning says so), `/api/meta/config` returns no token and form posts that rely on one are refused; requests with the `X-CSRF-Protection` header keep working |
| `oauth.consentSigningKeys` | with `server.csrfSigningKey` set, starts and derives the consent key from that, so consent pages rendered by other instances are shown again instead of being accepted; with no CSRF key either, does not start |

None of these accepts anything it should not, and the two keys that protect
sessions fail at startup, where a deploy notices. (With the development-only
`server.ephemeralSigningKeys` opt-in, v0.7.0 generates random keys instead.)
To roll back cleanly, set each singular variable to the key that currently
signs (the first of the list) before deploying v0.7.0; tokens signed with the
other key then fail on those instances, as they would after step 3.

**Key IDs.** Identity tokens and magic-link tokens name the key that signed
them in the JWT `kid` header. The ID is the first 8 bytes of
`HMAC-SHA256(key, "prefab/signing-key-id/v1")`, base64url encoded. It is
derived from the key, so there is nothing to configure and every instance
computes the same one, and it is the output of a keyed function, so it tells
someone without the key no more than a token's own signature does. It is not
secret: it is in every token, and shows that two tokens were signed with the
same key. The `kid` is a hint for choosing the key, never a reason to accept
a token. When a token is verified:

- a `kid` that is the ID of a configured key selects that key, and the token
  is checked against it and no other: a token whose `kid` names one
  configured key but that was signed with another is refused;
- a token without a `kid` (issued by v0.7.0 or earlier) is checked against
  each configured key in turn;
- so is a token whose `kid` prefab did not derive, or that is not a string.
  An application that signs tokens itself with `auth.SigningKeyFromContext`
  and a library that sets its own `kid` was accepted by v0.7.0, and still is.
  A token that names a key that has since been removed fails like any token
  with an invalid signature, because no configured key verifies it;
- HS256 remains the only algorithm accepted, and every check on the claims
  (expiry, issuer, audience, token type, `sub`, `jti`, revocation) applies
  whichever key verified the token.

CSRF tokens and consent forms have no header to carry an ID and keep their
v0.7.0 format; they are checked against each configured key. Either way,
verifying costs at most one HMAC per configured key, and there are at most 8.

**Code that handles the keys itself.** `auth.SigningKeyFromContext` and
`prefab.CSRFSigningKeyFromContext` return the first key, the one that signs.
Code that verifies should accept every listed key: use
`auth.ParseIdentityToken` for identity tokens, and for CSRF tokens
`prefab.VerifyCSRFWithKeys` / `prefab.VerifyCSRFTokenWithKeys` with
`prefab.CSRFSigningKeysFromContext(ctx)`. A handler that sets the CSRF cookie
itself should call
`prefab.SendCSRFTokenWithKeys(ctx, prefab.CSRFSigningKeysFromContext(ctx))`.
`prefab.SendCSRFToken(ctx, key)` still works: it keeps the browser's token
when the given key or any of the server's keys verifies it, and replaces a
token that none of them verifies (v0.7.0 sent any cookie value back as it
was).

Plugins that sign with their own keys can offer the same: read the key with
`prefab.ConfigSigningKeys`, validate it with `prefab.ResolveSigningKeys`, sign
with the first key and verify with all of them. A plugin that derives its key
from the CSRF key should derive one from each of
`prefab.CSRFSigningKeysFromContext(ctx)`.

### Ephemeral keys for development and tests

For local development and tests, opt in to random per-process keys with one
switch:

```go
s := prefab.New(
    prefab.WithEphemeralSigningKeys(), // development only
    prefab.WithPlugin(auth.Plugin()),
)
```

or in configuration:

```yaml
server:
  ephemeralSigningKeys: true # development only
```

With the opt-in, every signing key that is not set (CSRF, identity token, magic
link) gets its own random key for the life of the process, and a warning is
logged through the server's logger for each one. Sessions, CSRF tokens and magic
links do not survive a restart and do not work across instances. Keys that are
set are still validated: the opt-in never makes a weak key acceptable.

**The opt-in is refused unless `address` is a loopback address**: an `http` or
`https` URL for `localhost`, a name under `.localhost`, `127.0.0.0/8` or
`[::1]`. With any other address `prefab.New()` panics, whether or not a key
would have been generated, and the error lists the keys to set. That is what
keeps it out of a deployed environment. The default `address` is
`http://localhost:8000`, so tests that do not configure one are unaffected;
tests that set a public `address` must set signing keys as well.

The sample `prefab.yaml` in the prefab repository does not set the opt-in. The
examples pass `prefab.WithEphemeralSigningKeys()` in code, and prefab's own
tests enable it per package.

Plugins that sign with their own keys should call `prefab.ResolveSigningKey`
(or `prefab.ResolveSigningKeys`, for a key that can be rotated) from `Init`,
which applies the same rules and honors the opt-in.

In tests that call handlers without a server, `auth.WithSigningKeyForTest(ctx)`
(also applied by `auth.WithIdentityForTest` and
`auth.WithIdentityExtractorsForTest`) adds a random per-process key to the
context. Outside of those helpers, `auth.IdentityToken` and
`auth.ParseIdentityToken` return `auth.ErrNoSigningKey` for a context with no
key.


## Authentication Security

When using authentication plugins, follow these security practices:

1. **Use strong signing keys**: see [Signing keys](#signing-keys). The server
   does not start without them.

2. **Set appropriate token expiration**:
   ```yaml
   auth:
     expiration: 1h  # Short-lived tokens for sensitive operations
   ```
   The default is 24h. A value under one second, or one that does not parse,
   stops the server at startup. Always write a unit: a bare `3600` is 3600
   nanoseconds, not an hour, and is refused for that reason.

   **Bind tokens to the service.** Identity tokens are issued with the server
   `address` as issuer (`iss`) and, by default, as audience (`aud`), and are
   only accepted when both match exactly. Services that share a signing key
   and would otherwise share an audience (the same `address`, or one set
   explicitly) accept each other's tokens; give each its own audience:
   ```yaml
   auth:
     audience: billing-api   # or auth.WithAudience("billing-api")
   ```
   An audience that is set but blank (`PF__AUTH__AUDIENCE=`) stops the server
   at startup, as a blank signing key does; leave it unset for the default.

   A token must also carry a subject (`sub`) and an ID (`jti`), which is what
   revocation keys on; tokens where either is missing or blank are rejected,
   and so is an ID in the `magiclink:` namespace, which the magiclink plugin
   uses for its own blocklist records.

   Every reason an identity token is refused (bad signature, expired, revoked,
   wrong issuer or audience, missing claims) is reported as `Unauthenticated`
   (HTTP 401). `auth.ErrInvalidToken` carried `InvalidArgument` (HTTP 400)
   before v0.7.0.

3. **Share the token blocklist between instances.** Logout revokes every
   identity token the request presents (the session cookie and an
   `Authorization: Bearer` token) by adding its ID to a blocklist that is
   checked on every request, and keeps the entry until every token for that
   session has expired. Out of the box the blocklist is in memory: revocations apply to one process and are
   lost on restart (a startup warning says so). With more than one instance,
   register a storage plugin backed by a shared database, or pass your own
   implementation to `auth.WithBlocklist`:
   ```go
   s := prefab.New(
       prefab.WithPlugin(storage.Plugin(store)),
       prefab.WithPlugin(auth.Plugin()),
   )
   ```
   If a token cannot be revoked, `Logout` retries briefly and then returns
   `Unavailable` (HTTP 503) without clearing the cookie or redirecting: the
   client still holds the token and can retry, and success is never reported
   while a presented token is still valid. With nothing to revoke (no token,
   or one that is expired or not valid for this server) logout clears the
   cookie and succeeds, so it is safe to repeat. A token is never accepted
   when its revocation cannot be checked: `auth.IsBlocked` and
   `auth.ParseIdentityToken` return `auth.ErrNoBlocklist` on a context that
   has no blocklist.

   A custom `auth.Blocklist` must make `Block` atomic per key and should
   expire entries at the `expiresAt` it is given; see the GoDoc. When revoking
   a session from application code, compute that time with
   `auth.RevocationExpiry(ctx, tokenExpiry)`: a session can hold a newer token
   with the same ID and a later expiry (an application that reissues tokens to
   refresh a session), so the entry has to last one full token lifetime from
   now, not just until the token in hand expires. Two limits remain. Revoking
   an admin's token does not revoke tokens that admin obtained through
   `AssumeIdentity`; those expire on their own (`auth.delegation.expiration`).
   And a token issued for an already revoked session ID *after* the blocklist
   entry has expired is valid: do not reissue tokens for a session that has
   logged out.

   Expired entries are removed in the background. A blocklist that implements
   `auth.BlocklistPurger` (the storage-backed one does) is purged about 30
   seconds after startup and then about once an hour, with jitter so that
   instances do not all run at once, never while handling a request, and the
   loop stops when the server shuts down. Each run of the storage-backed
   blocklist deletes at most 1000 entries; a backlog is worked off by further
   runs about a minute apart. Failures are logged and retried at the next run.

   Records written by 0.6.x have no expiry and are never purged. Once every
   token that was valid when you upgraded has expired (the statements below
   keep two days, enough for the default 24h `auth.expiration`; use a longer
   interval if yours is longer) they can be deleted by hand:
   ```sql
   -- SQLite
   DELETE FROM prefab_blocked_tokens
   WHERE json_extract(CAST(value AS TEXT), '$.ExpiresAt') IS NULL
     AND created_at < datetime('now', '-2 days');

   -- Postgres
   DELETE FROM prefab_blocked_tokens
   WHERE value->'ExpiresAt' IS NULL
     AND created_at < NOW() - INTERVAL '2 days';
   ```
   The table name assumes the default `prefab_` prefix (and, for Postgres, a
   schema on the search path).

   **Magic links are single use.** Redeeming a link records its ID in the
   same blocklist until the link expires, and only the request that records it
   is logged in; a replayed or concurrent second request is rejected. If the
   redemption cannot be recorded, the login fails. The guarantee is as wide as
   the blocklist: per process with the in-memory default, across instances with
   a shared one. With the in-memory default a restart also forgets which links
   were redeemed, so a redeemed link that has not expired yet works again
   after one; a stored blocklist does not have that gap. Magic-link tokens and
   identity tokens are typed differently and signed with different keys (the
   server refuses to start if `auth.magiclink.signingKey` is the same HMAC key
   as `auth.signingKey`, which includes the same bytes with trailing NULs), so
   neither is accepted in place of the other. Keep `auth.magiclink.expiration`
   short.

   **Magic links are redeemed by POST, never by GET.** Mail scanners, link
   previews and browser prefetchers fetch the links in a message; a
   single-use link that logged in whoever fetched it would be spent before
   the user clicked. The emailed link therefore opens a confirmation page
   served by the plugin (`/api/auth/magiclink/confirm?token=...`) with a
   "Sign in" button. Fetching the page changes nothing; submitting its form
   redeems the link, sets the identity cookie and redirects to the path of
   the server `address`. The page has no script, is sent with `no-store`,
   `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` and a
   `Content-Security-Policy` that allows only its own inline style and a form
   post to the same origin. `GET /api/auth/login?provider=magiclink&creds[token]=...`
   is rejected and leaves the link unused.

   The POST must come from the page, in the browser the page was shown in.
   Otherwise a page on another site could submit an attacker's own link and
   sign the visitor in to the attacker's account (login CSRF). Two checks
   apply:

   - The page sets a random cookie and repeats its value in a hidden form
     field, and the POST is redeemed only when the two match. This is checked
     on every POST. The cookie is `HttpOnly`, `SameSite=Strict` and lasts ten
     minutes. When cookies are `Secure` it is named `__Host-pf-ml-confirm`
     with `Path=/` (the prefix requires that path, and is what stops a sibling
     subdomain from planting a cookie it knows the value of); on a plain-http
     development server it is `pf-ml-confirm` with `Path` set to the
     confirmation page. A POST without a matching cookie redeems nothing and
     shows the page again, with a new cookie: a user who left the page open
     too long presses the button once more, and a visitor sent there by
     another site sees whose account the link is for.
   - The POST is refused outright when the browser reports that it came from
     somewhere else: `Sec-Fetch-Site` other than `same-origin`, or, where
     that header is absent, an `Origin` that is not the scheme and host of
     the server `address` (or that scheme and the host the request was sent
     to). An absent or `null` `Origin` proves nothing either way, which is
     why the cookie is always required.

   If the page is reached through a host other than `address`, set `address`
   to the public URL: the scheme is always taken from it.

   If you pass `redirect_uri` when requesting the link, the email points at
   your frontend with the token in a `token` query parameter, and the same
   rule is yours to keep: exchange the token with a `POST` to
   `/api/auth/login` when the user presses a button, never from a GET link
   or a GET request, and then remove the token from the address bar with
   `history.replaceState`. A frontend that posts the token as soon as its
   page loads is still exposed to scanners that run scripts.
   `examples/magiclinkauth/static/index.html` shows the pattern.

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

## Error Messages

Error text often describes the server's internals: database driver errors,
table and constraint names, file paths, responses from upstream services.
Prefab does not send it to clients. For every response path (native gRPC, the
gRPC Gateway and JSON handlers) the message is chosen by
`errors.ClientStatus`:

- Errors with a server-fault code (`Unknown`, `Internal`, `DataLoss`,
  `Unavailable`, `DeadlineExceeded`) and plain Go errors are reported with a
  generic message such as `internal error`.
- Errors with any other code show the message you authored for clients: the
  text passed to `errors.NewC` or `errors.Codef`, and prefixes added with
  `errors.WrapPrefix`, **while the error had a client-facing code**. They never
  show the text of an error they wrap, a `Codef` message that uses `%w`, or
  text added with `Append`. If nothing was authored for clients the client
  gets a generic message for the code, such as `not found`.
- Text written for an error with a server-fault code or no code
  (`errors.New`, `errors.Errorf`, `errors.NewC(..., codes.Internal)`, a
  `WrapPrefix` around a plain error) describes the server. It stays hidden if
  the error is later given a client-facing code with `WithCode`, `NewC` or
  `Wrap`; only a prefix or presentable message added after that is shown.
- A message set with `WithUserPresentableMessage` is always shown.
- `status.Error` values pass through when their code is client-facing and are
  made generic otherwise.
- `context.DeadlineExceeded` and `context.Canceled`, bare or wrapped with
  `%w`, are reported as `DeadlineExceeded` (504) and `Canceled` (499) with a
  generic message.
- `google.rpc.DebugInfo` details are removed from every status, including
  client-coded statuses received from other services. Other details are sent
  as attached.

```go
// Client sees: {"code": 13, "codeName": "INTERNAL", "message": "internal error"}
return nil, errors.WrapPrefix(dbErr, "storage error", 0).WithCode(codes.Internal)

// Client sees "not found": nothing was written for the client.
return nil, errors.Wrap(dbErr, 0).WithCode(codes.NotFound)

// Client sees `no user "42"`.
return nil, errors.Codef(codes.NotFound, "no user %q", id)

// Client sees "user lookup": the prefix was added after the code.
return nil, errors.WrapPrefix(errors.WithCode(dbErr, codes.NotFound), "user lookup", 0)

// Client sees "Could not save your changes, please retry".
return nil, errors.Wrap(dbErr, 0).WithCode(codes.Internal).
    WithUserPresentableMessage("Could not save your changes, please retry")
```

The full error, with its stack trace and log fields, is logged on the server
for every failed request, in one entry. When the client was sent something
other than the error's own text, that entry also has an
`error.client_message` field with what the client received.

A panic in a unary or streaming gRPC handler is recovered, logged with its
stack, and reported as `Internal` with the fixed message
`internal server error` (see [Streaming RPCs and SSE](#streaming-rpcs-and-sse)).
SSE endpoints relay the status of the gRPC stream behind them, so they are
subject to the same rules.

During local development you can return the full error text to clients with
`server.exposeErrorDetails: true` (or `prefab.WithExposeErrorDetails(true)`).
It applies to native gRPC, gRPC Gateway and JSON handler responses, and also
stops `DebugInfo` details being removed. It does not apply to the upload
plugin's plain-text responses or to the fixed `Internal Server Error`
responses of prefab's HTTP middleware. Prefab logs a warning at startup when
it is on. Never enable it in production.

## TLS Configuration

Prefab's built-in TLS config sets only the protocol versions and ALPN, and
otherwise inherits Go's defaults.

```yaml
server:
  tls:
    certFile: ./certs/cert.pem
    keyFile: ./certs/key.pem
    # minVersion: "1.2"   # only for clients that cannot do TLS 1.3; default "1.3"
```

```go
prefab.New(
    prefab.WithTLS("./certs/cert.pem", "./certs/key.pem"),
    // prefab.WithTLSMinVersion(tls.VersionTLS12), // only for TLS 1.2 clients
)
```

The minimum version is TLS 1.3 by default. A client that can only speak
TLS 1.2 fails the handshake: the server answers its ClientHello with a fatal
`protocol_version` alert, which clients report along the lines of
`remote error: tls: protocol version not supported` (Go) or
`tlsv1 alert protocol version`, SSL alert number 70 (OpenSSL, and curl as
error 35). No request reaches the application, so there is no request log; Go's
`net/http` writes a line to the standard logger, for example
`http: TLS handshake error from <addr>: tls: client offered only unsupported versions: [303 302 301]`.
The list is what that client offered, so it differs between clients (`[303]`
for one pinned to TLS 1.2; `303` is TLS 1.2).

To keep accepting TLS 1.2, set `server.tls.minVersion: "1.2"` or
`prefab.WithTLSMinVersion(tls.VersionTLS12)`. The server then logs a warning at
startup. The `tls.version` field of the request log (see
[below](#checking-the-negotiated-key-exchange)) shows whether TLS 1.2 is still
in use and for which methods. It does not say who the client is: the request
log does not identify callers, and for calls through the Gateway its peer
address is the Gateway's loopback connection. To identify them, read
`prefab.TLSInfoFromContext` in an interceptor or handler and log it next to
whatever identifies a client in your application (the authenticated identity,
an API key id, your own request logging).

Versions below 1.2 cannot be enabled; with TLS on, the server refuses to
start. The setting is not checked when TLS is off, and `WithTLSMinVersion(0)`
keeps the default. The option takes precedence over the config key.

Quote the value in YAML (`minVersion: "1.2"`). An unquoted number is read as a
float, so `minVersion: 1.20` is the number 1.2 and accepts TLS 1.2 without
saying so, just as `1.30` means 1.3.

The Gateway's own loopback connection to the gRPC server always requires
TLS 1.3, whatever minimum is configured for clients.

The minimum applies to every TLS connection that ends at prefab. Behind a
proxy or load balancer that terminates TLS and forwards plain HTTP, it does
not apply to anything: the proxy decides what clients may negotiate. Behind
one that re-encrypts to a prefab server with TLS enabled, it applies to the
proxy's backend connection, so the proxy must support TLS 1.3 towards its
backends (or prefab must be set to `"1.2"`), and it still says nothing about
the clients' connections to the proxy.

**Post-quantum key exchange.** Since Go 1.24 the default key exchange groups
include the hybrid post-quantum group `X25519MLKEM768`, so servers and clients
built on prefab negotiate it automatically, but **only on TLS 1.3
connections**. With `minVersion: "1.2"`, a client that negotiates TLS 1.2 gets
a classical key exchange, which is exposed to "harvest now, decrypt later".
The default minimum rules that out; it does not by itself guarantee a hybrid
exchange, because a TLS 1.3 client that offers no hybrid group still gets a
classical one. Certificates (RSA/ECDSA) remain classical either way.

Prefab does not expose `CurvePreferences` or `CipherSuites`: leaving them unset
is what keeps Go's maintained defaults, including the hybrid group, in effect.
If your application builds its own `tls.Config` (for outbound clients, or a
custom listener), do not set `CurvePreferences` unless you have to: setting it
without including `tls.X25519MLKEM768` silently disables the hybrid key
exchange.

### Checking the negotiated key exchange

Nothing fails when a connection falls back to a classical key exchange, so
prefab reports what each connection it terminates actually negotiated.

**In logs.** The request log of every gRPC call (the `finished call` line of
the logging interceptor, for unary and streaming methods, called directly or
through the Gateway or SSE) carries two more fields:

| Field | Values |
| --- | --- |
| `tls.version` | `1.3` or `1.2` |
| `tls.group` | the key exchange group as `crypto/tls` names it: `X25519MLKEM768`, `SecP256r1MLKEM768` or `SecP384r1MLKEM1024` for a hybrid post-quantum exchange; `X25519`, `CurveP256`, `CurveP384` or `CurveP521` for a classical one; `none` for a TLS 1.2 connection with a legacy RSA key exchange |

```json
{"logger":"/myapp.Service/Get","msg":"finished call with code OK","tls.version":"1.3","tls.group":"X25519MLKEM768"}
```

(Abridged: the other fields of the request log are unchanged.)

To find the clients that do not get a hybrid key exchange, search the request
logs for a `tls.group` that does not contain `MLKEM`, or a `tls.version` of
`1.2`.

No log line is added: the fields ride on the request log prefab already
writes, and a connection that completes a handshake without sending a request
logs nothing, as before. Failed handshakes are not reported by this mechanism
(Go's `net/http` writes them to the standard logger, also as before).

**In code.** `prefab.TLSInfoFromContext` returns the same values in handlers
and interceptors:

```go
if info, ok := prefab.TLSInfoFromContext(ctx); ok && !info.HybridPostQuantum() {
    // info.Version (tls.VersionTLS13), info.Group (tls.X25519), or by name:
    // info.VersionName() == "1.3", info.GroupName() == "X25519"
}
```

It works in gRPC handlers and interceptors and, with `r.Context()`, in HTTP
handlers. For a call that came through the Gateway or SSE it describes the
client's connection, not the Gateway's own loopback connection to the gRPC
server. `HybridPostQuantum` is about the key exchange only; the certificate is
classical either way.

Limits:

- The values describe the TLS connection that ends at prefab, which is the
  client's own connection only when nothing terminates TLS in front of it.
  Behind a TLS-terminating proxy or load balancer, the proxy decides the key
  exchange with the client and prefab cannot see it; check the proxy's own
  logs. If the proxy forwards over plain HTTP, nothing is reported (`ok` is
  false, and the log fields are absent). If it re-encrypts to a prefab server
  that has TLS enabled, the values are those of the proxy's connection to
  prefab, and say nothing about the client.
- A direct gRPC client that sends the reserved `prefab-gateway-tls` metadata
  key reports nothing for that call. The key belongs to the Gateway's loopback
  connection, is removed from every request and cannot be allow-listed with
  `server.incomingHeaders`.
- The fields are on the gRPC request log. Plain HTTP handlers
  (`WithHTTPHandler`) have no request log of their own; use
  `TLSInfoFromContext` there.
- A request served on a resumed TLS session reports the group of the
  handshake that resumed it (TLS 1.3) or of the original session (TLS 1.2).
- Outbound connections the application makes (databases, SMTP, HTTP clients)
  are not covered; read `tls.ConnectionState.CurveID` on those yourself.

## Cryptography Roadmap and Post-Quantum Readiness

This section tracks the crypto hardening work of
[issue #51](https://github.com/dpup/prefab/issues/51): what has shipped, what
in prefab is and is not resistant to an attacker with a large quantum computer,
and what is left as future work. It describes prefab v0.7.0, plus the
unreleased changes marked as such in the table, built with the Go toolchain in
`go.mod` (Go 1.26).

### Status

| Item | Status |
| --- | --- |
| TLS defaults are not narrowed: `safeTLSConfig` leaves `CurvePreferences` and `CipherSuites` unset, guarded by `TestSafeTLSConfig` | Shipped in 0.6.2 |
| Identity and magic-link token parsing accepts HS256 only (`jwt.WithValidMethods`) | Shipped in 0.6.2 |
| Postgres examples show `sslmode=verify-full` | Shipped in 0.6.2 |
| Signing keys shorter than 32 bytes (`prefab.MinSigningKeyBytes`) | Warning in 0.6.2; a startup error in 0.7.0, together with blank keys and obvious placeholders, and there is no generated fallback key (see [Signing keys](#signing-keys)) |
| `go` directive at Go 1.26, which enables the `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` hybrid key exchanges by default | Shipped in 0.7.0 |
| Google OAuth `state` is signed with a key derived from the client secret (HKDF-SHA256 with a fixed label), not with the secret itself | Shipped in 0.7.0 |
| Argon2id is the default password hasher (`pwdauth.DefaultHasher`); bcrypt hashes still verify and are replaced on the next login when the account store implements `pwdauth.PasswordUpdater` | Shipped in 0.7.0 |
| `gopkg.in/gomail.v2` replaced by `github.com/wneessen/go-mail`; mail is only sent over verified TLS unless `email.smtp.requireTLS` is `false` | Shipped in 0.7.0 |
| The negotiated TLS version and key exchange group are reported for connections prefab terminates: `tls.version` and `tls.group` on the request log, and `prefab.TLSInfoFromContext` | Unreleased, planned for 0.8.0 |
| TLS 1.3 is the default minimum for TLS prefab terminates; TLS 1.2 is an opt-in (`server.tls.minVersion: "1.2"`, `prefab.WithTLSMinVersion(tls.VersionTLS12)`) | Unreleased, planned for 0.8.0 |
| HS256 stays the default for identity tokens | Decided, see below |
| Signing key rotation: every signing key has a list form (the first key signs, all verify), and identity and magic-link tokens carry a `kid` (see [Rotating a signing key](#rotating-a-signing-key)) | Unreleased, planned for 0.8.0 |
| Signer/verifier interface for identity tokens (`auth.TokenSigner`, `auth.WithTokenSigner`), with HS256 as the default implementation | Unreleased, planned for 0.8.0 |
| Opt-in asymmetric signing as an implementation of that interface, with a post-quantum algorithm as the target | Future work, not scheduled |

Related hardening that shipped in 0.7.0 outside the issue's list:

- `server.tls.minVersion` and `prefab.WithTLSMinVersion` let a deployment
  choose the minimum TLS version. In 0.7.0 the default minimum is TLS 1.2; the
  next release makes it TLS 1.3 (see the table above).
- Identity tokens are bound to an audience (`auth.audience`,
  `auth.WithAudience`; the default is the server `address`) and must carry
  `sub` and `jti`. Magic-link tokens carry the JWT type `magiclink+jwt`, so the
  two kinds of token cannot stand in for each other, and the magiclink plugin
  refuses to start when one of its keys is also an identity token key.
- Tokens are revocable out of the box: the auth plugin always has a blocklist
  (in memory unless a storage plugin or `auth.WithBlocklist` supplies a shared
  one), and logout fails rather than reporting success when a token could not
  be revoked.
- The OAuth server hands a `TokenStore` the SHA-256 digest
  (`oauth.TokenDigest`) of each authorization code, access token and refresh
  token instead of the value, and client secrets can be stored hashed
  (`oauth.HashClientSecret`).

### What is and is not quantum-safe

**Quantum-safe today**

- Everything prefab signs itself is symmetric. Identity tokens and magic-link
  tokens are JWTs signed with HS256 (HMAC-SHA256, the only algorithm prefab
  accepts when parsing them). CSRF tokens, Google OAuth `state` and OAuth
  consent forms are authenticated with HMAC-SHA256. Prefab's own code contains
  no RSA or elliptic-curve signatures, which are the algorithms a quantum
  computer breaks. Symmetric keys lose strength to quantum search but are not
  broken, which is one more reason signing keys must be random and at least 32
  bytes.
- What prefab stores instead of secrets is hashed, not encrypted or signed:
  passwords with Argon2id (or bcrypt, for hashes not yet migrated), OAuth
  codes and tokens as SHA-256 digests of random values. Hashes are in the same
  position as symmetric keys.
- TLS 1.3 key exchange, **under conditions**. Prefab's own TLS config leaves
  `CurvePreferences` unset, so Go's defaults apply: the hybrid
  `X25519MLKEM768` exchange is enabled by default since Go 1.24, and Go 1.26
  adds `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` (the `crypto/tls` sections
  of the [Go 1.24](https://go.dev/doc/go1.24) and
  [Go 1.26](https://go.dev/doc/go1.26) release notes; `defaultCurvePreferences`
  in `crypto/tls/defaults.go` of the Go 1.26 toolchain). A connection actually
  uses a hybrid exchange only when all of the following hold:
  - prefab terminates the TLS connection itself (`server.tls.certFile` /
    `prefab.WithTLS`), rather than a proxy or load balancer in front of it;
  - the connection is TLS 1.3 and the peer offers one of the hybrid groups
    (whether it does depends on the client's TLS library and its version);
  - the process does not run with `GODEBUG=tlsmlkem=0`, which removes every
    hybrid group from Go's defaults, or `GODEBUG=tlssecpmlkem=0`, which removes
    the two added in Go 1.26 and leaves `X25519MLKEM768`;
  - for a `tls.Config` the application builds itself (its own listeners and
    outbound clients, which prefab does not configure), `CurvePreferences` is
    unset or lists a hybrid group.

  Nothing fails when a condition does not hold: the handshake quietly uses a
  classical key exchange. To check what your clients actually get, read the
  `tls.version` and `tls.group` fields of the request log or call
  `prefab.TLSInfoFromContext`; see
  [Checking the negotiated key exchange](#checking-the-negotiated-key-exchange).

**Not quantum-safe today**

- TLS 1.2 connections. The hybrid key exchanges exist only in TLS 1.3, so a
  peer that negotiates TLS 1.2 gets a classical key exchange, which is exposed
  to "record now, decrypt later". Prefab refuses TLS 1.2 by default; this
  applies to deployments that opt back in with `server.tls.minVersion: "1.2"`
  (or `prefab.WithTLSMinVersion(tls.VersionTLS12)`), and to prefab 0.7.0 and
  earlier, where TLS 1.2 was accepted by default. See
  [TLS Configuration](#tls-configuration).
- TLS 1.3 connections with a peer that offers no hybrid group. Requiring
  TLS 1.3 does not require a hybrid key exchange: such a peer connects with a
  classical one. The `tls.group` field of the request log shows it.
- TLS certificates. Server authentication uses the RSA or ECDSA certificates
  that certificate authorities issue today, whatever the key exchange. Building
  on a current Go release therefore does not make a deployment "post-quantum
  secure": it protects the confidentiality of recorded TLS 1.3 traffic, not
  authentication. Prefab does not generate or pin certificates, so this can
  only change with the certificates a deployment is issued and the toolchain
  prefab is built with: Go 1.26, the version in `go.mod`, has no ML-DSA support
  in `crypto/x509` or `crypto/tls` (the
  [Go 1.27 release notes](https://go.dev/doc/go1.27) list it as new there).
- Anything outside prefab: tokens signed by third parties with their own
  asymmetric keys (for example Google ID tokens), and a TLS-terminating proxy
  in front of the server, which decides the key exchange for client
  connections.

### Decisions

- **HS256 stays the default for identity tokens.** It is a MAC, so it is not
  affected by quantum attacks on signatures, and moving to RS256 or ES256 would
  be a step backwards on that axis. Its limitation is that every verifier holds
  the signing key, so tokens can only be verified by services you trust to
  issue them. Services that share a key should each set their own
  `auth.audience`, so that a token issued for one is not accepted by another.

- **Identity tokens are signed and verified through an interface,
  `auth.TokenSigner`.** The default implementation is HS256 over the keys in
  `auth.signingKey`; `auth.WithTokenSigner` supplies another, for a key held
  in a KMS or, later, another algorithm. The interface covers the signature
  and nothing else: it turns claims into a compact JWT and a presented JWT
  back into claims, choosing the algorithm and key from its own configuration.
  Expiry, issuer, audience, token type, `sub`, `jti`, `auth_time`, the
  delegation claims and revocation are checked by prefab after the signer
  returns, whatever the implementation, so replacing the signer cannot switch
  any of them off. Prefab ships no asymmetric implementation.

### Future work

None of the following is scheduled or implemented.

- **Opt-in asymmetric signing**, for third parties to verify tokens without
  the shared key. The seam for it exists (`auth.TokenSigner`, above), so it
  will be an implementation of that interface rather than a second hardcoded
  algorithm. The long-term target is ML-DSA (FIPS 204), or a
  hybrid of a classical and a post-quantum signature during the transition;
  RS256 and ES256 would be interim choices at most and never the default. Go
  1.26 has no public ML-DSA package (`crypto/mldsa` is new in Go 1.27, per its
  release notes), and prefab will not adopt an algorithm before its JWT library
  supports it in a tagged release.
- **Post-quantum certificates.** Nothing for prefab to implement: it follows
  from moving the `go` directive to a release whose `crypto/tls` supports
  ML-DSA and from certificate authorities issuing such certificates.
- **A stock HS256 signer for applications to wrap.** An application that
  moves to its own `auth.TokenSigner` cannot yet ask prefab for the default
  one, to keep verifying the tokens it issued before the switch; changing the
  signer therefore signs users out, as changing the key once did.

### What to do now: keep tokens short-lived and revocable

A bearer token is as valuable as its remaining lifetime, whoever obtains it and
however.

- Keep `auth.expiration` as short as your application tolerates. When neither
  the key nor `auth.WithExpiration` is set, identity tokens last 24 hours. The
  sample `prefab.yaml` in this repository sets `720h` (30 days), which should
  not be copied to production. A lifetime under one second, which includes a
  bare number such as `3600` (read as nanoseconds), stops the server at
  startup. There is no refresh flow for identity tokens, so expiry means
  signing in again.
- Share the blocklist between instances. Logout revokes the identity token,
  and revoked tokens are rejected on every request, but with the built-in
  in-memory blocklist a revocation holds only in the process that recorded it
  and is lost when it restarts (a startup warning says so). Register a storage
  plugin on a shared database or pass `auth.WithBlocklist`. The remedy of last
  resort for a stolen token is still replacing `auth.signingKey` outright,
  which signs everyone out; a planned change of key no longer has to (see
  [Rotating a signing key](#rotating-a-signing-key)).
