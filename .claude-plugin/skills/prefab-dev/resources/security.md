# Security Best Practices

## CSRF Protection

Use proto options to control CSRF protection:

```protobuf
rpc CreateResource(Request) returns (Response) {
  option (csrf_mode) = "on";
  option (google.api.http) = {
    post: "/api/resources"
    body: "*"
  };
}
```

Clients get the CSRF token from `/api/meta/config`. The token cookie is named
`__Host-pf-ct` on HTTPS deployments and `pf-ct` on http://localhost; server code
can call `prefab.CSRFCookieName(ctx)`.

## Cookies

- Identity cookie: `__Host-pf-id` (HTTPS) / `pf-id` (http://localhost), `HttpOnly`, `SameSite=Lax`.
- CSRF cookie: `__Host-pf-ct` (HTTPS) / `pf-ct` (http://localhost), `SameSite=Lax`.
- Cookies are `Secure` with the `__Host-` prefix when `address` is `https://`, the
  server terminates TLS itself, or `server.security.secureCookies: true` is set.
  They are non-Secure only for an `http://localhost`-style `address` or an explicit
  `server.security.secureCookies: false`.
- Any other setup (e.g. `address: http://app.example.com` without TLS) fails
  closed: cookies are `Secure` and a startup warning names
  `server.security.secureCookies`. Browsers do not store them over plain http, so
  set `address` to the public https URL, or set `secureCookies` explicitly.
- `address` left at the localhost default behind a proxy that does not send
  `X-Forwarded-Proto: https` still yields non-Secure cookies (prefab only logs a
  warning). Always set `address` in production.
- A secure deployment ignores cookies with the un-prefixed names (cookie-tossing defense).
- Never read cookie names as string literals in server code: use
  `auth.IdentityCookieName(ctx)` / `prefab.CSRFCookieName(ctx)`.
- Everything under `/api/auth/` and `/api/meta/` (errors included) and any other
  gateway response that sets a cookie is sent with `Cache-Control: no-store`. Use `serverutil.SendNoStore(ctx)` (GRPC) or
  `serverutil.SetNoStore(w)` (HTTP) for your own user-specific responses.

Google server-side login is bound to the browser that started it by a 5 minute
`HttpOnly` cookie (`__Host-pf-google-oauth`, or `pf-google-oauth` on
http://localhost) that also holds the PKCE verifier. When starting the login
with `fetch`, pass `credentials: 'include'` so the cookie is stored; only the
most recently started login per browser can complete (another site can cancel
a login in progress by making the browser start a new one; it cannot do more
than that). Send a Google `idtoken` with `POST`, never `GET`: over HTTP anything
but a plain `POST` is rejected.

```yaml
# Behind a TLS-terminating proxy
address: https://app.example.com
# or, when address cannot be https:
server:
  security:
    secureCookies: true
```

CSRF modes: `"auto"` (default; checks non-safe HTTP methods that arrive through
the Gateway), `"on"` (always), `"off"` (never).

Clients pass the check in one of two ways:

- XHR/fetch: send the header `X-CSRF-Protection: 1`. The value must be exactly
  `1`.
- Forms and navigations: pass the token from `/api/meta/config` (or the `pf-ct`
  cookie) in the `csrf-token` query parameter.

Rules to follow:

- The header check relies on CORS. A same-origin frontend needs no CORS config.
  A frontend on another origin must list `x-csrf-protection` in
  `server.security.corsAllowHeaders`; every origin in `corsOrigins` can then
  act for a logged-in user, so only list origins you fully trust.
- `corsOrigins: ["*"]` with `corsAllowCredentials: true` is rejected at startup.
- `pf-http-method` is always the real request method: `Grpc-Metadata-*` and
  `X-HTTP-Method-Override` cannot change it. `auto` mode does not check `GET`,
  so never give a state-changing RPC a `GET` binding (or set
  `csrf_mode = "on"`).
- Known limitation: the auth plugin's `Login` and `Logout` have `GET` bindings
  in `auto` mode, so `GET /api/auth/logout` (forced logout) and
  `GET /api/auth/login?...` (login CSRF with attacker-chosen credentials) are
  not CSRF-checked. Prefer the `POST` bindings; block the `GET` forms at the
  proxy if the app does not need them. See docs/security.md.
- Requests reach the gRPC server only when the media type is exactly
  `application/grpc` or `application/grpc+<codec>`.
- Native gRPC clients send no `pf-http-method` metadata and are not checked in
  `auto` mode. They control all of their own metadata, so never treat
  `serverutil.HTTPMethod` or `serverutil.HTTPHeader` as proof that a request
  came through the Gateway.

## HTTP Headers in gRPC Handlers

Only allow-listed headers and the permanent HTTP headers (`Authorization`,
`Cookie`, `Origin`, ...) reach gRPC handlers. Read them with
`serverutil.HTTPHeader(ctx, "x-tenant")`.

```go
s := prefab.New(
    prefab.WithIncomingHeaders("X-Tenant"),
)
```

`Grpc-Metadata-<key>` request headers are **not** forwarded (unlike a stock gRPC
Gateway), because they would let a client forge internal metadata such as
`pf-http-method`. To forward one as bare metadata, allow-list its full name
(`WithIncomingHeaders("Grpc-Metadata-X-Request-Id")` gives metadata key
`x-request-id`). Reserved keys (`pf-*`, `grpcgateway-*`, `grpc-*`,
`authorization`, `cookie`, `csrf-token`, `x-forwarded-for`, `x-forwarded-host`,
`x-forwarded-proto`, `forwarded`, `x-real-ip`, `content-type`, `user-agent`,
`host`, `te`, `connection`) cannot be allow-listed and fail at startup.

## Authentication Security

- Signing keys are mandatory: at least 32 random bytes each (see Signing Keys below)
- Set appropriate token expiration (`auth.expiration`, default 24h). Always give a unit: anything under one second, including a bare `3600` (nanoseconds), is a startup error
- Identity tokens are bound to the server: `iss` is the server `address` and `aud` is `auth.audience` (default: the address). Give services that share a signing key different audiences. An `auth.audience` that is set but blank is a startup error
- Tokens without `sub` or `jti` (missing or blank), or with a `jti` starting with `magiclink:`, are rejected. Custom login providers must set `Identity.Subject`; a missing `SessionID` is generated when the token is issued
- Every rejected identity token is `Unauthenticated` (HTTP 401), including `auth.ErrInvalidToken`, which was `InvalidArgument` (400) before v0.7.0
- Logout revokes every identity token the request presents (the session cookie and an `Authorization: Bearer` token) through a blocklist. The default is in memory (per process, lost on restart): with more than one instance register a storage plugin on a shared database or use `auth.WithBlocklist`
- Revoke from application code with `auth.Block(ctx, identity.SessionID, expiresAt)`; a custom `auth.Blocklist` implements `IsBlocked` and an atomic `Block(ctx, key, expiresAt) (added bool, err error)`
- If a token cannot be revoked, `Logout` returns `Unavailable` (503) and leaves the cookie in place so the client can retry; it never reports success while a presented token is still valid
- `auth.IsBlocked` and `auth.ParseIdentityToken` fail with `auth.ErrNoBlocklist` on a context without a blocklist; in handler tests use `auth.WithIdentityForTest` / `auth.WithSigningKeyForTest`, which add one
- Use HTTPS in production
- Rotate signing keys without signing users out by listing two keys (see Rotating a Signing Key below)

```yaml
auth:
  expiration: 24h
```

## Signing Keys

Prefab signs with `auth.signingKey` (identity tokens),
`auth.magiclink.signingKey` (magic links) and `server.csrfSigningKey` (CSRF
tokens). The server refuses to start when a key it needs is missing, blank or
shorter than 32 bytes, or is plainly a placeholder or a mistake: one of
prefab's own sample keys (`dev-only-...`); a value that is, or starts with, an
unrendered `${VAR}`, `$(command)`, `{{ template }}`, `<hint>` or `%VAR%` with
little else; placeholder words with fewer than 12 other characters
(`changeme-changeme-...`, `my-secret-key-for-testing-change-me`); or filler (a
repeated byte or pattern, an alphabet or counting sequence). A label on a
random value (`production-<64 hex>`, `secret_<64 hex>`) and a passphrase that
contains `secret` are accepted. These checks catch placeholders and obvious
mistakes only; they are not a test of key strength, so generate keys with
`openssl rand -hex 32` or similar. There is no built-in or generated fallback
key.

```bash
export PF__AUTH__SIGNING_KEY="$(openssl rand -hex 32)"
export PF__AUTH__MAGICLINK__SIGNING_KEY="$(openssl rand -hex 32)"  # magiclink plugin only
export PF__SERVER__CSRF_SIGNING_KEY="$(openssl rand -hex 32)"      # form posts only
```

Generate each value once and keep it in a secret store.

- `auth.signingKey` is required whenever `auth.Plugin()` is registered, and
  `auth.magiclink.signingKey` whenever `magiclink.Plugin()` is.
- The OAuth server plugin (`oauth.NewBuilder()`) needs a consent signing key:
  `oauth.consentSigningKey` (`PF__OAUTH__CONSENT_SIGNING_KEY`),
  `oauth.WithConsentSigningKey`, or `server.csrfSigningKey`, from which it is
  derived. With none of them the server does not start, even if no client is
  ever asked for consent.
- `server.csrfSigningKey` may be left unset. Signed CSRF tokens are then
  disabled (`/api/meta/config` returns an empty token, a warning is logged at
  startup) and requests must send the `X-CSRF-Protection` header. Plain form
  posts need the key.
- Local development and tests: `prefab.WithEphemeralSigningKeys()` or
  `server.ephemeralSigningKeys: true` generates a random per-process key for
  each key that is not set and logs a warning for each. It is refused (startup
  error) unless `address` is a loopback address such as
  `http://localhost:8000`, so it cannot be left on in a deployment.
- Plugin keys are read at server start, so config loaded after `auth.Plugin()`
  is honoured; a key passed to `WithSigningKey` wins over config.
- Custom plugins with their own signing key: call
  `prefab.ResolveSigningKey(ctx, spec, key, isSet)` in `Init` and return its
  error. For a key that can be rotated, read it with
  `prefab.ConfigSigningKeys(spec)` and pass the result to
  `prefab.ResolveSigningKeys(ctx, spec, keys, isSet)`; sign with the first
  key, verify with all.
- Handler tests without a server: `auth.WithSigningKeyForTest(ctx)`,
  `auth.WithIdentityForTest(ctx, identity)`.

## Security Headers

Defaults, with nothing configured:

- `X-Content-Type-Options: nosniff` and
  `Referrer-Policy: strict-origin-when-cross-origin` (always).
- `X-Frame-Options: SAMEORIGIN`. Set `xFrameOptions: DENY`, or `NONE` to send
  no header.
- `Strict-Transport-Security: max-age=31536000` when the server terminates TLS
  itself. Set `hstsExpiration: 0` to turn it off. Behind a TLS-terminating
  proxy nothing is sent unless `hstsExpiration` is set. `includeSubDomains` is
  opt-in (`hstsIncludeSubdomains: true`), in config and in the struct;
  `hstsPreload` requires it and at least one year, or the server refuses to
  start.
- `hstsExpiration` and `corsMaxAge` are durations with a unit (`8760h`), at
  least `1s`. `31536000` and `1y` are startup errors.
- No `Content-Security-Policy`, `Cross-Origin-Opener-Policy`,
  `Cross-Origin-Resource-Policy` or `Permissions-Policy`. They are
  application-specific; set them explicitly.

Configure in YAML:

```yaml
server:
  security:
    xFrameOptions: DENY
    hstsExpiration: 8760h
    hstsIncludeSubdomains: true
    contentSecurityPolicy: "default-src 'self'; frame-ancestors 'none'"
    crossOriginOpenerPolicy: same-origin
    crossOriginResourcePolicy: same-origin
    permissionsPolicy: "camera=(), microphone=(), geolocation=()"
    corsOrigins:
      - https://app.example.com
```

Or via functional options (replaces the configured headers as a whole; zero
values get the defaults above):

```go
s := prefab.New(
    prefab.WithSecurityHeaders(&prefab.SecurityHeaders{
        XFramesOptions:        prefab.XFramesOptionsDeny,
        HSTSExpiration:        365 * 24 * time.Hour,
        HSTSIncludeSubdomains: true,
        ContentSecurityPolicy: "default-src 'none'; frame-ancestors 'none'",
    }),
)
```

Use `prefab.XFramesOptionsNone` and `prefab.HSTSDisabled` to switch a default
off. In config, an empty or null key means "not set" (the default applies);
switching off takes `xFrameOptions: NONE` or `hstsExpiration: 0`.

## CORS Configuration

```yaml
server:
  security:
    corsOrigins:
      - https://app.example.com
      - https://admin.example.com
    corsAllowMethods:
      - GET
      - POST
      - PUT
      - DELETE
    corsAllowHeaders:
      - Authorization
      - Content-Type
      - X-Csrf-Protection
```

## HTTP Server Limits

```yaml
server:
  readHeaderTimeout: 10s   # default
  idleTimeout: 120s        # default
  maxHeaderBytes: 1048576  # default; whole bytes, at least 4096
  readTimeout: 0           # default: none
  writeTimeout: 0          # default: none
```

Options: `WithReadHeaderTimeout`, `WithIdleTimeout`, `WithMaxHeaderBytes`,
`WithReadTimeout`, `WithWriteTimeout`.

Do not set `readTimeout`/`writeTimeout` on a server that uses SSE
(`WithSSEStream`), gRPC streaming, uploads or large downloads: they are hard
per-request deadlines and cut those off.

## Input Validation

Always validate input at system boundaries:

```go
func (s *Server) CreateUser(ctx context.Context, req *pb.CreateUserRequest) (*pb.User, error) {
    // Validate required fields
    if req.Email == "" {
        return nil, errors.NewC("email is required", codes.InvalidArgument)
    }

    // Validate format
    if !isValidEmail(req.Email) {
        return nil, errors.NewC("invalid email format", codes.InvalidArgument)
    }

    // Validate length limits
    if len(req.Name) > 255 {
        return nil, errors.NewC("name too long", codes.InvalidArgument)
    }

    // Process request...
}
```

## Secrets Management

- Never commit secrets to version control
- Use environment variables for secrets:

```bash
export PF__AUTH__SIGNING_KEY="$(openssl rand -hex 32)"  # generate once and store it
export PF__AUTH__GOOGLE__SECRET=your-client-secret
```

- Use secret management services in production (Vault, AWS Secrets Manager)

## Rate Limiting

Implement rate limiting for sensitive endpoints:

```go
// Use a rate limiting middleware or interceptor
s := prefab.New(
    // Register the stream half too, or streaming RPCs are not limited.
    prefab.WithGRPCInterceptors(rateLimitInterceptor, rateLimitStreamInterceptor),
)
```

## Streaming RPCs and SSE

Streaming RPCs run through the same chain as unary RPCs (config/identity
injection, logging, CSRF, plugin interceptors), and the authz plugin enforces
annotations on them. SSE endpoints forward the caller's cookie and
`Authorization` header to the streaming method, so the stream runs as the
caller; rejected callers get an HTTP error status instead of an event stream.
SSE is `GET`-only and not CSRF-checked in `auto` mode: keep streaming methods
behind SSE read-only, or set `csrf_mode = "on"` and pass `?csrf-token=`.

`auto` mode skips CSRF verification only when `pf-http-method` metadata is
absent (native gRPC) or is exactly one of `GET`/`HEAD`/`OPTIONS`; duplicated,
empty or unrecognised values are verified, for unary and streaming methods.

Panics in handlers are recovered and reach clients only as `Internal`
"internal server error" (gRPC, Gateway, SSE); the detail is in the server log.

On client-streaming/bidi methods with an `(prefab.authz.id)` field, the first
message must name the object; later messages with no id and no scope continue
the last authorized object ("header then chunks"), anything else is authorized
before delivery.

## Logging Security

- Don't log sensitive data (passwords, tokens, PII)
- Use structured logging for audit trails
- Redact sensitive fields in error logs

```go
// Good
err := errors.New("authentication failed").
    WithLogField("user_id", userID)

// Bad - don't log passwords
err := errors.New("authentication failed").
    WithLogField("password", password)  // NEVER DO THIS
```

## Error Messages

Clients never receive the text of wrapped errors. Errors with a server-fault
code (`Unknown`, `Internal`, `DataLoss`, `Unavailable`, `DeadlineExceeded`),
plain Go errors and panics produce a generic message such as `internal error`;
other codes show only the message you authored for clients (`NewC`, `Codef`,
or a `WrapPrefix` prefix, written while the error had a client-facing code) or
one set with `WithUserPresentableMessage`. Text written for an error with a
server-fault code or no code stays hidden even if the error is re-coded later.
`google.rpc.DebugInfo` details are always removed. The full error is logged
server-side, with an `error.client_message` field when the client was sent
something else. See [errors.md](errors.md) for the exact rules.

`server.exposeErrorDetails: true` returns full error text to clients on gRPC,
gRPC Gateway and JSON handler responses. It is a development aid; never enable
it in production.

## HTTPS in Production

Always use HTTPS in production. Prefab can be deployed behind a reverse proxy (nginx, Caddy, cloud load balancer) that handles TLS termination.

To have Prefab terminate TLS, set `server.tls.certFile` and `server.tls.keyFile` (or `prefab.WithTLS`). The minimum version is TLS 1.3: a TLS 1.2-only client fails the handshake with a `protocol_version` alert (`remote error: tls: protocol version not supported` in Go, `tlsv1 alert protocol version` in OpenSSL/curl) and never reaches the application. Only if such clients exist, set `server.tls.minVersion: "1.2"` (or `prefab.WithTLSMinVersion(tls.VersionTLS12)`); the server then logs a startup warning. Quote the value in YAML: unquoted `1.20` is the float 1.2 and silently opts out. Versions below 1.2 are rejected at startup. The Gateway's loopback connection always requires TLS 1.3. The minimum applies to whatever connects to Prefab's TLS listener: behind a proxy that re-encrypts to Prefab, that is the proxy's backend connection (which must then support TLS 1.3), not the clients'. With `"1.2"` set, `tls.version` on the request log shows whether TLS 1.2 is still in use and for which methods, not who the client is; to identify clients, log `prefab.TLSInfoFromContext` next to the application's own identity or request logging.

Prefab's own TLS config inherits Go's default key exchange, which includes the hybrid post-quantum group `X25519MLKEM768` (Go 1.24+). It is only negotiated on TLS 1.3 connections, so do not lower the minimum to TLS 1.2 unless a client needs it. If you build a custom `tls.Config`, leave `CurvePreferences` unset, or include `tls.X25519MLKEM768` in it, so the hybrid key exchange stays enabled.

**Checking the negotiated key exchange.** Nothing fails when a connection falls back to a classical key exchange. For connections Prefab terminates, the gRPC request log (`finished call`; unary and streaming, direct or through the Gateway or SSE) carries `tls.version` (`1.3` / `1.2`) and `tls.group` (for example `X25519MLKEM768` for a hybrid post-quantum exchange, `X25519` or `CurveP256` for a classical one, `none` for a legacy RSA key exchange). No log line is added. In code:

```go
if info, ok := prefab.TLSInfoFromContext(ctx); ok && !info.HybridPostQuantum() {
    // info.Version, info.Group, info.VersionName(), info.GroupName()
}
```

Pass `r.Context()` in plain HTTP handlers. For a Gateway call it describes the client's connection, not the Gateway's loopback connection. `ok` is false and the log fields are absent when Prefab does not terminate TLS (plain HTTP, including behind a TLS-terminating proxy that forwards plain HTTP). Behind any TLS-terminating proxy the client's key exchange is decided by the proxy: check the proxy's logs. If the proxy re-encrypts to a Prefab server with TLS enabled, the values describe the proxy's connection to Prefab, not the client's. The metadata key `prefab-gateway-tls` is reserved for the Gateway's loopback connection.

### Rotating a Signing Key

Every signing key has a list form under its own (plural) config key: **the
first key signs, every key verifies**. The singular keys are unchanged and
always hold exactly one key.

| Key | List config key | Environment (comma-separated) | Option |
| --- | --- | --- | --- |
| Identity tokens | `auth.signingKeys` | `PF__AUTH__SIGNING_KEYS` | `auth.WithSigningKeys(new, old)` |
| Magic links | `auth.magiclink.signingKeys` | `PF__AUTH__MAGICLINK__SIGNING_KEYS` | `magiclink.WithSigningKeys(new, old)` |
| CSRF tokens | `server.csrfSigningKeys` | `PF__SERVER__CSRF_SIGNING_KEYS` | `prefab.WithCSRFSigningKeys(new, old)` |
| OAuth consent | `oauth.consentSigningKeys` | `PF__OAUTH__CONSENT_SIGNING_KEYS` | `oauth.NewBuilder().WithConsentSigningKeys(new, old)` |

Rotate in three deployments, in this order:

1. `old,new`: add the new key **after** the current one (moving the value from
   the singular variable to the plural one) and deploy to every instance. The
   old key still signs; every instance can now verify the new one.
2. `new,old`: move the new key to the front and deploy. New tokens use the
   new key, old tokens are still accepted.
3. `new`: remove the old key once what it signed has expired
   (`auth.expiration` for identity tokens, `auth.magiclink.expiration` for
   links, 10 minutes for consent forms).

The order matters because a deployment is not instantaneous: if the new key
went straight to the front, instances already deployed would sign tokens the
others cannot verify yet. Do not skip step 1 when there is more than one
instance. For a leaked key do the opposite of a rotation: replace it outright
(no list) so that everything it signed stops working.

Rules and gotchas:

- `PF__AUTH__SIGNING_KEY` (singular) is always exactly one key: a comma in it
  is part of the key (a startup warning is logged when the value looks like
  `<key>,<key>`), and a YAML list under `auth.signingKey` is a startup error
  naming `auth.signingKeys`. Setting both the singular and the plural form is
  a startup error. Keys in the comma-separated form cannot contain commas.
- Every entry is validated like a single key. An empty list, an empty entry
  (including an empty item in the comma-separated form, as `"$NEW,$OLD"` with
  `NEW` unset produces), the same key twice, or more than 8 keys
  (`prefab.MaxSigningKeys`) stops the server from starting.
- No magic-link key may also be an identity token key, in any position.
- Ephemeral mode still generates exactly one key for each key that is not set.
- **CSRF tokens do not migrate.** A browser keeps its token (and the cookie is
  extended) for as long as a listed key verifies it, so waiting before step 3
  does not help active browsers: when the old CSRF key is removed, each
  browser still holding a token from it has one failed form post and then
  gets a new token from `/api/meta/config`. Requests using the
  `X-CSRF-Protection` header are unaffected.
- Identity and magic-link tokens carry a `kid` header derived from the key
  (nothing to configure). It is a hint: a `kid` that is the ID of a configured
  key is checked against that key only; a token without one (issued by
  v0.7.0), or with a `kid` prefab did not derive, is tried against every
  key. HS256 is still the only accepted algorithm and all claim checks are
  unchanged.
- Upgrade every instance from v0.7.0 before configuring a list, and put the
  signing key back in the singular variable before rolling back: v0.7.0
  ignores the plural keys. With only the plural key set, v0.7.0 refuses to
  start for `auth.signingKeys` and `auth.magiclink.signingKeys`, starts with
  signed CSRF tokens disabled for `server.csrfSigningKeys`, and for
  `oauth.consentSigningKeys` derives the consent key from
  `server.csrfSigningKey` (or refuses to start without one). Tokens are
  compatible in both directions, so the upgrade itself can be rolled out
  instance by instance with the existing key.
- `auth.SigningKeyFromContext` and `prefab.CSRFSigningKeyFromContext` return
  the first (signing) key. Code that verifies what it signed earlier should use
  `auth.ParseIdentityToken`, `prefab.VerifyCSRFTokenWithKeys` and
  `prefab.CSRFSigningKeysFromContext` so that it accepts every listed key. To
  set the CSRF cookie from a handler, call
  `prefab.SendCSRFTokenWithKeys(ctx, prefab.CSRFSigningKeysFromContext(ctx))`.

### Custom Token Signer

`auth.WithTokenSigner(signer)` replaces how identity tokens are signed and
verified (a key in a KMS, another algorithm). The default is HS256 over
`auth.signingKey`.

```go
type TokenSigner interface {
    SignToken(ctx context.Context, claims *auth.Claims) (string, error)
    VerifyToken(ctx context.Context, token string) (*auth.Claims, error)
}
```

- `SignToken` must return a compact JWT whose header `typ` is `JWT` or absent.
  `VerifyToken` must check the signature with an algorithm and key chosen from
  its own configuration, never from the token's header alone, and return an
  error for anything it did not sign.
- The signer covers the signature only. Prefab validates expiry, issuer,
  audience, token type, `sub`, `jti`, `auth_time`, delegation claims and
  revocation after `VerifyToken` returns, for every implementation; a custom
  signer cannot skip them.
- With the option `auth.signingKey` is not required and is ignored (a warning
  is logged); combining it with `auth.WithSigningKey(s)` is a startup error,
  and so is a nil signer, including a nil pointer.
  Switching signers signs users out unless the new one also verifies the old
  tokens. Prefab ships no asymmetric implementation.

## Cryptography Roadmap and Post-Quantum Readiness

Status of the crypto hardening work (issue #51) as of v0.7.0, Go 1.26 toolchain. Full table in `docs/security.md`.

- **Shipped in 0.6.2:** HS256-only token parsing; TLS defaults guarded against narrowing; `sslmode=verify-full` in the Postgres examples.
- **Shipped in 0.7.0:** signing keys under 32 bytes, blank or placeholder are a startup error with no generated fallback; `go` directive at Go 1.26; Google OAuth `state` signed with an HKDF-derived key; Argon2id as the default password hasher (bcrypt still verifies and is rehashed on login); `go-mail` with mandatory TLS; `server.tls.minVersion`; identity tokens with an audience (`auth.audience`) and required `sub`/`jti`; revocation on by default; OAuth codes and tokens stored as SHA-256 digests.
- **Unreleased, planned for 0.8.0:** the negotiated TLS version and key exchange group are reported (`tls.version` / `tls.group` on the request log, `prefab.TLSInfoFromContext`); TLS 1.3 is the default minimum, with TLS 1.2 as an opt-in (`server.tls.minVersion: "1.2"`); signing key rotation (every signing key has a list form, the first key signs and all verify; identity and magic-link tokens carry a `kid`); a signer/verifier interface for identity tokens (`auth.TokenSigner`, `auth.WithTokenSigner`) with HS256 as the default implementation.
- **Future work, not scheduled:** opt-in asymmetric signing as an implementation of `auth.TokenSigner`.

What is and is not quantum-safe in prefab:

- **Safe:** everything prefab signs itself is symmetric HMAC-SHA256 (HS256 identity and magic-link tokens, CSRF tokens, Google OAuth `state`, OAuth consent forms). Stored passwords (Argon2id) and OAuth token digests (SHA-256) are hashes, in the same position.
- **Safe only under conditions:** TLS 1.3 key exchange. Prefab leaves `CurvePreferences` unset, so Go's default hybrid groups are offered (`X25519MLKEM768` since Go 1.24; `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` added in Go 1.26). A connection uses one only if **all** of these hold: prefab terminates TLS itself (not a proxy in front of it); the connection is TLS 1.3 and the peer offers a hybrid group; the process is not run with `GODEBUG=tlsmlkem=0` (removes all hybrid groups from the defaults) or `GODEBUG=tlssecpmlkem=0` (removes the two added in Go 1.26); and any `tls.Config` the application builds itself leaves `CurvePreferences` unset or lists a hybrid group. Otherwise the handshake silently uses a classical key exchange; check `tls.group` in the request log or `prefab.TLSInfoFromContext` to see what clients actually get. Do not describe a prefab deployment as "post-quantum secure".
- **Not safe:** TLS 1.2 connections (hybrid key exchange is TLS 1.3 only; prefab refuses TLS 1.2 unless `server.tls.minVersion` is `"1.2"`, and accepted it by default up to 0.7.0); TLS 1.3 connections with a peer that offers no hybrid group; TLS certificates, which are still RSA/ECDSA, so a current Go release protects recorded TLS 1.3 traffic but not authentication; tokens signed by third parties; a TLS-terminating proxy in front of the server.

Decisions to follow when writing code against prefab:

- **HS256 stays the default** for identity tokens. Do not switch to RS256/ES256 "for security": it is a step backwards against quantum attacks. The trade-off is that every verifier holds the signing key; give services that share a key their own `auth.audience`.
- **If asymmetric signing is ever added** it will be opt-in behind a signer/verifier interface, with ML-DSA (FIPS 204) or a classical+post-quantum hybrid as the long-term target, not RS256/ES256. Nothing is scheduled; Go 1.26 has no public ML-DSA package (`crypto/mldsa` first appears in Go 1.27).
- **Keep tokens short-lived and revocable.** `auth.expiration` defaults to `24h` when unset; keep it as short as the application tolerates and do not copy the sample `720h`. A value under one second (including a bare number such as `3600`, which is nanoseconds) is a startup error. Logout revokes tokens by default, but the built-in blocklist is in memory and per process: register a storage plugin on a shared database or pass `auth.WithBlocklist` when running more than one instance. The remedy of last resort for a stolen token is rotating `auth.signingKey`, which signs everyone out.

For complete documentation, see [/docs/security.md](/docs/security.md).
