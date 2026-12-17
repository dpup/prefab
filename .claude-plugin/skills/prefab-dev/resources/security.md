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

## Authentication Security

- Use strong signing keys (minimum 256 bits)
- Set appropriate token expiration
- Enable token revocation with storage plugin
- Use HTTPS in production
- Rotate signing keys periodically

```yaml
auth:
  signingKey: use-a-strong-random-key-here
  expiration: 24h
```

## Security Headers

Configure security headers in YAML:

```yaml
server:
  security:
    xFrameOptions: DENY
    hstsExpiration: 31536000s
    hstsIncludeSubdomains: true
    corsOrigins:
      - https://app.example.com
```

Or via functional options:

```go
s := prefab.New(
    prefab.WithSecurityHeaders(prefab.SecurityHeaders{
        XFrameOptions:        "DENY",
        HStsExpiration:       31536000 * time.Second,
        HStsIncludeSubdomains: true,
    }),
)
```

## CORS Configuration

```yaml
server:
  security:
    corsOrigins:
      - https://app.example.com
      - https://admin.example.com
    corsMethods:
      - GET
      - POST
      - PUT
      - DELETE
    corsHeaders:
      - Authorization
      - Content-Type
```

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
export PF__AUTH__SIGNING_KEY=your-secret-key
export PF__AUTH__GOOGLE__SECRET=your-client-secret
```

- Use secret management services in production (Vault, AWS Secrets Manager)

## Rate Limiting

Implement rate limiting for sensitive endpoints:

```go
// Use a rate limiting middleware or interceptor
s := prefab.New(
    prefab.WithGRPCInterceptor(rateLimitInterceptor),
)
```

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

## HTTPS in Production

Always use HTTPS in production. Prefab can be deployed behind a reverse proxy (nginx, Caddy, cloud load balancer) that handles TLS termination.

Prefab's own TLS config inherits Go's default key exchange, which includes the hybrid post-quantum group `X25519MLKEM768` (Go 1.24+). If you build a custom `tls.Config`, leave `CurvePreferences` unset, or include `tls.X25519MLKEM768` in it, so the hybrid key exchange stays enabled.

For complete documentation, see [/docs/security.md](/docs/security.md).
