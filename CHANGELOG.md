# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project aims to
follow [Semantic Versioning](https://semver.org/) (note: pre-1.0, the public API
may change between minor versions).

## [Unreleased]

## [0.8.0] - 2026-12-18

Fixes a security bug in the OAuth plugin that shipped in 0.7.0, makes TLS 1.3
the default minimum, and adds signing key rotation. A working 0.7.0
configuration starts unchanged unless one of the steps below applies, and
tokens, cookies, magic links and consent forms issued by 0.7.0 keep working.

### Upgrading from 0.7.0

Follow [docs/upgrading-0.8.md](docs/upgrading-0.8.md). Before you deploy:

- [ ] If prefab terminates TLS, check that every client supports TLS 1.3, or upgrade with `server.tls.minVersion: "1.2"` (quoted) and watch the `tls.version` log field before removing it.
- [ ] If you use the OAuth plugin and registered it before `auth.Plugin()` on 0.7.0, review what scope-limited tokens could reach: checks behind `oauth.IsOAuthRequest` were skipped. After upgrading, those checks apply again.
- [ ] Remove `oauth.consentSigningKey` from `templates.exposeConfig` if it is listed there (now a startup error).
- [ ] Remove `Grpc-Metadata-Prefab-Gateway-Tls` from `server.incomingHeaders` if it is listed there (now a startup error).
- [ ] Upgrade every instance before configuring a key list (`auth.signingKeys` and the other plural keys), and move keys back to the singular form before rolling back: 0.7.0 ignores the plural keys.

### Security

- **OAuth access tokens lost their scopes when the oauth plugin was registered before the auth plugin** ([GHSA-3cmh-7c4r-49hf](https://github.com/dpup/prefab/security/advisories/GHSA-3cmh-7c4r-49hf)) (affects v0.7.0 only; v0.6.2 and earlier are not affected). The request was authenticated as the token's user with `oauth.IsOAuthRequest(ctx) == false`, no client ID and no scopes. Code that enforces scopes only for OAuth requests (`if oauth.IsOAuthRequest(ctx) { require a scope }`), code that refuses OAuth clients on first-party-only endpoints (`if oauth.IsOAuthRequest(ctx) { deny }`) and code that reads an empty `OAuthScopesFromContext` as unrestricted gave a scope-limited token everything its user may do; code calling `oauth.RequireScope`/`HasScope` unconditionally denied every OAuth request. Registration order no longer matters. Workaround on v0.7.0: register `auth.Plugin()` before the oauth plugin.
- An OAuth access token that the oauth plugin did not accept when the request started no longer authenticates that request later on. Previously, a token store or blocklist error at that moment, followed by a successful lookup when the identity was resolved, left the request authenticated as the token's user with `IsOAuthRequest` false and no scopes.
- A server that terminates TLS no longer accepts connections that cannot use a hybrid post-quantum key exchange because of their protocol version. TLS 1.3 clients that offer no hybrid group still connect with a classical key exchange; `tls.group` on the request log shows them.
- `oauth.consentSigningKey` is registered as a secret config key, like the other signing keys, and it and `oauth.consentSigningKeys` are on the templates plugin's built-in deny list. Before, the consent key could be exposed to templates by listing it (or `oauth`) in `templates.exposeConfig` / `templates.WithExposedConfig`. Listing it is now a startup error, and a prefix entry skips it.

### Added

- The negotiated TLS version and key exchange group are reported for connections prefab terminates, so a deployment can check whether clients get a hybrid post-quantum key exchange. The gRPC request log carries `tls.version` and `tls.group` (unary and streaming calls, direct or through the Gateway or SSE), and `prefab.TLSInfoFromContext` returns the same values as a `prefab.TLSInfo` in gRPC and HTTP handlers. No log line is added, and a server without TLS reports nothing. See [Checking the negotiated key exchange](docs/security.md#checking-the-negotiated-key-exchange).
- Signing key rotation for identity tokens. The new config key `auth.signingKeys` (a list in a config file, comma-separated in `PF__AUTH__SIGNING_KEYS`) and `auth.WithSigningKeys` take several keys: the first key signs and every key verifies. Every entry is validated like a single key; an empty list, an empty entry, a key listed twice, more than `prefab.MaxSigningKeys` (8) keys, or both `auth.signingKey` and `auth.signingKeys` set, stop the server from starting. `auth.signingKey` / `PF__AUTH__SIGNING_KEY` is still exactly one key: a comma in it is part of the key.
- A startup warning when a single signing key looks like a comma-separated list of keys, naming the plural config key and variable.
- Identity tokens carry a `kid` header derived from the signing key. A `kid` that names a configured key is verified against that key only; a token without one (issued by 0.7.0 or earlier), or with a `kid` prefab did not derive, is tried against each configured key. 0.7.0 accepts the new tokens with the same key.
- `auth.TokenSigner` and `auth.WithTokenSigner`: identity tokens are signed and verified through an interface, with HS256 as the default implementation. Prefab validates expiry, issuer, audience, token type, `sub`, `jti`, `auth_time`, delegation claims and revocation after the signer returns, whatever the implementation.
- `prefab.ConfigSigningKeys`, `prefab.ResolveSigningKeys`, `prefab.ValidateSigningKeys`, `prefab.MaxSigningKeys` and `SigningKeySpec.SigningKeysConfigKey`, for plugins whose own signing key should be rotatable.
- Signing key rotation for the remaining signing keys. New config keys `auth.magiclink.signingKeys`, `server.csrfSigningKeys` and `oauth.consentSigningKeys` (a list in a config file; comma-separated in `PF__AUTH__MAGICLINK__SIGNING_KEYS`, `PF__SERVER__CSRF_SIGNING_KEYS` and `PF__OAUTH__CONSENT_SIGNING_KEYS`), and the options `magiclink.WithSigningKeys`, `prefab.WithCSRFSigningKeys` and the OAuth builder's `WithConsentSigningKeys`, take several keys. The first key signs and every key verifies. Lists are validated like `auth.signingKeys`, and no magic-link key may also be an identity token key. The singular keys are still exactly one key.
- Magic-link tokens carry a `kid` header, handled as for identity tokens. CSRF tokens and OAuth consent forms keep their format and are checked against each configured key.
- `prefab.CSRFSigningKeysFromContext`, `prefab.VerifyCSRFWithKeys`, `prefab.VerifyCSRFTokenWithKeys` and `prefab.SendCSRFTokenWithKeys`, the key-list forms of the existing CSRF functions.
- A consent key derived from the server's CSRF key is derived from each CSRF key, so consent forms survive a CSRF key rotation.

### Changed

- The request header and gRPC metadata key `prefab-gateway-tls` is reserved for the Gateway's loopback connection. It is removed from incoming requests, and a `Grpc-Metadata-Prefab-Gateway-Tls` entry in `server.incomingHeaders` / `WithIncomingHeaders` is a startup error.
- **Breaking:** TLS 1.3 is the default minimum version for TLS that prefab terminates (`server.tls.minVersion` now defaults to `"1.3"`). Clients that can only speak TLS 1.2 fail the handshake with a `protocol_version` alert. To keep accepting them, set `server.tls.minVersion: "1.2"` or `prefab.WithTLSMinVersion(tls.VersionTLS12)`; the server then logs a warning at startup. Servers without TLS are not affected, including behind a proxy that forwards plain HTTP; behind a proxy that re-encrypts to prefab, the minimum applies to the proxy's backend connection.
- The Gateway's loopback connection to the gRPC server always requires TLS 1.3, whatever minimum is configured for clients.
- `AuthPlugin.UsesSigningKey` reports true for any key in the signing key list, not only the first.
- A YAML list or map under a signing key's singular config key (`auth.signingKey`) is a startup error that names the list key (`auth.signingKeys`). 0.7.0 started with such a value, using its text form (`[a b]`) as the key.
- `prefab.SendCSRFToken` (and `/api/meta/config`) keeps the CSRF token in the browser's cookie while the key it was given, or any of the server's CSRF keys, verifies it, and issues a new one otherwise. Before, any cookie value was sent back unchanged.
- A YAML list or map under `auth.magiclink.signingKey`, `server.csrfSigningKey` or `oauth.consentSigningKey` is a startup error that names the list key. 0.7.0 started with such a value, using its text form (`[a b]`) as the key.
- Request config injectors (`prefab.WithRequestConfig`) added by a plugin now run after the injectors of every plugin it depends on (`Deps()`, and registered `OptDeps()`, transitively), whatever order the plugins were registered in. Before, they ran strictly in registration order. When a plugin is registered before one of its dependencies, the dependency's injectors move to just before the plugin's first injector, ahead of anything registered in between; nothing else moves.
- `Deps()` and `OptDeps()` are called when the server is built (`prefab.New`) as well as when it starts.
- The oauth plugin logs an error, once, if a token is checked without the auth plugin's context (`auth.ErrNoBlocklist`).
- The oauth plugin refuses an access token whose stored record has no client ID (`auth.ErrInvalidToken`). The plugin never stores such a record; this only affects a custom `TokenStore` that returns one.
- A bearer token shaped like a JWT (three dot-separated parts) is never treated as an OAuth access token by the request config injector, matching the identity extractor. v0.7.0 looked it up and, if a custom store held a record for it, attached that record's client ID and scopes while the identity failed.

### Documentation

- `docs/security.md` and the plugin's security resource explain how to check what key exchange clients negotiate.
- `docs/security.md` (TLS configuration, cryptography roadmap), `docs/configuration.md` and the plugin's security resource describe the new default and the opt-out.
- `docs/security.md`: "Rotating a signing key" (the procedure, why the order matters, how long to keep the old key, that CSRF tokens do not migrate, what 0.7.0 does on a rollback, the `kid` header), and the cryptography roadmap now lists signing key rotation and the signer/verifier interface as planned for 0.8.0.
- README: handlers that set the CSRF cookie themselves should call `prefab.SendCSRFTokenWithKeys(ctx, prefab.CSRFSigningKeysFromContext(ctx))`.
- `docs/upgrading-0.8.md`: the upgrade guide for this release.
- `docs/plugins.md` documents registration order; `docs/upgrading-0.7.md` notes the v0.7.0 ordering requirement for the oauth plugin.

## [0.7.0] - 2026-12-18

A breaking, security-hardening release.
Defaults that were unsafe now fail closed: several misconfigurations that 0.6.2
accepted stop the server at startup, and several things clients could do are
refused.

### Upgrading from 0.6.2

Follow [docs/upgrading-0.7.md](docs/upgrading-0.7.md). Before you deploy:

- [ ] Build with Go 1.26.12 or later.
- [ ] Set strong signing keys (`openssl rand -hex 32`): `auth.signingKey`, a different `auth.magiclink.signingKey`, `server.csrfSigningKey`. An OAuth server needs `server.csrfSigningKey` or `oauth.consentSigningKey`. Missing, weak or empty keys stop startup; use `prefab.WithEphemeralSigningKeys()` only for local development and tests.
- [ ] Set `address` to the public URL (cookies, OAuth issuer); on plain http set `server.security.secureCookies: false`.
- [ ] Expect every user to sign in once (`pf-id` becomes `__Host-pf-id` on HTTPS) and update JavaScript and proxy rules that name `pf-id` / `pf-ct`.
- [ ] OAuth: give every client `Scopes` (or `AllowAnyScope: true`) before the first request, or its refresh tokens are refused with `invalid_scope`.
- [ ] OAuth: mark first-party clients `Trusted: true` (others get a consent page), send `redirect_uri` exactly as registered, and do not call `/oauth/authorize` with an `Authorization` header.
- [ ] OAuth: migrate a persistent `TokenStore` (re-hash with `oauth.TokenDigest`, or `oauth.legacyRawTokenLookup`, or let users re-authorize) and check for client secrets starting with `sha256:`.
- [ ] Email: make sure the SMTP server offers TLS with a valid certificate, or set `email.smtp.tlsMode` / `email.smtp.requireTLS`.
- [ ] Magic link: route `/api/auth/magiclink/confirm` (GET and POST), redeem tokens with `POST`, share a blocklist between instances; outstanding links stop working.
- [ ] Templates: list the config keys templates read in `templates.exposeConfig`.
- [ ] Clients: send `X-CSRF-Protection: 1`; stop using `X-HTTP-Method-Override` and `Grpc-Metadata-*` request headers; send Google ID tokens with `POST`.
- [ ] Authz: review `authz.Action("*")` policies (now evaluated), fix resource annotations without an id field or action, and check policies for streaming methods (now enforced).
- [ ] Config values: HSTS is on by default when prefab terminates TLS; `X-Frame-Options: SAMEORIGIN` is sent by default; durations need a unit (`hstsExpiration`, `corsMaxAge`, `auth.expiration`); check `oauth.enforcePkce` and `upload.*` limits.
- [ ] `pwdauth`: widen the password hash column to at least 97 bytes.
- [ ] Errors: keep the result of `Append` / `With...` (errors are immutable) and give client-visible errors a client-facing code or `WithUserPresentableMessage`.
- [ ] SQL stores: prefixes, schema and model names must be plain ASCII identifiers.
- [ ] Keep rolling deploys short: sessions, Google logins, magic links and hashed client secrets do not cross versions cleanly.

Then read the sections for the areas you use:

- [Configuration and startup](docs/upgrading-0.7.md#configuration-and-startup): fail-closed keys, new startup errors, lists from `PF__` variables.
- [Cookies, CSRF and the gateway](docs/upgrading-0.7.md#cookies-csrf-and-the-gateway) and [Streaming RPCs and SSE](docs/upgrading-0.7.md#streaming-rpcs-and-sse).
- [Errors](docs/upgrading-0.7.md#errors): immutability and the client-message rules.
- [Auth core](docs/upgrading-0.7.md#auth-core), [Magic link](docs/upgrading-0.7.md#magic-link), [Google](docs/upgrading-0.7.md#google), [Password auth](docs/upgrading-0.7.md#password-auth).
- [Authz](docs/upgrading-0.7.md#authz) and [OAuth server](docs/upgrading-0.7.md#oauth-server).
- [Uploads](docs/upgrading-0.7.md#uploads), [Email](docs/upgrading-0.7.md#email), [Templates](docs/upgrading-0.7.md#templates), [Storage](docs/upgrading-0.7.md#storage).
- [Event bus, work queue and shutdown](docs/upgrading-0.7.md#event-bus-work-queue-and-shutdown) and [Server limits and security headers](docs/upgrading-0.7.md#server-limits-and-security-headers).
- [Testing helpers that changed](docs/upgrading-0.7.md#testing-helpers-that-changed).
- Reference: [configuration keys](docs/upgrading-0.7.md#configuration-keys-and-environment-variables), [changed statuses and messages](docs/upgrading-0.7.md#changed-http-statuses-and-error-messages), [known limitations](docs/upgrading-0.7.md#known-limitations).

### Security

- **Breaking:** **The server refuses to start with a missing or weak signing key.** `auth.signingKey`, `auth.magiclink.signingKey` and `server.csrfSigningKey` must be at least 32 random bytes (raw, hex or base64). A key that is blank or too short, or that is plainly a placeholder or a mistake (one of prefab's own sample keys such as the `dev-only-...` values; an unrendered `${VAR}`, `$(command)`, `{{ template }}` or `<hint>` with little else; placeholder words such as `changeme`, `secret` or `password` with fewer than 12 other characters; a repeated byte or pattern, an alphabet or a counting sequence) is an error: a panic from `prefab.New()` for the CSRF key, an error from `Server.Start()` for plugin keys. The error names the config key, environment variable and option to set. An environment variable that is set but empty counts as a blank key. The placeholder check catches obvious mistakes only and is not a test of key strength: a label on a random value (`production-<64 hex>`, `secret_<64 hex>`) and passphrases are accepted, and so are weak keys that look random (#52).
- **Breaking:** **No fallback signing keys.** The auth plugin no longer generates a random JWT key when `auth.signingKey` is unset, the server no longer generates a random CSRF key, and token operations on a context without a key return `auth.ErrNoSigningKey` instead of using a per-process fallback. `auth.WithSigningKey("")` and `prefab.WithCSRFSigningKey("")` are errors instead of being ignored (#52).
- **Breaking:** **Without `server.csrfSigningKey`, signed CSRF tokens are disabled.** `/api/meta/config` returns an empty `csrfToken`, no `pf-ct` cookie is set, and only the `X-CSRF-Protection` header passes the CSRF check, so plain form posts need the key. A warning is logged at startup. Previously a random key was generated.
- **Breaking:** **The OAuth server refuses to start without a consent signing key.** When none of `oauth.WithConsentSigningKey`, `oauth.consentSigningKey` and the server's CSRF signing key (`server.csrfSigningKey` / `prefab.WithCSRFSigningKey`) is set, `Server.Start()` returns an error that names all of them. Before, consent forms were signed with a random per-process key and a warning was logged, so approvals did not verify on other instances or after a restart. The key is required whenever the OAuth plugin is registered, including by a server that only uses the client-credentials grant or whose clients are all `Trusted`. `prefab.WithEphemeralSigningKeys()` / `server.ephemeralSigningKeys` (loopback `address` only) remains the way to run without keys in development and tests.
- **Breaking:** **Session and CSRF cookies use the `__Host-` prefix on HTTPS deployments.** The identity cookie is now `__Host-pf-id` and the CSRF cookie `__Host-pf-ct` whenever they are `Secure`. Browsers only accept such a cookie from the exact host, over HTTPS, with `Path=/` and no `Domain`, so a sibling subdomain or a plain-http page can no longer plant a session or CSRF token ("cookie tossing"). A secure deployment ignores cookies with the old names, so every user signs in once more after upgrading. The plain names `pf-id` and `pf-ct` remain in use only where cookies are not `Secure` (http://localhost).
- **Breaking:** **The `Secure` cookie attribute no longer depends on `address` starting with `https`.** Cookies are `Secure` when `address` is an https URL, when the server terminates TLS itself, or when `server.security.secureCookies` is true. They are not `Secure` only for an http `address` on a loopback host or when `server.security.secureCookies` is false. In any other configuration (an http `address` for a non-loopback host, no TLS, no explicit setting) cookies are `Secure` and a startup warning says so, instead of silently issuing session cookies that travel over plain http; a deployment really served over plain http must set `server.security.secureCookies: false` or browsers will not store its cookies. On a loopback `address`, requests carrying `X-Forwarded-Proto: https` still get `Secure` cookies, and prefab logs a warning when requests to such a server appear to come through a proxy without that header (those cookies are not `Secure`: set `address`).
- **Auth responses are sent with `Cache-Control: no-store` and `Pragma: no-cache`.** This covers everything under `/api/auth/` and `/api/meta/` (login, logout, identity, assume, the CSRF token endpoint) and the Google callback, including redirects, handler errors and requests rejected before a handler runs (CSRF failures, malformed bodies, unknown paths or methods). Previously responses carrying an identity token, a session cookie or the signed-in user's details could be stored by a shared cache.
- **Gateway responses that set a cookie are never cacheable.** Any `/api/...` response with a `Set-Cookie` header is forced to `Cache-Control: no-store`, replacing whatever `Cache-Control` the handler set.
- **Breaking:** The gateway no longer forwards `Grpc-Metadata-*` request headers
  as gRPC metadata. A client could use them to add a second `pf-http-method`
  value and skip CSRF verification in `auto` mode, to satisfy the CSRF header
  check without sending `X-CSRF-Protection`, and to inject `pf-header-*`,
  `authorization`, `grpcgateway-cookie` or `x-forwarded-for` metadata past the
  `WithIncomingHeaders` allow-list.
- **CSRF `auto` mode fails closed on ambiguous method metadata**, for unary and
  streaming methods: verification is skipped only when `pf-http-method` is
  absent (native gRPC client) or is a single safe method. A duplicated, empty
  or unrecognised value is verified rather than skipped.
- **Breaking:** The gateway ignores the `X-HTTP-Method-Override` header. A
  form-encoded `POST` with `X-HTTP-Method-Override: GET` was treated as a `GET`
  and skipped CSRF verification in `auto` mode.
- Requests are handed to the gRPC server only when their media type is
  `application/grpc` or `application/grpc+<codec>`. A Content-Type that merely
  contained `application/grpc` (for example in a parameter) used to be routed
  there.
- `x-forwarded-proto`, `forwarded` and `x-real-ip` are reserved metadata keys
  and cannot be forwarded from `Grpc-Metadata-*` headers.
- **Breaking:** The `X-CSRF-Protection` header must have the value `1`.
  Previously any non-empty value passed.
- **Breaking:** `prefab.New` panics when a wildcard CORS origin is combined
  with `corsAllowCredentials`, or HSTS preload with an expiration under one
  year. Previously every request failed with a 500.
- **Breaking:** `X-Frame-Options: SAMEORIGIN` is sent by default. Set
  `server.security.xFrameOptions: NONE` (or `prefab.XFramesOptionsNone`) to
  send no header.
- **Breaking:** When the server terminates TLS itself and
  `server.security.hstsExpiration` is not set, it sends
  `Strict-Transport-Security: max-age=31536000`. Set `hstsExpiration: 0` (or
  `prefab.HSTSDisabled`) to opt out. `includeSubDomains` is only sent when
  `hstsIncludeSubdomains` is set.
- **Breaking:** `server.security.hstsExpiration` and
  `server.security.corsMaxAge` must be `0` or a duration of at least one
  second with a unit. A bare number such as `31536000` was read as
  nanoseconds and sent as `max-age=0`, which removes the HSTS policy from
  browsers; `1y` or `30d` parsed as zero.
- **Breaking:** `hstsPreload` without `hstsIncludeSubdomains` stops the server
  at startup.
- The HTTP server now has an idle timeout (120s) and an explicit 1 MiB header
  limit in addition to the 10s header read timeout.
- **Streaming RPCs now run the interceptor chain.** Server-streaming, client-streaming and
  bidirectional RPCs previously ran with no interceptors. They now get request config and identity
  injection, logging with panic recovery, CSRF checks and plugin/application stream interceptors,
  in the same order as unary calls.
- **authz: annotations are enforced on streaming methods.** `(prefab.authz.*)` annotations on
  streaming methods were ignored. The authz plugin now authorizes the caller before a stream
  handler starts, and on client-streaming and bidirectional methods authorizes every message that
  names a different object or scope before the handler receives it.
- **SSE: errors no longer leak internal text.** SSE endpoints wrote raw error strings to the
  client. They now send only user-presentable, single-line text, and a caller rejected before the
  first event gets an HTTP error status instead of an event stream.
- **Breaking:** **Panic text is no longer sent to clients.** A recovered panic in a unary or
  streaming handler was returned to gRPC and Gateway clients as `Unknown` with the panic value as
  the message. The client now receives `Internal` with the message "internal server error" (HTTP
  500, as before); the panic value and stack are logged.
- A panic in a stream interceptor that runs outside the logging interceptor is recovered, logged and reported as `Internal` instead of ending the process.
- **Breaking:** `*errors.Error` values are now immutable. `errors.Wrap` returned the same pointer for an `*Error`, and `Append`, `WithCode`, `WithDetails`, `WithLogField(s)`, `WithUserPresentableMessage` and `WithHTTPStatusCode` modified their receiver, so decorating a package-level sentinel (`errors.Wrap(auth.ErrNotFound, 0).Append(...)`) edited it for every request: its message and memory grew without bound (about 540 MiB after 5000 unauthenticated `POST /api/auth/assume` calls with delegation enabled), concurrent requests raced on it, and a code, presentable message, detail or log field set for one request was applied to all later ones. Every mutator, and `Wrap`/`WrapPrefix` of an `*Error`, now returns a copy: `Append` and the `With...` methods no longer modify the error they are called on, so use the returned value, and `errors.Wrap(err, 0)` no longer returns the same pointer, so compare with `errors.Is`, not `==`.
- **Breaking:** Internal error text is no longer sent to clients. Responses used to carry the full `Error()` text, including wrapped driver errors, file paths and upstream responses. `errors.ClientStatus` now chooses the code and message for native gRPC, gRPC Gateway and JSON handler responses: server-fault codes (`Unknown`, `Internal`, `DataLoss`, `Unavailable`, `DeadlineExceeded`), plain Go errors and panics get a generic message; other codes show only the message authored for clients with `NewC`, `Codef` or a `WrapPrefix` prefix while the error had a client-facing code, never a wrapped cause, a `%w` message, `Append` text, or text written before the error was given a client-facing code; `WithUserPresentableMessage` always wins. `status.Error` values pass through for client-facing codes and are made generic otherwise. The full error is still logged.
- Errors produced by the gRPC Gateway or its connection to the gRPC server (which can include the backend address) are presented the same way, for unary and streaming methods, and logged.
- `google.rpc.DebugInfo` details are removed from every status sent to a client, including client-coded statuses received from other services.
- `Error.GRPCStatus()` no longer returns a nil status when a detail cannot be marshaled, which made gRPC fall back to the full error text.
- `http.Error` responses for context annotation and security header failures no longer include the error text.
- **Breaking:** **Identity tokens must carry `sub` and `jti`.** `auth.ParseIdentityToken` rejects tokens with a missing or blank subject or token ID, or a token ID in the reserved `magiclink:` namespace, with `auth.ErrInvalidToken`. A token without an ID could not be revoked. `auth.IdentityToken` generates an ID when the identity has no `SessionID` and returns an error for an identity with no `Subject`.
- **Identity tokens can be bound to an audience.** New `auth.audience` config key and `auth.WithAudience` option set the `aud` claim that tokens are issued with and must carry. The default is still the server address. Services that share a signing key should each set their own.
- Issuer and audience are compared exactly on every parse, including when the expected issuer is empty (the JWT library skips that case). The auth plugin refuses to start with an empty `address`.
- **Logout revokes the identity token out of the box.** The auth plugin always has a blocklist: the one from `auth.WithBlocklist`, one backed by the storage plugin, or a new built-in in-memory blocklist. Previously, without a storage plugin, logout only cleared the cookie and a copied token stayed valid until it expired. The in-memory blocklist is per process and lost on restart; the plugin logs this at startup, and deployments with more than one instance need a shared blocklist.
- **Logout revokes every identity token the request presents**: the session cookie and an `Authorization: Bearer` token. Clients without a cookie can now log out.
- **Breaking:** **Logout no longer reports success when a token could not be revoked.** After three attempts it returns `Unavailable` (HTTP 503), leaves the cookie in place and does not redirect, so the client can retry. Storage errors while blocking a token are returned; they used to be swallowed.
- **Breaking:** a token is not accepted when its revocation cannot be checked: `auth.IsBlocked` and `auth.ParseIdentityToken` return `auth.ErrNoBlocklist` on a context without a blocklist.
- **Blocklist entries expire.** Entries are kept until every token for the session has expired (`auth.RevocationExpiry`) and then removed: the in-memory blocklist drops them as it is used, the storage-backed one is purged by a background loop (about hourly, at most 1000 entries per run, stopped at shutdown). Before, every logout added a row that was never removed.
- The auth plugin refuses to start when the storage plugin cannot initialise the blocklist model, instead of logging the error and running without revocation.
- **auth: `AssumeIdentity` only accepts a first-party session.** The caller's identity must come
  from an identity token issued by the server (bearer JWT or identity cookie). Previously any
  identity extractor's result was accepted, so a scope-limited OAuth access token (or an API key)
  for a user allowed to delegate could be exchanged for an unrestricted identity token for any
  user. The OAuth plugin additionally registers a delegation guard rejecting OAuth access tokens.
- **authz: delegation is never granted by a wildcard.** `auth.assume_identity` requires an `Allow`
  policy naming it and a role describer registered for exactly `auth:delegation`;
  `Allow role "*"` and the `"*"` describer do not grant it. Deny policies still apply.
- **auth: only identifiable users can delegate.** `AssumeIdentity` rejects callers whose identity
  has no subject, provider or session, since the delegator claims are what mark a token as
  delegated. Whitespace-only target subjects and providers are rejected.
- A failing delegation identity validator or api key owner lookup no longer has its error text sent to the client when it is re-coded.
- **Breaking:** **Magic links are single use.** Redeeming a link records its ID in the auth plugin's blocklist until the link expires, and only the request that records it is logged in. Replayed and concurrent attempts fail with `magiclink.ErrLinkAlreadyUsed`; if the redemption cannot be recorded the login fails. With the default in-memory blocklist the guarantee holds per process and until a restart; use a shared, stored blocklist when running more than one instance.
- **Breaking:** **Magic links are redeemed by POST only.** The emailed link opens a confirmation page served by the plugin (`/api/auth/magiclink/confirm`), and only submitting its form signs the user in, so mail scanners and link previews that fetch the link do not use it up. The form only works in the browser that was shown the page (a `SameSite=Strict` cookie must match a hidden field), so another site cannot submit a link on a visitor's behalf. `GET /api/auth/login?provider=magiclink&creds[token]=...` is rejected with `magiclink.ErrRedeemWithGET`.
- **Magic-link and identity tokens cannot be used in place of one another.** Link tokens carry the JWT type `magiclink+jwt` and only that type is accepted as a link; identity token parsing rejects tokens that declare any type other than `JWT`. A link must carry a token ID and an email.
- **Breaking:** The magiclink plugin refuses to start when `auth.magiclink.signingKey` is the same HMAC key as `auth.signingKey` (the same bytes, or bytes HMAC treats identically, such as the key with trailing NULs).
- **Breaking:** Magic-link login accepts only a bare, printable-ASCII email address with a
  dot-atom local part and a host-name domain, at most 254 bytes. Display names, comments, quoted
  local parts, address literals, single-label domains, white space, and invisible or non-ASCII
  characters are rejected with `InvalidArgument` before a token is issued. The domain is
  lower-cased, and the normalised address is used for both the mail and the identity.
- **Breaking:** **Google login is bound to the browser that started it.** Starting a server-side Google login sets a 5 minute `HttpOnly` cookie (`__Host-pf-google-oauth`; `pf-google-oauth` on http://localhost) holding a random secret, and the OAuth `state` only verifies together with it. Previously an attacker could begin a login with their own Google account and have a victim's browser complete it, signing the victim in as the attacker (login CSRF). The cookie is cleared when the authorization code is exchanged, so a state cannot be used twice in a browser.
- **Google login uses PKCE.** The secret in the cookie is the PKCE code verifier (S256), so Google only redeems the authorization code for the browser that started the login.
- **Google OAuth state is signed with a derived key.** The `state` parameter was
  HMAC-signed with the Google client secret itself. It is now signed with a
  dedicated key derived from the secret via HKDF-SHA256 with a fixed label, so
  the client secret has a single purpose. State parameters issued by the old
  version do not verify on the new one and vice versa, so Google logins that
  start on one version and finish on the other must be restarted. That covers
  logins in flight at deploy and, in a rolling deploy, any login that crosses
  versions until the rollout completes (#51).
- **Google OAuth state has a single valid encoding.** The MAC now covers the state payload exactly as transmitted and is compared as text. Before, it was computed over a re-encoding of the parsed JSON, so states with extra or duplicate members, different key casing, whitespace or alternative base64 were accepted as equivalent. State parameters issued by earlier versions do not verify.
- **The post-login destination of a Google login is fixed when the login starts.** The `redirect_uri` presented with the authorization code must equal the one validated at the start of the login, in addition to passing `auth.ValidateRedirectURI` again.
- **Breaking:** **Over HTTP, a Google `idtoken` is only accepted in a `POST`.** `GET /api/auth/login?provider=google&creds[idtoken]=...` is rejected, as is any request whose HTTP method is not exactly one `POST` (HEAD, method overrides, a `Grpc-Metadata-Pf-Http-Method` header): GET requests are exempt from CSRF checks, so such a link could sign whoever followed it in to the token owner's account. Native gRPC callers are unaffected.
- **pwdauth: Argon2id is the default password hasher.** `DefaultHasher` now
  generates Argon2id hashes in PHC format (19 MiB, 2 iterations, 1 thread, per
  the OWASP recommendation) and still verifies existing bcrypt hashes, so no
  stored password stops working. Argon2id has no 72-byte input limit.

  Argon2id hashes are 97 bytes with the default parameters, against 60 for
  bcrypt: **check that the column storing password hashes is wide enough**
  before enabling rehash-on-login. At most `max(4, 2×GOMAXPROCS)` Argon2
  computations run at once, which bounds the memory a burst of logins can use.
- **pwdauth: stored hashes are upgraded on login.** If the account store
  implements the new optional `PasswordUpdater` interface, a successful login
  with an outdated hash (bcrypt, or Argon2id with other parameters) stores a
  fresh hash. Without it, behavior is unchanged. The update is conditional on
  the hash the login verified against, so it cannot undo a concurrent password
  change, and it is skipped when a bcrypt match is ambiguous (passwords over 72
  bytes or containing NUL). A failed update is logged and never fails the login.
- **pwdauth: unknown emails no longer return early.** Login for an email with
  no account now performs a password comparison against a throwaway hash. This
  removes the timing difference between an unknown email and a wrong password
  for accounts on the current hash parameters. Accounts still on bcrypt, or on
  other parameters, take a different amount of time until they are rehashed
  (#51).
- **authz: wildcard action policies are now evaluated.** Policies for `authz.Action("*")` were
  documented but never matched, so `Deny role "*"` denied nothing and `Allow role "*"` granted
  nothing (or produced an `Internal` error). Wildcard policies are now evaluated together with
  action-specific policies for every role the caller holds or inherits; any matching Deny wins,
  so a wildcard Deny cannot be overridden by a specific Allow. An action with no policy of its
  own is authorized only when a wildcard Allow exists; with a wildcard Deny alone it remains an
  `Internal` "no policies configured" error.
- **authz: ownership and membership patterns never match an empty subject or owner.**
  `OwnershipRole`, `IdentityOwnershipRole` and `MembershipRoles` only rejected the zero-value
  identity, so an identity with no `Subject` (an OAuth client-credentials token) was treated as
  the owner of any object whose owner ID is empty. They now require a non-empty `Subject` and a
  non-empty owner, resolved user and scope ID.
- **authz: object IDs fail closed.** A method annotated with `(prefab.authz.resource)` whose
  request had no `(prefab.authz.id)` field, or an empty id, reached the object fetcher with a
  nil/empty key, and was allowed if the application's fetcher and describer tolerated it. A
  missing id field is now a startup error and an unset id is rejected with `InvalidArgument`
  before the fetcher runs.
- **authz: a resource annotation without an action is rejected.** Such a method was treated as
  unannotated and ran unauthorized. It is now a startup error, and `Internal` if reached.
- **Breaking:** **OAuth codes and tokens are hashed at rest.** The OAuth plugin now gives a `TokenStore` the SHA-256 digest (`oauth.TokenDigest`) of each authorization code, access token and refresh token instead of the value, and looks records up by digest. A read of the token table no longer yields usable bearer tokens. This applies to every store, including the in-memory default. Tokens stored by earlier versions stop matching: see [the upgrade guide](docs/upgrading-0.7.md#7-migrate-a-persistent-oauth-tokenstore-and-check-stored-client-secrets) (#52).
- **Breaking:** **OAuth `SessionID` no longer contains part of the access token.** `auth.Identity.SessionID` for an OAuth-authenticated request was the first 16 characters of the access token. It is now derived from the token's digest (`oauth.SessionIDForTokenDigest`); it is stable for the life of the access token and changes on refresh (#52).
- **OAuth tokens honour the auth blocklist.** The OAuth identity extractor never consulted the blocklist, so blocking an OAuth session ID had no effect. An OAuth session blocked with `auth.Block` now fails with `auth.ErrRevoked` and contributes no scopes, and the refresh token issued with that access token is refused (`invalid_grant`) and the grant removed. Blocklist errors refuse the request. `Logout` does not end OAuth tokens: it revokes the identity tokens the request presents and nothing else; clients end a grant with `/oauth/revoke`.
- **OAuth client secrets can be stored hashed.** `Client.Secret` may hold `sha256:<digest>` instead of the secret; the plugin recognises it when verifying a client, in constant time, and the stored value cannot itself be used to authenticate. Clients registered with `WithClient` are hashed before they are written to the `ClientStore`. Plaintext values in existing stores keep working.
- **Breaking:** **`/oauth/authorize` requires the user's consent.** A signed-in session used to be enough for any registered client to receive an authorization code, so a third-party client could obtain one for a user who approved nothing by getting their browser to load the authorize URL. The user must now approve on a consent page, via a POST that is protected against CSRF and bound to the exact client, redirect URI, scope, state and PKCE challenge shown, before a code is issued. Clients you operate can be exempted with the new `Client.Trusted` field; it defaults to `false`.
- **`/oauth/authorize` does not accept credentials sent in the `Authorization` header.** A request that carries an `Authorization` header (an OAuth access token, an identity token sent as a bearer, an API key) or a delegated identity is refused with `access_denied`, on the initial request and on the consent form, for `Trusted` clients as well. A client holding an access token for a user can therefore not run the authorization flow as that user to widen its own scopes or to obtain tokens through a trusted client. The identity cookie remains a bearer credential: whatever holds a user's session cookie can authorize as that user, as their browser can.
- **Consent decisions are single use, with per-user bookkeeping.** A consent form works once: an accepted approval or denial cannot be resubmitted or replayed (remembered per server process). At most 50 decisions per user are remembered within the form lifetime; a user beyond that gets `429` with `Retry-After` and no other user is affected.
- **OAuth authorize endpoint no longer redirects to unregistered URIs.** Errors were redirected to the request's `redirect_uri` before it was validated, making `/oauth/authorize` an open redirector for any caller. The client and redirect URI are now validated first and failures before that point return `400`.
- **Breaking:** **OAuth issuer and metadata URLs are never taken from request headers.** With no issuer configured, `/.well-known/oauth-authorization-server` built its URLs from `Host`, `X-Forwarded-Host` and `X-Forwarded-Proto`. The issuer now comes from `oauth.WithIssuer`, `oauth.issuer` or `address` only, and the server fails to start unless that is an http(s) origin (scheme, host, optional port; no path, query, fragment or credentials). Scheme and host are lower-cased.
- **PKCE `plain` is refused for all clients when PKCE is enforced.** Only public clients were checked, so a confidential client could send a `plain` challenge. Challenges are also checked against the RFC 7636 syntax.
- **Authorization codes cannot be redeemed twice by concurrent requests** to the same server process, and, when the `TokenStore` implements the new optional `oauth.CodeConsumer` interface, to different instances sharing a store. A replayed code now returns `invalid_grant` instead of `500`.
- **Breaking:** **Redirect URIs with a fragment, or with the `javascript:`, `data:`, `vbscript:` or `file:` scheme, are rejected** by `Client.Validate` (so `WithClient` panics) and are not redirected to if a `ClientStore` returns one. Spaces, and a query that already contains `code`, `state`, `error`, `error_description`, `error_uri` or `iss`, are rejected too. Custom application schemes and loopback `http://` URIs are unaffected.
- **Breaking:** OAuth clients registered without `Scopes` are no longer granted any scope. Previously an empty list allowed every scope, so a registration that omitted the field could obtain scopes checked with `oauth.RequireScope`. A request naming a scope now fails with `invalid_scope`; a request naming none yields a token with no scopes. Set `Client.Scopes`, or opt in with the new `Client.AllowAnyScope`.
- **Breaking:** A refresh no longer carries forward a scope that has been removed from the client. The refreshed token gets the grant's scope cut down to what the client may be granted now, and the grant keeps that narrower scope from then on; previously a refresh that sent no `scope` kept the removed scopes. A refresh is refused with `invalid_scope` when it names a scope outside that set or when none of the grant's scopes is left, which includes every grant with scopes held by a client registered without `Scopes`. Refusals and downscopes are logged with the client ID.
- The OAuth `scope` parameter is limited to 1,000 bytes and 50 scopes, checked before it is parsed, and request bodies to `/oauth/token`, `/oauth/authorize`, `/oauth/revoke` and `/oauth/introspect` are limited to 64 KB. An unauthenticated request with a very long `scope` could previously occupy a CPU for seconds.
- **Breaking:** `oauth.enforcePkce` is enforced unless its value says off. `true`/`false`, `1`/`0`, `t`/`f`, `yes`/`no` and `on`/`off` are accepted in any case; a missing key enforces; any other value is a startup error naming the key. Previously `yes`, `on`, any unreadable value and a missing key all disabled PKCE enforcement silently. `oauth.Builder.WithEnforcePKCE` overrides the config, and an unreadable config value is then only a warning.
- The OAuth consent page lists, and the approval is bound to, the validated and de-duplicated scope that the authorization code is issued for.
- **Breaking:** **`upload.maxFiles` now limits files.** It counted distinct form field names, so any number of files sent under one field name passed. File parts are now counted individually, and the request is rejected when the limit is crossed, before the extra file's content is read.
- **Upload limits are enforced while the request is streamed.** `upload.maxMemory` caps the whole request body (a `Content-Length` above it is refused unread), the new `upload.maxFileSize` caps each file, and a file of a disallowed type is refused after its first 512 bytes. All files are validated before any is written to the backend, so a request rejected by validation stores nothing. (A backend failure part-way through a request is not rolled back: files saved before it stay stored. Names are content hashes, so these are files the caller was allowed to store, at the paths they would have had anyway.) Uploads are no longer parsed with `ParseMultipartForm` and never use temporary files; a request with a `Content-Length` allocates about its own size.
- **Breaking:** **Upload downloads are safe by default for every content type.** The download handler sent an empty `Content-Type` and no `Content-Disposition`, leaving the browser to guess what an uploaded file was; with `text/html` or `text/xml` in `upload.validTypes` that allowed stored XSS on the application's origin. Now only raster images (`.jpg .png .gif .webp .bmp .ico`) are served inline, with their exact type. Everything else is sent with `Content-Disposition: attachment`, and anything a browser could execute (HTML, XML/SVG, scripts, style sheets, unknown extensions) is typed `application/octet-stream`. Every download response carries `X-Content-Type-Options: nosniff` and `Content-Security-Policy: default-src 'none'; sandbox`.
- **Download content types no longer depend on the host.** The `Content-Type` and the stored file extension come from fixed tables in the upload plugin instead of the operating system's MIME database.
- **Downloads are not publicly cacheable by default.** Responses send `Cache-Control: private, no-cache` and an `ETag`; browsers revalidate before reusing a copy and revalidation is authorized like any other request. Error responses are `no-store`.
- The upload plugin logs a startup warning when `upload.validTypes` allows types that can carry active content (`text/html`, `text/xml`, `text/plain`, `application/octet-stream`, ...).
- **Breaking:** The email plugin only sends mail over a verified TLS connection. New config key
  `email.smtp.requireTLS` (default `true`) requires implicit TLS (port 465) or STARTTLS (any other
  port), verifies the server certificate for `email.smtp.host`, and never sends credentials or
  message content before the handshake completes. Previously STARTTLS was opportunistic, so an
  attacker on the network path could strip it and read outgoing mail, including magic-link tokens.
  Set `email.smtp.requireTLS: false` only for local development SMTP servers; a warning is logged
  at startup and on every send. Even then, configured credentials are only used on an encrypted
  connection unless the SMTP host is `localhost` or a loopback address. (#51, #52)
- **Breaking:** Keys under `email.smtp` that differ from a known key only in case or separators
  (for example `PF__EMAIL__SMTP__REQUIRETLS` or `email.smtp.tls_mode`) are a startup error naming
  the correct spelling, as is setting `email.smtp.requireTLS` and `email.smtp.requireTls` (the
  spelling `PF__EMAIL__SMTP__REQUIRE_TLS` produces) to different values or to a non-boolean.
- **Breaking:** Messages are validated before they are sent. Addresses must be single RFC 5322
  addresses and no header field may contain CR, LF, other control characters, invalid UTF-8, or
  unbroken text too long for a header line; trace, signature and generated headers cannot be set
  through `Message.Headers`; attachment names must be plain file names. Such messages are rejected
  with `InvalidArgument`.
- The SMTP client no longer discloses the machine's host name: `EHLO` uses the host of the
  server's `address` setting (or `localhost`) and `Message-ID` the domain of the from address.
- **Breaking:** Templates no longer receive the whole configuration. `.Config` contains only
  `name`, `address` and the keys listed in the new `templates.exposeConfig` setting (or
  `templates.WithExposedConfig`). Keys registered as secret (`auth.signingKey`,
  `email.smtp.password`, `auth.google.secret`, ...) are never exposed and listing one is a startup
  error; keys reached through a prefix entry are skipped when their name or value looks like a
  credential; only plain values (strings, numbers, booleans, lists and string-keyed maps) are
  exposed. Previously any template could read signing keys, SMTP passwords and OAuth secrets.
- **SQL identifiers are validated and quoted in the SQLite and PostgreSQL stores.** The PostgreSQL schema, the table prefix and the names of models registered with `InitModel` are built into SQL text and were not checked, so a non-identifier value from configuration or from a model's `Name()` produced broken or injectable statements. They are now checked when the store is created or the model registered (`storage.ErrInvalidIdentifier`), and identifiers are double-quoted in all generated SQL.
- **A model can no longer take over the shared table.** A model registered under the name `default` (in any case) was given the shared table as its own, without the per-model filter, and could read and delete every other model's rows. `InitModel` now rejects that name.
- **`postgres.New` and `postgres.SafeNew` no longer put driver output in panics and errors.** The driver's message quoted the connection string, or, for a malformed one, pieces of the password that had parsed as a host, database or option name. Connection failures are now a `*postgres.ConnectError` with a fixed message and a coarse category; the driver's error is only available from its `Unredacted()` method.
- **deps:** updated `google.golang.org/grpc` from 1.81.1 to 1.86.0 and `go.opentelemetry.io/otel` from 1.43.0 to 1.48.0, resolving the open advisories against them: gRPC-Go memory exhaustion through fragmented HTTP/2 DATA frames, three xDS issues (prefab does not use xDS), and an OpenTelemetry attribute length-limit bypass. `golang.org/x/oauth2`, `google.golang.org/protobuf` and `testify` move to their current releases with them.

### Added

- `prefab.WithEphemeralSigningKeys()` and the `server.ephemeralSigningKeys` config key: a development and test opt-in that generates a random per-process key for each signing key that is not set and logs a warning for each. It is refused, as a startup error, unless `address` is a loopback address.
- `serverutil.IsLoopbackAddress`.
- `prefab.ValidateSigningKey`, `prefab.ResolveSigningKey` and `prefab.SigningKeySpec` for plugins that sign with their own keys; `prefab.EphemeralSigningKeysEnabled` and `prefab.ContextWithEphemeralSigningKeys`.
- `auth.ErrNoSigningKey` and `auth.WithSigningKeyForTest`.
- `prefab.CSRFSigningKeyFromContext`, which gives a plugin the server's effective CSRF signing key at `Init` so it can derive a key of its own.
- `prefab.LoadConfigEnv()` reloads `PF__` environment variables on top of the
  current configuration, so that an application can keep the environment
  above files loaded with `LoadConfigFile`.
- List-valued config keys can be set from environment variables. For keys
  registered with type `[]string` (for example `server.security.corsOrigins`,
  `server.incomingHeaders`, `auth.redirectAllowlist`) the value is split on
  commas: `PF__AUTH__REDIRECT_ALLOWLIST="https://a.example.com,https://b.example.com"`.
  Values of other keys are never split.
- `Secret` field on `prefab.ConfigKeyInfo` to register a config key as a credential. prefab sets
  it for the signing keys, the Google client secret and the SMTP password.
- `prefab.ServerFromContext` and `Server.GRPCServiceInfo`, for plugins that inspect the
  registered gRPC services.
- `prefab.StartValidatorPlugin` (`ValidateStart(ctx) error`) and `Registry.ValidateStart`: a
  plugin hook that runs after every plugin has been initialized and before the server listens;
  an error aborts startup.
- `server.security.secureCookies` config key (`PF__SERVER__SECURITY__SECURE_COOKIES`) and `prefab.WithSecureCookies(bool)` to state explicitly whether cookies are `Secure`: `true` behind a TLS-terminating proxy whose `address` is not https, `false` only for deployments really served over plain http.
- `auth.IdentityCookieName(ctx)`, `prefab.CSRFCookieName(ctx)` and `serverutil.CookieName(ctx, name)` return the cookie name in use for a request. `serverutil.SecureCookies(ctx)` reports whether cookies for the request must be `Secure`; `serverutil.WithCookieMode` sets it in tests, and `serverutil.CookieModeInjector` is what the server uses per request (it also scopes the once-only warnings to one server).
- `serverutil.SendNoStore(ctx)` (gRPC handlers) and `serverutil.SetNoStore(w)` (HTTP handlers) mark a response as uncacheable.
- `serverutil.HTTPMethods`, `serverutil.HTTPHeaderValues`,
  `serverutil.IsReservedMetadataKey`, `serverutil.ValidateIncomingHeaders`.
- A `Grpc-Metadata-<key>` header can be forwarded as bare metadata `<key>` by
  listing its full name in `server.incomingHeaders` / `WithIncomingHeaders`,
  unless the key is reserved.
- `SecurityHeaders.Validate`.
- `prefab.WithListener` serves on a caller-supplied `net.Listener`; the
  gateway and SSE loopback connections use its address.
- Config keys `server.readHeaderTimeout`, `server.readTimeout`,
  `server.writeTimeout`, `server.idleTimeout`, `server.maxHeaderBytes` and
  options `WithReadHeaderTimeout`, `WithReadTimeout`, `WithWriteTimeout`,
  `WithIdleTimeout`, `WithMaxHeaderBytes`. Read and write timeouts default to
  none because they would cut off SSE, gRPC streams and uploads.
- `server.tls.minVersion` (`"1.2"` or `"1.3"`) and `WithTLSMinVersion`.
- `SecurityHeaders.ContentSecurityPolicy`, `CrossOriginOpenerPolicy`,
  `CrossOriginResourcePolicy`, `PermissionsPolicy` and the config keys
  `server.security.contentSecurityPolicy`, `crossOriginOpenerPolicy`,
  `crossOriginResourcePolicy`, `permissionsPolicy`. Not sent unless set.
- `prefab.HSTSDisabled`, `prefab.DefaultHSTSExpiration`,
  `prefab.XFramesOptionsDefault`, `prefab.ErrBadXFrameOptions`,
  `prefab.ErrHSTSPreloadSubdomains`, `prefab.ErrHSTSExpirationTooShort`.
- `prefab.WithGRPCStreamInterceptor`, `prefab.WithGRPCInterceptors` (unary and stream together)
  and `prefab.StreamPassthrough`.
- `logging.StreamInterceptor`, `logging.PanicMessage`, `serverutil.MethodDescriptor`,
  `serverutil.MethodOptionByName`.
- `authz.AuthzPlugin.StreamInterceptor`, `authz.MethodOptionsByName`.
- `(*errors.Error).Is`: an error derived from another with `Wrap`, `WrapPrefix`, `Append` or a `With...` method matches it with the standard library's `errors.Is`.
- `errors.ClientStatus`, `errors.IsServerFault` and `errors.GenericMessage`.
- `server.exposeErrorDetails` config key and `prefab.WithExposeErrorDetails` option to return full error text on gRPC, gRPC Gateway and JSON handler responses during development. Off by default; logs a warning at startup when on.
- `error.client_message` log field on the entry for a failed request, when the client was sent something other than the error's own text.
- `auth.WithAudience`, config key `auth.audience`.
- `auth.NewMemoryBlocklist`, `auth.Block`, `auth.RevocationExpiry`, `auth.ErrNoBlocklist`, `auth.BlocklistPurger`, `auth.BlocklistExpiryMargin`.
- The auth plugin implements `prefab.ShutdownPlugin`.
- `auth.SetIdentityCookie`, the plain `http.Handler` equivalent of `auth.SendIdentityCookie`.
- `(*auth.AuthPlugin).UsesSigningKey`, for plugins that must not share the identity token signing key.
- `authz.AuthzPlugin.AuthorizeAction`, `auth.DelegationReasonUnspecified`.
- `auth.DelegationGuard`, `auth.WithDelegationGuard` and `AuthPlugin.AddDelegationGuard`: extra
  checks every `AssumeIdentity` call must pass; any error denies.
- `magiclink.ErrLinkAlreadyUsed`, `magiclink.ErrRedeemWithGET`, `magiclink.ConfirmPath`.
- The magic-link confirmation page sets a short-lived cookie, `__Host-pf-ml-confirm` (`pf-ml-confirm` on plain-http development servers), that its form must be submitted with.
- `pwdauth.Argon2idHasher`, `pwdauth.BcryptHasher` and `pwdauth.MigratingHasher`
  (with configurable parameters and cost), the optional `pwdauth.Rehasher` and
  `pwdauth.PasswordUpdater` interfaces, and
  `pwdauth.ErrMismatchedHashAndPassword`.
- `pwdauth/pwdauthtest.PlaintextHasher` for tests and examples.
- `authz.ActionWildcard` (`Action("*")`), and `PolicyEvaluation.Action`, which records whether
  an action-specific or wildcard policy matched.
- **authz strict mode.** `authz.RequireAnnotations()` (config `authz.requireAnnotations`) denies
  unary and streaming RPCs that have no authz annotation unless they are listed with
  `authz.WithPublicMethods`. `prefab.MetaService` and `prefab.auth.AuthService` are public by
  default. Off by default in this release; it will become the default later.
- `authz.WithRequireAnnotations`, `authz.WithPublicMethods`, `AuthzPlugin.IsPublic`,
  `AuthzPlugin.MarkPublic`, `AuthzPlugin.SetRequireAnnotations`, builder equivalents, and
  `authz.ConfigKeyRequireAnnotations`.
- authz logs a startup warning listing `WithPublicMethods` entries that match no registered
  method or service.
- `oauth.Client.Trusted`, `oauth.Builder.WithConsentPage`, `oauth.ConsentRequest`, `oauth.ConsentPageRenderer`, `oauth.Builder.WithConsentSigningKey`, the `oauth.consentSigningKey` config key, and the constants `oauth.ConsentDecisionField`, `oauth.ConsentApprove`, `oauth.ConsentDeny`.
- A built-in OAuth consent page.
- The OAuth consent signing key is taken from `oauth.Builder.WithConsentSigningKey`, then `oauth.consentSigningKey`, then the server's effective CSRF key, including one set with `prefab.WithCSRFSigningKey`; a separate key is derived from whichever is used. An empty `WithConsentSigningKey` or `oauth.consentSigningKey` fails startup, and so does an `oauth.consentSigningKey` value that is shorter than 32 bytes or an obvious placeholder.
- `oauth.CodeConsumer`, an optional `TokenStore` interface (`ConsumeCode`) that makes authorization codes single use across instances. The in-memory store implements it.
- `oauth.TokenDigest`, for application code that queries a `TokenStore` with a caller's token, and `oauth.SessionIDForTokenDigest`, to block a stored access token through the auth blocklist.
- `oauth.GenerateClientSecret`, `oauth.HashClientSecret` and `oauth.IsHashedClientSecret`.
- `oauth.legacyRawTokenLookup` config key and `oauth.Builder.WithLegacyRawTokenLookup`: a migration fallback, off by default, that also looks up by raw value a token whose digest matches no record, and logs each hit. The raw lookup is made only after the store reported the misses with `oauth.ErrInvalidGrant`; any other store error fails the request as unavailable.
- `oauth.ErrPKCEInvalidChallenge`.
- `oauth.Client.AllowAnyScope`: explicit opt-in for a client that may be granted any scope. Logged as a warning at startup for clients passed to `WithClient`.
- `oauth.MaxScopeLength` and `oauth.MaxScopeItems`: the limits on a request's `scope` parameter.
- `oauth.Builder.WithDefinedScopes`: optionally declares every scope the server issues. Scopes outside the set are never granted, `Build` panics if a static client lists one, and the set is advertised as `scopes_supported`.
- `upload.maxFileSize` config key and `upload.WithMaxFileSize`, `upload.WithMaxFiles`, `upload.WithMaxMemory` options.
- `upload.WithDownloadCacheControl` and the `upload.downloadCacheControl` config key set the `Cache-Control` header of successful downloads (default `private, no-cache`), for applications whose files are public and can be cached long-term, e.g. `public, max-age=31536000, immutable`. Invalid values stop startup; a value that lets shared caches store files logs a warning when authz is installed.
- `serverutil.UncompressedWriter` returns a response writer that bypasses the server's gzip compression, for handlers that serve byte ranges or strong ETags.
- `email.smtp.tlsMode` (`auto`, `starttls`, `implicit`) and the options `email.WithRequireTLS`,
  `email.WithTLSMode` and `email.WithRootCAs`.
- `email.Message` and `email.Attachment`, a prefab-owned message type, and `Message.Validate`.
- `email.NormalizeAddress` for validating addresses supplied by users, `email.FormatAddress` for
  building `"Display Name" <addr>` safely, and `email.ParseAddress`.
- `templates.exposeConfig` config key and `templates.WithExposedConfig` option to choose which
  configuration keys templates can read. `templates.Plugin` now accepts options.
- `postgres.ConnectError`, with `Category()` and `Unredacted()`.
- `storage.ValidateIdentifier`, `storage.ValidateTablePrefix`, `storage.ValidateModelTableName`, `storage.ErrInvalidIdentifier`, `storage.MaxIdentifierLength` and `storage.SharedTableName`, for store implementations that generate SQL.
- `sqlite.SafeNew`, which returns an error where `sqlite.New` panics.
- `prefab.WithShutdownGracePeriod(d)` and the `server.shutdownGracePeriod` config key set how long `Server.Shutdown` waits for in-flight HTTP requests, and then again for plugins. Default `2s`.
- `membus.WithMaxPending(n)` and `memqueue.WithMaxPending(n)` set the backlog bound (default `DefaultMaxPending`, 10,000; negative for no limit).
- `(*membus.Bus).Dropped()` and `(*memqueue.Queue).Dropped()` report how many deliveries were dropped.

### Changed

- **Breaking:** **The minimum Go version is now 1.26** (`go 1.26.12` in `go.mod`).
  Go 1.25 is no longer a supported release, and 1.26 enables the
  `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` hybrid key exchanges by default
  alongside `X25519MLKEM768`. Modules that depend on prefab must build with Go
  1.26.12 or later. CI's golangci-lint moves to v2.9.0, the first release built
  with Go 1.26; contributors need v2.9.0 or later locally, since older builds
  refuse to load a module that targets Go 1.26 (#51).
- **Breaking:** `auth.SigningKeyFromContext` returns `([]byte, error)`.
- `prefab.SendCSRFToken` returns `""` and sets no cookie when given an empty key.
- The sample `prefab.yaml` no longer contains signing keys and does not enable ephemeral keys. Auth examples call `prefab.WithEphemeralSigningKeys()`.
- The auth and magiclink plugins read their signing key from configuration when the server starts rather than when `Plugin()` is called, so configuration loaded after the plugin is constructed is used.
- `auth.IdentityTokenCookieName` (`"pf-id"`) is now the base name of the identity cookie, not necessarily the name on the wire. Use `auth.IdentityCookieName(ctx)`.
- **Breaking:** `prefab.XFramesOptionsNone` is now `"NONE"` instead of `""`.
  The zero value of `SecurityHeaders.XFramesOptions` means the default.
- **Breaking:** An X-Frame-Options value other than `DENY`, `SAMEORIGIN` or
  `NONE` stops the server at startup, as do `server.security.xFrameOptions`
  and the deprecated `xFramesOptions` set to different values.
- **Breaking:** Invalid `server.*Timeout` values (negative, no unit, not a
  duration), a `server.maxHeaderBytes` that is not a whole number of at least
  4096, and (when TLS is enabled) an unsupported `server.tls.minVersion` stop
  the server at startup.
- A `server.*` key from the list above that is present but null or blank is
  treated as not set and gets its default.
- **Breaking:** streaming methods reached through the gateway with a non-safe HTTP method are
  CSRF-checked like unary methods (`csrf_mode` `auto`).
- **Breaking:** on client-streaming and bidirectional methods whose request type has
  `(prefab.authz.id)`/`(prefab.authz.scope)` fields and an authz action, the handler does not start
  until the client has sent its first message.
- **Breaking:** SSE endpoints return an HTTP error status (from the gRPC code) when the stream
  fails before its first event, instead of `500 Failed to start stream: ...` or `200` followed by
  an error comment. Response headers are sent with the first event.
- The server logs a startup warning when streaming methods are registered and an interceptor was
  added with `WithGRPCInterceptor` (unary only). It names each interceptor, the plugin that
  registered it, and the streaming methods.
- authz: on client-streaming and bidirectional methods, a message after the first with no id and
  no scope continues the last authorized object ("header then chunks").
- SSE streams now carry the caller's identity: `auth.IdentityFromContext` works in streaming
  handlers.
- Streaming calls are logged by the gRPC logging interceptor, as unary calls are.
- `(*errors.Error).Details()` and `LogFields()` return copies.
- `(*errors.Error).StackFrames()` is safe for concurrent use and reports inlined functions correctly.
- **Breaking:** `Error.UserPresentableMessage()` and `Error.GRPCStatus()` return the client-safe message instead of falling back to `Error()`.
- **Breaking:** Text added with `Error.Append` is diagnostic only: it is logged but not sent to clients.
- **Breaking:** A message written for an error with no code or a server-fault code (`errors.New`, `errors.Errorf`, `errors.NewC(..., codes.Internal)`) is not sent to clients even if the error is later given a client-facing code with `WithCode`, `NewC` or `Wrap`.
- **Breaking:** A non-nil error whose code is `OK` is reported to clients as `Unknown`.
- `errors.Code` and `errors.HTTPStatusCode` return the code of gRPC status errors and of `context.DeadlineExceeded` / `context.Canceled` (previously `Unknown` / 500), so JSON handlers returning them get the matching HTTP status.
- `errors.HTTPStatusCode` always returns an error status (400-599) for a non-nil error; a status outside that range set with `WithHTTPStatusCode` is ignored.
- JSON handler error responses include `details`, like gateway responses.
- Error responses to native gRPC calls carry a `prefab-error-presented` trailer, used internally by the gateway.
- `oauth.RequireScope` / `RequireAnyScope`, `oauth.Client.Validate`, magic-link token parsing, upload backend failures, Google state and id token validation, delegation identity validation and api key lookup return fixed client messages instead of library or application error text.
- **Breaking:** `auth.WithExpiration` or `auth.expiration` under one second (which includes zero, negative values and a bare number such as `3600`, read as nanoseconds) is an error from `Server.Start()` instead of producing tokens that expire immediately. The message says to use a unit.
- **Breaking:** `auth.ErrInvalidToken` carries `codes.Unauthenticated` (HTTP 401) instead of `InvalidArgument` (400), so every rejected identity token, and an unknown or expired OAuth bearer token, is a 401.
- **Breaking:** an `auth.audience` that is set but blank, or `auth.WithAudience("")`, is an error from `Server.Start()`.
- The fallback token lifetime for contexts without a configured expiration (test contexts) is 24h, matching the documented default. It was 30 days.
- `auth.WithIdentityForTest` supplies an identity that has no `Subject` or no `SessionID` unchanged through an identity extractor, without a token; such an identity is not a first-party session. Identities with both still travel in a token.
- An expired identity token is reported as `auth.ErrExpired` (`token has expired`); other invalid tokens as `unauthenticated`.
- **Breaking:** `auth.Blocklist.Block` is now `Block(ctx, key string, expiresAt time.Time) (added bool, err error)`. It must be atomic per key and reports whether this call blocked the key.
- `Logout` with no valid token to revoke clears the cookie and succeeds; it used to return `identity not found`.
- `auth.BlockedToken` has a new `ExpiresAt` field, and its `PK` method has a value receiver.
- `auth.WithSigningKeyForTest` and `auth.WithIdentityForTest` add an in-memory blocklist to the context when it has none.
- The "auth is running without a token blocklist" startup warning is replaced by a warning that the in-memory blocklist is in use.
- `AuthService.Login` logs the redirect it sends as scheme, host and path only. The query string, which for Google holds the OAuth `state` and PKCE challenge, is no longer written to the log. This applies to every login provider.
- **Breaking:** `auth.Authorizer` is now
  `AuthorizeAction(ctx context.Context, params auth.AuthorizeParams) error` (was
  `Authorize(ctx, params any) error`).
- **Breaking:** with delegation enabled and no `WithAdminChecker`, a registered plugin named
  `authz` that does not implement `auth.Authorizer` is a startup error (was a warning).
- `magiclink`: a negative `auth.magiclink.expiration` is rejected at startup.
- A session created from a magic link has its own session ID; it no longer reuses the link token's ID.
- After signing in through the default emailed link the browser is redirected to the path of the server `address`; it used to be shown the JSON login response.
- The magic-link email subject has leading, trailing and repeated whitespace removed.
- **Breaking:** **`pwdauth.DefaultHasher` is now declared as a `Hasher`** rather
  than a concrete bcrypt type. Code that hashes new passwords with
  `DefaultHasher.Generate` now produces Argon2id hashes; use
  `pwdauth.BcryptHasher{}` to keep producing bcrypt.
- **Breaking:** `authz.DefinePolicy` / `WithPolicy` panic for an empty action or an action that
  contains `*` but is not exactly `"*"` (for example `"documents.*"`). Such patterns were never
  supported and never matched.
- **Breaking:** `MembershipRoles` returns no roles, without calling the lookup, when the object's
  scope ID is empty.
- The `/debug/authz` output lists wildcard policies first and prints actions and roles in a
  stable, sorted order.
- **Breaking:** the server fails to start if a registered gRPC method has
  `(prefab.authz.resource)` and its request type does not have exactly one field tagged
  `(prefab.authz.id)`, or has `(prefab.authz.resource)` without `(prefab.authz.action)`. All such
  methods are listed in one error.
- **Breaking:** requests to resource-annotated methods with an unset id field are rejected with
  `InvalidArgument`. For plain proto3 fields the zero value counts as unset; for `optional`
  fields only a field that was not sent does.
- The authz plugin logs a startup notice when strict mode is neither enabled nor explicitly
  disabled.
- `authz.AsObjectFetcher` / `AsRoleDescriber` return `Internal` on a type mismatch (previously an
  error with code 0).
- **Breaking:** `ClientStore.GetClient` returns the hashed form of the secret for clients registered with `oauth.Builder.WithClient`.
- **Breaking:** the prefix `sha256:` is reserved in `oauth.Client.Secret`. A plaintext secret that begins with it is rejected by `Client.Validate` (`WithClient` panics), or, if it is followed by exactly 43 base64url characters, is taken for a digest and no longer authenticates.
- **Breaking:** `oauth.Builder.WithUserAuthorizationHandler` only resolves the signed-in user. It is called after the client and redirect URI are validated, on the initial request and again on the consent form POST, and returning a subject no longer authorizes the request for an untrusted client.
- **Breaking:** an OAuth issuer with a path (for example `https://example.com/auth`) fails startup: the endpoints are served at the host root.
- The redirect to the client keeps the registered redirect URI's query exactly as registered and appends the response parameters; it was previously re-encoded, which dropped pairs such as `a=1;b=2`.
- A `TokenStore` must report a missing record with `oauth.ErrInvalidGrant`; this is now documented. Other errors are answered with `500`, or as unavailable (`503`) while `oauth.legacyRawTokenLookup` is on.
- **Breaking:** `redirect_uri` is required on authorization requests and must exactly match a registered URI, including for clients with a single registered URI.
- **Breaking:** authorization request errors other than an invalid client or redirect URI (missing PKCE, unsupported `response_type`, invalid scope, unauthenticated user) are reported by redirecting to the client with `error` and `state`. PKCE errors were previously a `400` JSON body, and an unauthenticated user was reported as `server_error`; it is now `access_denied`.
- **Breaking:** an authorization request in which any parameter appears more than once is rejected with `400 invalid_request`, and methods other than GET and POST get `405` with `Allow: GET, POST`.
- `examples/oauthserver` uses the built-in consent page.
- **Breaking:** The OAuth `scope` parameter is parsed strictly per RFC 6749 §3.3 on every grant. Only the space character separates scopes; tabs, newlines, non-ASCII characters, `"` and `\` are rejected with `invalid_scope`. Extra spaces and duplicate scopes are removed, and the normalised value is what is stored, returned and introspected. A token request with more than one `scope` parameter is rejected with `invalid_request`. The scope of a grant that is already stored is still read leniently on refresh, so grants written by earlier versions with other whitespace separators keep working.
- **Breaking:** `oauth.Client.Validate` rejects `Scopes` entries that are not a single scope name (for example `"read write"`), and a client that sets both `Scopes` and `AllowAnyScope`. `WithClient` panics on either.
- **Breaking:** `oauth.HasAllScopes` returns false when called with no scopes, and `oauth.HasScope` returns false for an empty scope name.
- **Breaking:** Upload requests over a size limit return HTTP 413 instead of 400, and requests that are not `multipart/form-data` return 415 instead of 400. Error messages state the limit.
- **Breaking:** `prefab.New` panics when `upload.maxFiles` or `upload.maxMemory` is zero or negative, or `upload.maxFileSize` is negative or larger than `upload.maxMemory`. The message names the key.
- **Breaking:** A multipart part with a non-empty `filename` is treated as a file whatever its disposition type and whether or not it has a field name; parts with `Content-Disposition: attachment; filename=...` or with no `name` were ignored before. Non-file form fields are discarded without buffering and count towards `upload.maxMemory`.
- The upload response lists files in the order they were sent.
- **Breaking:** Non-image downloads (PDF, text, audio, video, archives) are sent as attachments. Audio, video and fonts keep their real `Content-Type`, so embedding them still works.
- **Breaking:** Files of non-default types are stored under a fixed extension per detected type (`text/html` is always `.html`). On hosts whose MIME database preferred another extension, re-uploading the same content now yields a different path. Existing files remain readable.
- **Breaking:** `upload.validTypes` entries are matched case-insensitively, ignoring surrounding whitespace and parameters. Entries such as `Text/HTML` or `text/html; charset=utf-8`, which never matched anything before, now allow that type.
- **Breaking:** Downloads are no longer gzip-compressed by the server, whatever the client's `Accept-Encoding`. The bytes sent are the bytes stored, so the byte ranges and strong `ETag` added in this release mean the same thing for every client.
- The download endpoint answers `If-None-Match` and single-range `Range` requests. Multi-range requests receive the full file. The `ETag` is the content hash from the stored name, so a matching `If-None-Match` is answered with `304` after authorization without reading the file from the backend.
- **Breaking:** `EmailPlugin.Send` takes `*email.Message` instead of `*gomail.Message`.
- **Breaking:** The `email.Sender` interface is now `Send(ctx context.Context, msg *email.Message) error`
  (was `DialAndSend(*gomail.Message) error`).
- The email plugin uses `github.com/wneessen/go-mail` in place of the unmaintained
  `gopkg.in/gomail.v2`.
- `email.smtp.username` and `email.smtp.password` are optional (set both or neither), and with
  `email.WithSender` the SMTP settings are not required at all.
- **Breaking:** The SMTP sender rejects addresses with non-ASCII characters in the local part or
  domain (no SMTPUTF8 or IDN support); use the `xn--` form of the domain.
- **Breaking:** A template file that reads a literal config key that is not exposed (for example
  `{{index .Config "app.version"}}`) fails to load, with an error naming the template and the key.
  Inside `{{define}}` blocks the same finding is logged as a warning.
- `templates`: a warning is logged at startup when `templates.alwaysParse` is enabled. It is a development-only setting; the default remains `false`.
- **Breaking:** the SQL stores reject a table prefix or registered model name containing anything other than ASCII letters, digits and underscores, a table name (prefix plus model name) that starts with a digit or is longer than 63 bytes, and a model named `default`. The PostgreSQL store rejects a schema that is not `^[A-Za-z_][A-Za-z0-9_]*$`, including a hand-quoted one. [The upgrade guide](docs/upgrading-0.7.md#storage) lists every case.
- **Breaking:** errors from `postgres.SafeNew` (and panics from `postgres.New`) for connection failures no longer include or wrap the driver's error.
- `postgres.SafeNew` checks its options before connecting.
- `plugins/storage/sqlite` and `plugins/storage/postgres` report a model that cannot be encoded on insert as `storage.ErrInvalidModel` (`InvalidArgument`) instead of an uncoded error.
- The SQLite store sets `busy_timeout` to 5 seconds unless the connection string sets it, so concurrent writers wait instead of failing with `SQLITE_BUSY`.
- **Breaking:** the in-memory event bus and work queue no longer block the publisher and can drop. Previously `Publish`/`Enqueue` blocked once 500 deliveries were queued and never dropped an accepted message while the process lived. Now they never block; at most 10,000 deliveries wait for a worker and any beyond that are dropped, counted and logged; and at the shutdown deadline deliveries that have not started are discarded.
- `Server.Shutdown` can take up to twice the grace period (4s by default): one period for HTTP, one for plugins.
- The context passed to event and task handlers is cancelled once `Shutdown` returns.
- An idle in-memory bus or queue holds no goroutines.

### Deprecated

- `prefab.WarnIfWeakSigningKey`: use `prefab.ValidateSigningKey` or `prefab.ResolveSigningKey` and return the error.
- Config key `server.security.xFramesOptions`; use
  `server.security.xFrameOptions`.

### Removed

- **Breaking:** `auth.MaybeBlock(ctx, key)`. Use `auth.Block(ctx, key, expiresAt) (added bool, err error)`, which returns `auth.ErrNoBlocklist` when the context has no blocklist instead of doing nothing.
- **Breaking:** `pwdauth.TestHasher`, so that a hasher that stores plaintext
  cannot be wired into production from the main package. Use
  `pwdauthtest.PlaintextHasher{}` in tests.
- The request-derived issuer fallback in the OAuth metadata endpoint (see Security).
- **Breaking:** The dependency on `gopkg.in/gomail.v2`. Applications that import it only to build
  messages for prefab can drop it.

### Fixed

- Setting a list key from a `PF__` environment variable silently produced an
  empty list (and discarded the list from `prefab.yaml`).
- Unary calls to a method registered without a proto descriptor (hand-written
  `grpc.ServiceDesc`) no longer panic in the CSRF and authz interceptors.
  `serverutil.MethodOption` returns "no option" for such methods instead of panicking.
- `server.security.xFrameOptions`, the key used in the documentation and the
  sample `prefab.yaml`, is now read. Previously only the undocumented spelling
  `xFramesOptions` had any effect.
- `SecurityHeaders.Apply` returned an HSTS preload error only on the first
  call and then served responses without the header.
- `errors.Mark` no longer shares the details and log fields of the error it marks, and `errors.Mark(errors.WrapPrefix(err, "p", 0), 0).Error()` no longer repeats the prefix.
- Stack traces of `errors.New` and `errors.Codef` start at the caller instead of inside the errors package.
- JSON handler error responses now send `Content-Type: application/json`, and never use a 2xx or 3xx status.
- A nil `*errors.Error` stored in an `error` value no longer panics when it is presented or logged.
- Google id token validation failures and upload backend failures are logged once instead of twice.
- `auth.Plugin()` no longer panics with `invalid value: auth.expiration=0s` when `auth.expiration` is not set by a config file or the environment. The 24h default applies regardless of when the plugin is constructed.
- **auth/authz: identity delegation works with the authz plugin.** `auth.Authorizer` did not match
  the authz plugin's method, so with `WithDelegationEnabled(true)` and the stock authz plugin every
  `AssumeIdentity` call failed with `FailedPrecondition`. The authz plugin now implements
  `auth.Authorizer` (checked at compile time) and authorizes `auth.assume_identity` on
  `auth:delegation`.
- **auth: delegated tokens issued without a reason are valid.** With
  `WithDelegationRequireReason(false)` and no reason, the issued token failed validation. The
  reason is recorded as `auth.DelegationReasonUnspecified`.
- A Google callback without an authorization code (the user declined, or Google returned an error) now ends the login with a 400. It was previously treated as a request to start a new login and sent the user back to Google.
- `upload.Plugin()` ignored its registered config defaults when no config file or environment variable set them: every setting was a zero value and `prefab.New` panicked with `http: invalid pattern`. Settings are now resolved on first use, after defaults are loaded. Options still override config.
- Downloads of the default image types were sent with an empty `Content-Type` header.
- The upload plugin logs a startup warning for `upload.validTypes` entries that content detection never reports and that therefore had no effect (`image/svg+xml`, `text/javascript`, `text/css`, `application/json`, `audio/basic`, ...).
- `templates`: `Render` and `Load` are now safe for concurrent use. With `templates.alwaysParse: true` concurrent renders rebuilt and mutated one shared template set, which could crash the process or render the wrong output; `Load` concurrent with `Render` had the same race. Templates are now parsed into a new set that is swapped in atomically, and `alwaysParse` parses into a private set per render.
- `templates`: `Load` can be called after templates have been rendered (it used to fail with `html/template: cannot Parse after Execute` unless `alwaysParse` was on), and a `Load` that fails no longer leaves a partly parsed template set or the failed directory installed.
- `storage.Name` is safe for concurrent use. Concurrent first calls for different model types could crash the process with `fatal error: concurrent map writes`.
- The SQLite and PostgreSQL stores guard their set of registered models, so `InitModel` can run while the store is in use.
- `InitModel` registers a model's dedicated table only after creating it. A failed `CREATE TABLE` used to leave the model pointing at a table that did not exist.
- Reserved words work as table names in both SQL stores, and `sqlite.WithPrefix("")` works.
- `memstore`: `List` could deadlock the store when another goroutine wrote at the same time.
- **`membus.Publish` and `memqueue.Enqueue` no longer panic after `Shutdown`.** They used to send on a closed channel, which crashed the process from whatever goroutine published late. A message published after shutdown is now dropped, counted and logged.
- **Publishing from inside a handler no longer deadlocks the in-memory event bus or work queue**, and a full queue no longer blocks the publisher.
- **Plugins get their own time to shut down.** `Server.Shutdown` used to hand plugins the context it had already spent draining HTTP, so an open SSE or gRPC stream left the event bus and work queue no time and they discarded their backlog. Plugins now get a full grace period after the HTTP drain, even if the server's base context has been cancelled.
- Plugin shutdown errors are logged and returned from `Server.Shutdown` (joined with the HTTP error). They used to be silently dropped.
- `Registry.Shutdown` shuts down every plugin even when one fails, and returns all the errors joined. It used to stop at the first error.
- `Shutdown` on the in-memory bus and queue honours its context: at the deadline it discards deliveries that have not started, cancels the context passed to handlers, and returns an error saying how many handlers were still running and how many deliveries were discarded. Follow-up messages published by handlers while it drains are handled as long as time remains.
- `Wait` can be called concurrently with `Publish`/`Enqueue` (it no longer uses a `sync.WaitGroup`). `Wait` and `Shutdown` return an error instead of deadlocking when called with a handler's own context.
- A panic in an event or task handler is contained even if logging it fails, and a handler that calls `runtime.Goexit` no longer loses a worker.
- `Server.Shutdown` can be called before or while `Server.Start` is starting up. It used to crash with a nil pointer dereference in whichever of the two lost the race. A `Start` that runs after `Shutdown` returns nil without serving.

### Documentation

- New [docs/upgrading-0.7.md](docs/upgrading-0.7.md): the upgrade guide from 0.6.2, with the steps to take before deploying, a section for each area, tables of the new and changed configuration keys and of the changed HTTP statuses and error messages, and the known limitations of this release.
- New "Signing keys" section in `docs/security.md`; examples across the docs no longer show literal signing keys.
- Added a "Cryptography Roadmap and Post-Quantum Readiness" section to `docs/security.md`: the status of each crypto hardening item (what shipped in 0.6.2 and 0.7.0), what in prefab is and is not quantum-safe today (symmetric HS256/HMAC tokens and TLS 1.3 hybrid key exchange versus TLS 1.2 and classical certificates), why HS256 remains the default for identity tokens, and the future work that is not scheduled (opt-in asymmetric signing with ML-DSA or a hybrid rather than RS256/ES256, TLS 1.3 as the default minimum, signing key rotation). (#51)
- docs/configuration.md: lists in environment variables, how to register an
  application's own list keys, and how to keep the environment above
  application config files with `LoadConfigEnv`.
- `docs/security.md` has a new "Cookies" section: names, when cookies are `Secure`, the `__Host-` prefix, the `SameSite` choices and caching. README, `docs/configuration.md` and the prefab-dev skill are updated to match.
- docs/security.md: how the CSRF header shortcut depends on `corsAllowHeaders`
  and `corsOrigins`, how `auto` mode decides, the trust model for native gRPC
  clients, which HTTP headers become gRPC metadata, and the known limitation
  that the auth plugin's `GET` login and logout bindings are not CSRF-checked. Corrected the
  double-submit example (the token goes in the `csrf-token` query parameter)
  and the `corsAllowHeaders` key name.
- docs/security.md: table of security headers with defaults, recommended
  values for CSP/COOP/CORP/Permissions-Policy, HTTP server limits with the
  SSE/stream caveat, TLS minimum version, and that hybrid post-quantum key
  exchange only applies to TLS 1.3 connections. Corrected config key and field
  names (`corsAllowMethods`, `corsAllowHeaders`, `XFramesOptions`,
  `HSTSExpiration`).
- `docs/security.md`: "Streaming RPCs and SSE" (interceptors, CSRF on streams, CSRF and SSE,
  identity on SSE). `docs/authz.md`: "Streaming RPCs".
- The prefab-dev skill (`errors.md`) has a section on error immutability.
- `docs/security.md`, `docs/configuration.md` and the prefab-dev skill (`errors.md`, `security.md`) describe what clients see and the development switch.
- `docs/authz.md`: precedence of wildcard, action-specific and inherited policies; machine
  identities (OAuth client credentials) have no subject and never match ownership roles.
- `docs/authz.md`: "Identity Delegation (AssumeIdentity)".
- `docs/authz.md`: "Strict Mode (Require Annotations)" and the object-id requirement.
- `plugins/oauth/README.md` and the `oauth-server` skill resource describe hashed token storage, what a custom `TokenStore` must do, the three migration options and what the fallback exposes, hashed client secrets and the reserved `sha256:` prefix, and how to end a token or a grant (`/oauth/revoke`, removing records, blocking the session; not `Logout`).
- `plugins/oauth/README.md` and the `oauth-server` skill resource cover consent, trusted clients, custom consent pages, who may use the authorization endpoint, authorization request and redirect URI rules, issuer configuration, and what a `TokenStore` shared between instances must do. `docs/plugins.md` and the `plugins` skill resource mention `prefab.CSRFSigningKeyFromContext`.
- `plugins/oauth/README.md` has a new Scopes section covering the allowlist, scope syntax, `WithDefinedScopes` and per-grant behaviour; the prefab-dev OAuth resource is updated to match.
- `uploads.md` documents the three limits, what each bounds, which parts count as files, the error responses, what is stored when a request fails, the memory one request uses, the absence of a concurrency limit and of a read deadline (with `server.readTimeout` as the remedy), and the built-in backends (replacing a hand-written filesystem backend example that joined paths unsafely).
- The upload package documentation and `uploads.md` no longer describe stored names as a "salted hash". Names are the plain SHA-256 of the content: identical content has an identical path that anyone holding the content can compute, and access control is the authz check on download.
- `uploads.md`: allowed-type guidance, how types are detected, the download response table, that the inline list is fixed (no option for PDF and the like in this release), caching behaviour and the trade-offs of each `Cache-Control` choice.
- Corrected the environment variable names for SMTP credentials
  (`PF__EMAIL__SMTP__USERNAME`, `PF__EMAIL__SMTP__PASSWORD`).
- Corrected the template docs: `.Config` is a flat map keyed by the full dotted name
  (`{{index .Config "app.version"}}`), not a nested structure.
- Documented `templates.alwaysParse` as development-only (docs, plugin skill resource, sample `prefab.yaml`) and the concurrency guarantees of `Render` and `Load`.
- `postgres.SafeNew` and `sqlite.SafeNew` are documented as the preferred constructors. The identifier rules, the lower-casing of PostgreSQL identifiers, the connection error categories and the lack of at-rest encryption for SQLite files are documented.
- Delivery guarantees (at-most-once, no retry, not durable), the backlog bound, how to read `Dropped()` and shutdown behaviour are documented on `membus` and `memqueue` and in the prefab-dev skill, whose event bus page also had an out-of-date API.

## [0.6.2] - 2026-12-17

This is a security release. It fixes two vulnerabilities (path traversal in the
upload plugin, GHSA-c674-v82c-3cq8; login-token leak through `redirect_uri`,
GHSA-9gjj-4f4w-94jq) and tightens several defaults. It still builds with Go
1.25.

### Upgrading from 0.6.1

Most applications need no code changes, but check each of these:

1. **Frontend on a different origin from the API?** Login and logout now reject
   a `redirect_uri` that is not a path on the server (`/dashboard`) or a URL on
   the server's own `address`. Add every other origin you redirect to:

   ```yaml
   auth:
     redirectAllowlist:
       - https://app.example.com
   ```

   or `auth.Plugin(auth.WithRedirectAllowlist("https://app.example.com"))`.

   - Entries are exact `http(s)` origins: no wildcards, no paths, no custom
     schemes (`myapp://`). A malformed entry stops the server at startup.
   - The key is a list, and list-valued keys cannot be set from a `PF__`
     environment variable. If you configure by environment, read your own
     variable and pass it to `auth.WithRedirectAllowlist`.
   - Check that the top-level `address` setting (`PF__ADDRESS`) is the URL
     users actually see. It is the one origin allowed by default.
   - A relative value with no leading slash (`dashboard`) is now rejected; send
     `/dashboard`.
   - Symptom if missed: login returns `InvalidArgument: auth: redirect_uri is
     not allowed`; logout succeeds but lands on the server address.

2. **Magic-link emails.** The emailed link is now always absolute, and the token
   is always the `token` query parameter. A relative `redirect_uri` is resolved
   against `address`, and other query parameters may be reordered. Frontends
   that read `token` from the query string need no change.

3. **Signing keys.** Set `auth.signingKey`, `auth.magiclink.signingKey` and
   `server.csrfSigningKey` to distinct random values of at least 32 bytes, for
   example from `openssl rand -hex 32`.

   - Shorter keys still work in this release but log a warning at startup, and
     will be rejected in 0.7.0.
   - Changing a key invalidates what it signed: users are logged out, and
     outstanding magic links and CSRF tokens stop working. Plan the rotation.
   - An empty or whitespace-only key is now ignored and replaced with a random
     per-process key. If more than one instance ran that way, tokens stop
     validating across instances until you set a real key.
   - If you copied keys from this repository's sample `prefab.yaml`
     (`helloworld`, or the new `dev-only-...` placeholders), replace them.

4. **Using the upload plugin?** The `domain` and `folder` query parameters must
   each be a single path segment: no `/` or `\`, no control characters, no
   trailing dot or space, at most 255 bytes. Clients that sent nested values
   such as `folder=a/b` get `InvalidArgument` and must flatten them. Code that
   calls `FSBackend.Save` or `Get` directly must pass a relative path with no
   leading slash.

5. **Calling the CSRF helpers yourself?** `prefab.VerifyCSRFToken` and
   `prefab.VerifyCSRF` now fail for every token when the key is empty. Make
   sure the key you pass is set. Rename `WithCRSFSigningKey` to
   `WithCSRFSigningKey`; the misspelled name still works but is deprecated.

6. **New startup warning about revocation.** If the auth plugin has no blocklist
   and `auth.expiration` is over one hour (the default is 24h), it warns that
   tokens cannot be revoked. Register a storage plugin or pass
   `auth.WithBlocklist` to enable revocation, or shorten `auth.expiration`.
   Nothing breaks if you leave it.

7. **Minting identity tokens outside prefab?** Tokens must be signed with HS256
   and carry `exp` and `auth_time`. Tokens minted by prefab already do.

### Security

- **Upload plugin: path traversal in uploads and downloads.** The `domain` and
  `folder` query parameters of the upload endpoint were used as path components
  without validation, so a value such as `../../x` wrote the uploaded file
  outside the configured storage root. The same values were used as the
  authorization scope, so the scope that was checked was not the location that
  was written. The download handler had the equivalent flaw for reads, masked
  only by `http.ServeMux` path cleaning.

  Every path segment must now be a single literal component, checked before
  authorization: not empty, `.` or `..`; at most 255 bytes; free of `/`, `\`
  and control characters; and not ending in a dot or space (which Windows
  strips, so the authorized scope could differ from the directory written).
  Requests that relied on nested `domain` or `folder` values, or on values
  containing a backslash, are now rejected with `InvalidArgument`.

  `FSBackend` independently rejects any path that is not local to its root and
  performs all file access through an `os.Root`, so symbolic links inside the
  root cannot be followed out of it.
- **Upload plugin: storage errors no longer disclose the storage path.**
  Backend failures were returned to the client verbatim, including OS error
  text with the absolute path of the storage root. They are now logged and
  replaced with a generic `Internal` error.
- **Auth: `redirect_uri` is now validated on login and logout.** The value was
  taken from the client and used unchecked. The magic-link provider appended
  the login token to it and emailed the result, so an attacker could request a
  link for a victim's address with `redirect_uri` set to a site they control;
  the victim received a genuine email whose link delivered a working token to
  the attacker. The same gap made login and logout open redirects.

  `redirect_uri` must now be a path on the server or an absolute `http(s)` URL
  whose origin matches the server `address` or an entry in the new
  `auth.redirectAllowlist` config key (option `auth.WithRedirectAllowlist`).
  On login, everything else is rejected with `InvalidArgument`
  (`auth.ErrInvalidRedirect`) before any login provider runs. On logout, a
  disallowed target is ignored and the user is sent to the server address, so a
  bad redirect never prevents logging out.

  Origins are compared exactly, after removing a default port. Hosts must be
  ASCII: internationalized names match only in punycode (`xn--`) form, because
  Go and browsers normalize non-ASCII hosts differently. Malformed
  `auth.redirectAllowlist` entries now fail at startup.

  The magic-link provider also builds its emailed link by parsing the redirect
  target instead of concatenating strings: the link is always absolute, and the
  token is always a query parameter (previously a target containing a `#`
  fragment put the token inside the fragment).

  **Action required** if your frontend is on a different origin from the API:
  add that origin to `auth.redirectAllowlist`.
- **JWT parsing now pins HS256.** `auth.ParseIdentityToken` and the magic-link
  token parser pass `jwt.WithValidMethods([]string{"HS256"})`, so tokens signed
  with any other algorithm are rejected even when the signature would verify.
  This was not exploitable (an HMAC key only satisfies the HMAC family), but the
  allowlist is the standard guard against algorithm confusion. Compatible unless
  something mints HS384/HS512 tokens with the same key (#51, #52).
- **Identity and magic-link tokens must carry `exp`.** Both parsers now pass
  `jwt.WithExpirationRequired()`, so a validly signed token with no expiry is
  rejected instead of being valid forever. Prefab has always set `exp` on the
  tokens it mints, so this only affects tokens minted elsewhere with the same
  key.
- **A token without `auth_time` no longer panics.** `ParseIdentityToken`
  dereferenced the claim unconditionally; a signed token omitting it now
  returns `ErrInvalidToken`.
- **Empty signing keys are no longer used.** `WithCRSFSigningKey("")` and
  `auth.WithSigningKey("")` previously replaced the configured (or randomly
  generated) key with an empty one, so CSRF tokens and identity tokens were
  HMAC-signed with an empty key and forgeable. Both options now log a warning
  and keep the existing key, and whitespace-only keys (from options or config)
  are treated the same as unset. `VerifyCSRFToken` and `VerifyCSRF` reject every
  token when called with an empty key, and an empty JWT key in the request
  context falls back to the per-process key (#52).

  A multi-instance deployment that relied on an empty key now gets a different
  random key per instance, so tokens stop validating across instances until a
  real key is configured.
- **Startup warning for short signing keys.** The CSRF key, `auth.signingKey`
  and `auth.magiclink.signingKey` log a warning when shorter than the new
  `prefab.MinSigningKeyBytes` (32), or when it is one of the `dev-only-`
  placeholder keys from the sample `prefab.yaml`. This will become an error in
  v0.7.0 (#51, #52).
- **Startup warning when tokens cannot be revoked.** The auth plugin warns when
  it has no blocklist and `auth.expiration` is longer than one hour (#52).
- **TLS defaults are guarded against narrowing.** `safeTLSConfig` leaves
  `CurvePreferences` nil so servers and clients inherit Go's default key
  exchange groups, including the hybrid post-quantum `X25519MLKEM768`. This is
  now documented in code and covered by tests, including a handshake test
  asserting the hybrid group is negotiated. No behavior change (#51).

### Added

- `auth.ValidateRedirectURI`, `auth.ParseRedirectOrigin`,
  `auth.ErrInvalidRedirect`, `auth.WithRedirectAllowlist` and the
  `auth.redirectAllowlist` config key.
- `prefab.WithCSRFSigningKey`, the correctly spelled replacement for
  `WithCRSFSigningKey`.
- `prefab.MinSigningKeyBytes`, `prefab.WarnIfWeakSigningKey` and
  `prefab.IsBlankSigningKey`.

### Changed

- The repository's sample `prefab.yaml` uses distinct `dev-only-` placeholder
  keys instead of `helloworld`. Servers started with them log a warning.

### Deprecated

- `prefab.WithCRSFSigningKey` (misspelled). Use `WithCSRFSigningKey`.

### Documentation

- Security docs note that applications building their own `tls.Config` should
  leave `CurvePreferences` unset (or include `tls.X25519MLKEM768`) (#51, #52).
- Postgres production examples now show `sslmode=verify-full` and mention the
  CA bundle; `sslmode=disable` is kept only for the local development example
  (#51).

## [0.6.1] - 2026-08-06

### Added

- **Wildcard `"*"` CORS origin.** `SecurityHeaders.CORSOrigins` (config
  `server.security.corsOrigins`) now accepts a `"*"` sentinel that emits a
  literal `Access-Control-Allow-Origin: *` for every request, so a genuinely
  public API can serve arbitrary browser origins. This is distinct from — and
  safer than — reflecting the caller's `Origin`:

  - `"*"` **cannot be combined with credentials**. The Fetch spec forbids the
    pairing, so prefab now fails fast with the new exported
    `ErrCORSWildcardCredentials` instead of shipping an unusable policy (or one a
    later "fix" turns into a credentialed cross-origin hole by reflecting the
    origin). The check runs on every `Apply`, not just the first.
  - Wildcard mode omits `Vary: Origin`, since the response no longer varies by
    request `Origin`.

  The exact-match allowlist path and all preflight/expose-header handling are
  unchanged.

## [0.6.0] - 2026-07-09

### Added

- **ETag plugin (`etag.Plugin()`) for conditional requests.** Handlers advertise
  a validator and short-circuit response generation when the caller already
  holds a current copy:

  ```go
  if err := etag.Guard(ctx, etag.Weak(version)); err != nil {
      return nil, err // 304 / not-modified; the expensive load below is skipped
  }
  ```

  `etag.Matches` is also exposed for handlers that need custom logic before
  bailing. The plugin is transport agnostic: it reads `If-None-Match` from the
  HTTP header (Gateway) or `if-none-match` request metadata (native gRPC), and
  signals not-modified via a `304` status (Gateway) or a `prefab-not-modified`
  response metadata flag with an `OK` status (native gRPC), so it never overloads
  a gRPC error code. Client helpers `etag.IfNoneMatch`, `etag.IsNotModified`, and
  `etag.ETag` support native callers. See `examples/etag` for a curl-driven demo.

### Changed

- **Gateway responses now enforce conditional-response hygiene.** A `304 Not
  Modified` emitted via `serverutil.SendStatusCode` is stripped of its body and
  content headers (per RFC 7232) before being written. Applied only to the
  Gateway mux, so streaming endpoints are unaffected.

## [0.5.0] - 2026-06-17

### Security

- **PKCE is now enforced for public OAuth clients by default.** The
  `oauth.enforcePkce` config now defaults to `true`, so public clients must use
  `S256` PKCE (the `plain` method is rejected). Set `oauth.enforcePkce=false` to
  restore the previous behavior. **Breaking** for public clients that were not
  already sending a `code_challenge`.
- **CSRF signing key now fails safe.** When `server.csrfSigningKey` is unset, a
  random key is generated at startup and a warning is logged, instead of
  silently signing tokens with an empty key.
- **JWT fallback signing key is no longer a hardcoded constant.** Token
  operations that run on a context without the injected signing key now use an
  ephemeral, randomly generated per-process key (with a one-time warning) rather
  than a value baked into the source.
- **`/debug/authz` is now opt-in.** The endpoint, which exposes the full role
  hierarchy and policy set, is disabled by default and must be enabled with
  `authz.WithDebugEndpoint()`.
- **OAuth warns when using the in-memory token store.** The plugin now logs a
  warning at startup when no persistent `TokenStore` is configured, since tokens
  are otherwise lost on restart and not shared across instances.

### Added

- **OAuth fail-closed scope guards:** `oauth.RequireScope`, `oauth.RequireOAuth`,
  and `oauth.RequireAnyScope`. Unlike a bare `IsOAuthRequest`/`HasScope` check
  (which skips for first-party cookie sessions), these reject non-OAuth requests,
  making them the correct guard for OAuth-only endpoints where scope is the
  authorization boundary. The OAuth plugin README now documents both models.
- GitHub Actions CI workflow running build, vet, test, staticcheck, and
  golangci-lint on pushes and pull requests.
- `SECURITY.md`, `CONTRIBUTING.md`, and this `CHANGELOG.md`.

### Changed

- **SQLite store is now pure Go.** Replaced the CGO-based `mattn/go-sqlite3`
  driver with `modernc.org/sqlite`, so the entire module builds and tests with
  `CGO_ENABLED=0` and no C toolchain. The DSN no longer supports the
  mattn-specific `_auth` userauth parameters.
- `staticcheck` is now a managed Go tool dependency; `make test` invokes it via
  `go tool staticcheck` and no longer requires a separate global install.

### Fixed

- README: corrected the default port (`8000`), fixed broken storage plugin
  links, removed a stray parenthesis in the blocklist example, listed the Work
  Queue plugin, and clarified the storage backend options. Corrected the Go
  version in `docs/README.md`.

## [0.4.2]

### Fixed

- **upload:** stored uploads now use a deterministic file extension (e.g.
  `image/jpeg` → `.jpg`) instead of a host-dependent value from the mime
  database.
- **server:** replaced the deprecated `h2c.NewHandler` with
  `http.Server.Protocols` for cleartext HTTP/2.
- **build:** corrected the `GOPATH` path used during protobuf generation.

### Changed

- **deps:** updated dependencies, including `golang.org/x/crypto`,
  `golang.org/x/net`, and `golang.org/x/sys`, resolving outstanding
  vulnerability advisories reported by `govulncheck`.

## Earlier releases

See the [releases page](https://github.com/dpup/prefab/releases) and the git
history for changes prior to 0.4.2.

[Unreleased]: https://github.com/dpup/prefab/compare/v0.8.0...HEAD
[0.8.0]: https://github.com/dpup/prefab/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/dpup/prefab/compare/v0.6.2...v0.7.0
[0.6.2]: https://github.com/dpup/prefab/compare/v0.6.1...v0.6.2
[0.6.1]: https://github.com/dpup/prefab/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/dpup/prefab/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/dpup/prefab/compare/v0.4.2...v0.5.0
[0.4.2]: https://github.com/dpup/prefab/releases/tag/v0.4.2
