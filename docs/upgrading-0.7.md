# Upgrading from 0.6.2 to 0.7.0

v0.7.0 is a breaking, security-hardening release. Defaults that were unsafe now fail closed: several misconfigurations that 0.6.2 accepted with a warning (or silently) stop the server at startup, and several things clients could do are refused.

How to use this guide:

1. Work through [Before you deploy](#before-you-deploy). Every step there breaks a running production system, or signs users out, if it is skipped.
2. Read the sections for the areas your application uses and skip the rest. Each section lists compile-time breaks first, then behaviour changes, then new options worth adopting.
3. Use the [configuration table](#configuration-keys-and-environment-variables) and the [status code table](#changed-http-statuses-and-error-messages) as references, and read [Known limitations](#known-limitations) before you sign off.

The full list of changes is in [CHANGELOG.md](../CHANGELOG.md).

## Contents

- [Before you deploy](#before-you-deploy)
- [Configuration and startup](#configuration-and-startup)
- [Cookies, CSRF and the gateway](#cookies-csrf-and-the-gateway)
- [Streaming RPCs and SSE](#streaming-rpcs-and-sse)
- [Errors](#errors)
- [Auth core](#auth-core)
- [Magic link](#magic-link)
- [Google](#google)
- [Password auth](#password-auth)
- [Authz](#authz)
- [OAuth server](#oauth-server)
- [Uploads](#uploads)
- [Email](#email)
- [Templates](#templates)
- [Storage](#storage)
- [Event bus, work queue and shutdown](#event-bus-work-queue-and-shutdown)
- [Server limits and security headers](#server-limits-and-security-headers)
- [Testing helpers that changed](#testing-helpers-that-changed)
- [Configuration keys and environment variables](#configuration-keys-and-environment-variables)
- [Changed HTTP statuses and error messages](#changed-http-statuses-and-error-messages)
- [Known limitations](#known-limitations)

## Before you deploy

Each step says what to do, how to tell whether it applies to you, and what happens if you skip it.

### 1. Build with Go 1.26.12 or later

- **Do:** build your application with Go 1.26.12 or later. Contributors to prefab itself need golangci-lint v2.9.0 or later.
- **Applies if:** always.
- **If skipped:** the build fails; `go.mod` declares `go 1.26.12`.

### 2. Set strong signing keys

- **Do:** generate each key with `openssl rand -hex 32` and set:
  - `auth.signingKey` (`PF__AUTH__SIGNING_KEY`) if you use the auth plugin;
  - `auth.magiclink.signingKey` (`PF__AUTH__MAGICLINK__SIGNING_KEY`) if you use magic links. It must differ from `auth.signingKey`;
  - `server.csrfSigningKey` (`PF__SERVER__CSRF_SIGNING_KEY`) if browsers post forms with the `csrf-token` parameter;
  - if you run the OAuth server: `server.csrfSigningKey`, from which the consent key is derived, or a dedicated `oauth.consentSigningKey` (`PF__OAUTH__CONSENT_SIGNING_KEY`) or `oauth.WithConsentSigningKey`. One of them is required whenever the OAuth plugin is registered, also for a server that only issues client-credentials tokens or whose clients are all `Trusted`.
  - Give every instance of a service the same keys.
- **Applies if:** you relied on a generated key (this includes an OAuth server that set neither a consent key nor a CSRF key); a key is shorter than 32 bytes; a key is one of the `dev-only-...` sample values or an obvious placeholder (made of words like `changeme`, `secret`, `password`, `my`, `key`, `test` with fewer than 12 other characters; an unrendered `${VAR}` or `{{ template }}`; a repeated character or pattern; an alphabet or counting sequence); or a deployment template can render a key variable as empty (`PF__AUTH__SIGNING_KEY=`). An environment variable that is set but empty is now an error, not "unset". Keys from `openssl rand -hex 32` or `-base64 32` pass, with or without a label in front (`production-<hex>`), and so do generated passwords and passphrases of 32 characters or more. The check is a heuristic for placeholders and obvious mistakes, not a strength test, and passing it does not mean a key is strong: generate the key, do not write it.
- **If skipped:**
  - auth or magic-link key missing or weak: `Server.Start()` returns an error that names the key and the reason (`prefab: the identity token signing key ...`) and the server does not listen.
  - Both auth keys equal: startup fails with `magiclink: auth.magiclink.signingKey must be different from auth.signingKey`.
  - CSRF key unset: the server starts, logs `Signed CSRF tokens are disabled ...`, `/api/meta/config` returns `"csrfToken": ""`, and form posts fail with `csrf: missing token in request` or `csrf: signed tokens are disabled`. Servers whose clients only send `X-CSRF-Protection` are unaffected.
  - CSRF key weak: `prefab.New()` panics with `prefab: the CSRF signing key ...`.
  - `oauth.consentSigningKey` set in configuration but short or a placeholder: `Server.Start()` fails with `prefab: the OAuth consent signing key ...` (it was a warning).
  - OAuth server with no consent key and no CSRF key: `Server.Start()` fails with `prefab: the OAuth consent signing key is not set. ...`; the message names every way to supply one. (0.6.2 started, logged a warning and signed consent forms with a random per-process key.)
- **Side effect:** changing `auth.signingKey` signs everyone out once; changing `auth.magiclink.signingKey` invalidates outstanding links.
- Local development and tests use `prefab.WithEphemeralSigningKeys()` instead: see [Configuration and startup](#configuration-and-startup).

### 3. Set `address` to the public URL

- **Do:** set `address` to the URL browsers use, with scheme, for example `https://app.example.com`. If browsers really reach the service over plain http (LAN, intranet), also set `server.security.secureCookies: false`.
- **Applies if:** you run behind a TLS-terminating proxy; `address` is left at the `http://localhost:8000` default in production; `address` is an `http://` URL for a non-loopback host; `address` is empty; or `address` has a path and you run the OAuth server.
- **If skipped:**
  - Empty `address` with the auth plugin: startup error.
  - `http://` non-loopback `address`, no TLS, `secureCookies` unset: cookies become `Secure` and a warning is logged (`Cannot tell whether this server is reached over https ...`). On a plain-http deployment login returns 200 but the browser discards the cookie, so `/api/auth/me` returns 401 straight after signing in and form posts fail CSRF.
  - Proxy in front, `address` left at the localhost default: cookies are `Secure` only on requests where the proxy sends `X-Forwarded-Proto: https`. Otherwise production session cookies are named `pf-id` and are not `Secure`. This case is not fully protected.
  - OAuth server: the issuer and metadata URLs are no longer taken from `Host` / `X-Forwarded-*`. The metadata document advertises `http://localhost:8000`, or startup fails with `oauth: issuer "…" … is not an absolute http(s) URL` or `… must not have a path`. If `address` needs a path, set `oauth.issuer` to the origin.
  - Ephemeral signing keys are refused for any non-loopback `address` (step 2).

### 4. Plan for users being signed out once, and update anything that names the cookies

- **Do:** tell users, or expect a burst of logins. Search clients, tests and infrastructure for `pf-id` and `pf-ct`:
  - browser JavaScript that reads the CSRF token from `document.cookie` by the name `pf-ct`: fetch it from `/api/meta/config` (the `csrfToken` field), or read `__Host-pf-ct` on HTTPS;
  - proxy, CDN or WAF rules keyed on the cookie name (cache bypass, log scrubbing, sticky sessions): add `__Host-pf-id` and `__Host-pf-ct`.
- **Applies if:** you serve over HTTPS (the session cookie is renamed from `pf-id` to `__Host-pf-id` and the old one is ignored); you change `auth.signingKey` for step 2; or a custom login provider issued tokens with an empty `SessionID` (tokens without a `jti` are rejected with `token is invalid: missing jti`).
- **If skipped:** `/api/auth/me` returns 401 for users who were signed in; form posts fail with `csrf: missing token in request` or `csrf: token mismatch`. During a rolling deploy a user bounced between old and new instances appears signed in on one and signed out on the other.

### 5. Give every OAuth client its `Scopes`

Do this before the new version serves a single request.

- **Do:** for every `oauth.Client` with no `Scopes`, list the scopes it needs (`Scopes: []string{"read", "write"}`), including every scope its existing grants should keep. To keep exactly the old behaviour, set `AllowAnyScope: true` and leave `Scopes` empty. A custom `ClientStore` must persist and return the new `AllowAnyScope` field (a boolean column, default `false`).
- **Applies if:** `grep -rn "oauth.Client{" --include=*.go .` finds a literal without `Scopes:`, or your `ClientStore` has clients whose scopes column is empty or null.
- **If skipped:** a client registered without `Scopes` used to be allowed any scope and is now allowed none. Its refresh tokens are refused with `400 {"error":"invalid_scope"}` from the moment of deploy. Many OAuth client libraries discard the refresh token on any 400 from the token endpoint, so those users must authorize again even if you fix the registration a minute later. Access tokens already issued keep working until they expire (one hour by default), so the first symptom may appear an hour after the deploy. The log shows `oauth: scope refused: the client has no Scopes registered, so it cannot be granted any` and `oauth: refresh refused with invalid_scope`.
- Also check that no client's `Scopes` was narrowed in the past: existing grants are cut down to the client's current `Scopes` at their first refresh on 0.7.0, permanently. See [OAuth server](#oauth-server).

### 6. Mark first-party OAuth clients `Trusted`, and check `redirect_uri` handling

- **Do:** add `Trusted: true` to clients you operate (and persist the field in a custom `ClientStore`; it defaults to `false`). Do not set it for third-party or user-registered clients and do not accept it from a registration API. Make sure every client sends `redirect_uri` exactly as registered, and that nothing calls `/oauth/authorize` with an `Authorization` header.
- **Applies if:** you run the OAuth server.
- **If skipped:**
  - Not `Trusted`: your own users see an `Authorize <app>` page on every sign-in, and a non-interactive caller of `/oauth/authorize` receives `200` HTML instead of a `302`.
  - No `redirect_uri`: `400 invalid_request` "redirect_uri is required and must exactly match…".
  - `Authorization` header (bearer token, API key) or a delegated identity on `/oauth/authorize`: `error=access_denied` at the redirect URI. Use the identity cookie.

### 7. Migrate a persistent OAuth `TokenStore`, and check stored client secrets

- **Do:** choose one of:
  - do nothing and let users re-authorize; delete the old rows after they expire (defaults: access token 1 hour, refresh token 14 days, code 10 minutes);
  - re-hash once, before starting 0.7.0: replace each non-empty `code`, `access` and `refresh` value with `oauth.TokenDigest(value)`. Run it exactly once;
  - set `oauth.legacyRawTokenLookup: true` (or `WithLegacyRawTokenLookup(true)`) for one refresh-token lifetime, then switch it off and delete what is left. Read the conditions in [OAuth server](#oauth-server) first.
- **Also do:** run `SELECT id FROM clients WHERE secret LIKE 'sha256:%'` (or the equivalent) on your client store. The prefix is now reserved.
- **Applies if:** your `TokenStore` or `ClientStore` is persistent. The in-memory default needs nothing.
- **If skipped:** rows written by 0.6.x are keyed by the raw token and 0.7.0 looks up by digest, so every OAuth client is signed out at deploy: `401` for old access tokens, `invalid_grant` for old refresh tokens. A client whose plaintext secret begins with `sha256:` gets `invalid_client` on every request, or `WithClient` panics at startup with `oauth: invalid static client: … reserved prefix "sha256:"…`.

### 8. Check that your SMTP server offers TLS

- **Do:** nothing for port 465 (implicit TLS), or for a provider that offers STARTTLS on 587/25/2525 with a publicly trusted certificate. Otherwise:
  - implicit TLS on a port other than 465: `email.smtp.tlsMode: implicit`;
  - STARTTLS on port 465: `email.smtp.tlsMode: starttls`;
  - certificate from a private CA: `email.Plugin(email.WithRootCAs(pool))`. The certificate must be valid for the name in `email.smtp.host`; there is no option to skip verification;
  - local development server without TLS (MailHog, Mailpit): `email.smtp.requireTLS: false` and remove `email.smtp.username` / `email.smtp.password`.
- **Applies if:** you use the email plugin, directly or through magic-link login.
- **If skipped:** every `Send` fails, and magic-link login returns `Internal` `magiclink: email sending failed: ...` with `STARTTLS mode set to: "TLSMandatory", but target host does not support STARTTLS`, `tls: failed to verify certificate: x509: ...` or `tls: first record does not look like a TLS handshake`.

### 9. Prepare magic-link login for single use

- **Do:**
  - route `/api/auth/magiclink/confirm` (GET and POST) to the server at your reverse proxy, and let cookies through on that path;
  - if your frontend receives the token (`redirect_uri` flow), exchange it with a `POST` to `/api/auth/login`, once per token, on a user gesture;
  - with more than one instance, register a storage plugin on a shared database or pass a shared `auth.WithBlocklist`;
  - if you key users by the magic-link identity's email or subject, lower-case the domain part of stored addresses or compare case-insensitively.
- **Applies if:** you use the magic-link plugin.
- **If skipped:**
  - Links emailed by 0.6.x stop working on upgraded instances (rejected as `not a magic link token`; their URL is the GET that is now refused) and must be requested again. This happens whatever you do.
  - `GET /api/auth/login?provider=magiclink&creds[token]=...` returns HTTP 400 `a magic link cannot be redeemed with a GET request`.
  - Unrouted confirm path: users who click the emailed link get your proxy's 404. Cookies stripped on that path: users see the confirmation page again after every press of "Sign in".
  - No shared blocklist: a link can be redeemed once per instance, and again after a restart, until it expires.
  - Stored addresses with upper-case domain letters: those users appear as new accounts, because a login as `User@Example.COM` now yields `User@example.com`.

### 10. Allow-list the config keys your templates read

- **Do:** search your `.tmpl` files for `.Config`. `name` and `address` keep working. List every other key (or a prefix) in `templates.exposeConfig`, or pass `templates.WithExposedConfig(...)`, or `PF__TEMPLATES__EXPOSE_CONFIG=app,auth.expiration`. Then read the startup log.
- **Applies if:** you use the templates plugin with your own templates. Nothing to do if you only use the built-in magic-link templates.
- **If skipped:** a literal key at the top level of a template file stops startup with `templates: template "welcome.tmpl" reads config key "app.version", which is not exposed to templates; ...`. Inside a `{{define}}` block the same reference is only a log warning and the value renders as an empty string. Computed keys render empty with no message at all. See [Templates](#templates).

### 11. Update HTTP clients that relied on lenient request handling

- **Do:** search clients for each of these.
  - `X-CSRF-Protection`: the value must be exactly `1`.
  - `X-HTTP-Method-Override`: ignored; send the real method.
  - `Grpc-Metadata-`: these request headers are dropped; see [Cookies, CSRF and the gateway](#cookies-csrf-and-the-gateway).
  - Google ID tokens sent with `GET`: use `POST`.
  - Google login started with `fetch`/XHR: pass `credentials: 'include'`.
  - More than 10 files in one upload request: raise `upload.maxFiles` or batch.
- **Applies if:** you have browser or API clients you do not deploy together with the server.
- **If skipped:** `400 FAILED_PRECONDITION` `csrf: the x-csrf-protection header must have the value "1"`; `404`/`405` or the wrong binding for overridden methods; metadata silently missing in handlers; `google: an `idtoken` must be sent in a POST request`; `google: invalid oauth state`; `upload: too many files uploaded, the limit is 10 per request`.

### 12. Review authz policies and annotations that start to take effect

- **Do:**
  - review every `authz.Action("*")` policy: they did nothing in 0.6.x and are evaluated now;
  - replace glob actions such as `"documents.*"` with one policy per action or `"*"`;
  - give every method annotated with `(prefab.authz.resource)` an `(prefab.authz.action)` and exactly one request field tagged `(prefab.authz.id)`;
  - check that policies, object fetchers and role describers exist for annotated streaming methods: they were open to everyone in 0.6.x.
- **Applies if:** you use the authz plugin.
- **If skipped:** startup fails with `authz: N method(s) have invalid authz annotations: ...`; `authz.Plugin(...)` panics with `authz: unsupported action pattern ...`; roles with `Deny X "*"` are really denied and roles with `Allow X "*"` gain access to every annotated action; streams return `Unauthenticated`/`PermissionDenied` (HTTP `401`/`403` on SSE).

### 13. Check security-header, duration and limit values in your configuration

- **Do:**
  - if prefab terminates TLS (`server.tls.*` or `WithTLS`), decide whether you want HSTS: it is now on for one year when `server.security.hstsExpiration` is unset. Set `hstsExpiration: 0` to opt out;
  - if other origins embed your pages in an iframe, set `server.security.xFrameOptions: NONE`;
  - write durations with a unit: `hstsExpiration: 8760h` (not `31536000`, `1y` or `365d`), `corsMaxAge`, the `server.*Timeout` keys, `auth.expiration: 1h` (not `3600`);
  - remove `corsOrigins: ["*"]` combined with `corsAllowCredentials: true`, and `hstsPreload: true` without `hstsIncludeSubdomains: true` and at least one year;
  - check `oauth.enforcePkce`: `yes` and `on` now enforce, other non-boolean values stop startup;
  - check `upload.maxFiles`, `upload.maxMemory` (must be greater than zero) and `upload.validTypes` (entries are now normalised, which can switch a type on).
- **Applies if:** your configuration sets any of these keys, or prefab terminates TLS.
- **If skipped:** browsers that receive the HSTS header refuse plain HTTP for that host for a year, which cannot be undone quickly; embedding pages show "refused to display in a frame"; startup panics such as `server.security.hstsExpiration: must be a duration with a unit ...`, `prefab: invalid security headers ...`, `prefab: invalid upload plugin configuration: ...`; `identity tokens need a lifetime of at least one second ...`.

### 14. Widen the password hash column

- **Do:** make the column that stores password hashes at least 97 bytes wide.
- **Applies if:** you use `pwdauth` with the default hasher. Argon2id hashes are 97 bytes against bcrypt's 60.
- **If skipped:** storing a new or rehashed password fails or truncates, depending on your database.

### 15. Fix code that relied on mutable errors or on error text reaching clients

- **Do:** run the two greps in [Errors](#errors) and fix what they find.
- **Applies if:** your handlers return errors (always).
- **If skipped:** nothing fails to compile. An error decorated for its side effect keeps its old code (often `Unknown`, so HTTP 500 instead of the status you set), and clients show `internal error`, or a generic message such as `not found`, where they used to show your text.

### 16. Check stores before the first start

- **Do:**
  - SQL stores: make sure table prefixes, the PostgreSQL schema and model names are plain ASCII identifiers (see [Storage](#storage));
  - storage-backed blocklist: nothing before deploy; delete the 0.6.x rows later (see [Auth core](#auth-core)).
- **Applies if:** you use `postgres.WithSchema`, `WithPrefix`, or models with unusual names.
- **If skipped:** `SafeNew` returns (and `New` panics with) an error wrapping `storage.ErrInvalidIdentifier`, or a plugin's `Init` fails.

### 17. Keep rolling deploys short

While 0.6.2 and 0.7.0 instances serve together:

- users appear signed in on one version and signed out on the other (cookie rename);
- Google logins that start on one version and finish on the other fail and must be restarted, as do logins in flight at deploy;
- a magic link issued by 0.7.0 is accepted by 0.6.2 instances without single use, the confirmation page 404s on 0.6.2 instances, and links issued by 0.6.2 are rejected by 0.7.0;
- with a shared persistent `ClientStore`, 0.6.2 instances cannot verify a static client secret that a 0.7.0 instance has already hashed (`invalid_client`). Rolling back is safe: 0.6.2 rewrites the row with the plaintext at startup.

## Configuration and startup

### Compile-time breaks

None in the core package. `auth.SigningKeyFromContext`, `auth.Blocklist` and `auth.Authorizer` changed: see [Auth core](#auth-core).

### Behaviour changes

**Signing keys fail closed.** See [step 2](#2-set-strong-signing-keys). For local development and tests:

- add `prefab.WithEphemeralSigningKeys()` to `prefab.New(...)`, or `server.ephemeralSigningKeys: true` to the development config. Missing keys are then generated per process.
- It only works when `address` is a loopback URL (the default `http://localhost:8000`, `http://127.0.0.1:...`, `https://localhost:...`). With any other `address`, `prefab.New()` panics with ``ephemeral signing keys ... are refused because `address` ... is not a loopback address``, even when all keys are set. Remove the opt-in from that environment.
- Custom plugins that hold a signing key and called `prefab.WarnIfWeakSigningKey` should call `prefab.ResolveSigningKey` in `Init` and return its error, so that they fail closed like the built-in keys.
- If you copied the sample `prefab.yaml`, remove its `dev-only-...` keys: they are rejected. The 0.7.0 sample no longer contains `ephemeralSigningKeys: true`; tests that relied on finding it in a `prefab.yaml` up the directory tree must set it themselves (see [Testing helpers that changed](#testing-helpers-that-changed)).

**More misconfigurations stop startup.** The complete list of new startup failures:

| Condition | Message begins |
| --- | --- |
| auth or magic-link signing key missing, empty, short or a placeholder | `prefab: the identity token signing key ...` (error from `Server.Start()`; the message names the key) |
| CSRF signing key set but weak | `prefab: the CSRF signing key ...` (panic in `prefab.New()`) |
| `auth.magiclink.signingKey` equals `auth.signingKey` | `magiclink: auth.magiclink.signingKey must be different from auth.signingKey` |
| ephemeral signing keys with a non-loopback `address` | `ephemeral signing keys ... are refused` (panic) |
| empty `address` with the auth plugin | startup error |
| `auth.expiration` / `auth.WithExpiration` under one second | `identity tokens need a lifetime of at least one second. A bare number is nanoseconds: use a unit, e.g. 1h` |
| `auth.audience` present but empty, or `auth.WithAudience("")` | `auth.audience is set but blank` |
| storage plugin cannot create the blocklist table | `auth: failed to initialize the blocklist model` |
| `server.security.secureCookies` not a boolean | `prefab: server.security.secureCookies must be true or false, got "..."` (panic; an empty value is treated as unset) |
| `corsOrigins` containing `*` with `corsAllowCredentials: true`; `hstsPreload: true` with `hstsExpiration` under one year | `prefab: invalid security headers ...` (panic) |
| `hstsPreload: true` without `hstsIncludeSubdomains: true` | `prefab: HSTS preload requires HSTSIncludeSubdomains ...` (panic) |
| `hstsExpiration` / `corsMaxAge` without a unit or under `1s` | `server.security.hstsExpiration: must be a duration with a unit ...` (panic) |
| `xFrameOptions` and the deprecated `xFramesOptions` set to different values, or a value other than `DENY`, `SAMEORIGIN`, `NONE` | `server.security.xFrameOptions: is "..." but the deprecated key ...` (panic) |
| `server.*Timeout` negative, without a unit or not a duration; `server.maxHeaderBytes` not a whole number of at least 4096 | `server.writeTimeout: must be a duration with a unit` |
| TLS enabled and `server.tls.minVersion` not `1.2` or `1.3` | startup error |
| reserved key in `server.incomingHeaders` / `WithIncomingHeaders` | `prefab: invalid incoming header allow-list ...` (panic) |
| near-miss spelling under `email.smtp`, or `requireTLS` and `requireTls` set differently | `email: config key email.smtp.<x> is not recognized and would be ignored: ...` |
| only one of `email.smtp.username` / `email.smtp.password` | `email: set both email.smtp.username and email.smtp.password, or neither` |
| `email.from` not a valid address | `email: email.from is not a valid email address` |
| secret or wildcard entry in `templates.exposeConfig`; a template file reading an unexposed literal key | `templates: ...` |
| `(prefab.authz.resource)` without an id field or without an action | `authz: N method(s) have invalid authz annotations: ...` |
| policy with an empty action or a glob such as `"documents.*"` | `authz: unsupported action pattern ...` (panic) |
| delegation enabled, no `WithAdminChecker`, and a plugin named `authz` that does not implement `auth.Authorizer` | `does not implement auth.Authorizer` |
| OAuth issuer without scheme, or with a path | `oauth: issuer "…" … is not an absolute http(s) URL`, `… must not have a path (/app): ...` |
| OAuth plugin registered and no consent key from `oauth.WithConsentSigningKey`, `oauth.consentSigningKey` or the CSRF signing key | `prefab: the OAuth consent signing key is not set. ...` (error from `Server.Start()`) |
| OAuth consent key empty (`oauth.consentSigningKey: ""`, `WithConsentSigningKey(nil)`) | startup error |
| `oauth.consentSigningKey` set in configuration but short or a placeholder | `prefab: the OAuth consent signing key ...` (error from `Server.Start()`) |
| `oauth.enforcePkce` not a boolean | `oauth: config key oauth.enforcePkce must be a boolean (true/false, 1/0, t/f, yes/no, on/off), got "…"` |
| static OAuth client with a bad redirect URI, a `Scopes` entry containing a space, both `Scopes` and `AllowAnyScope`, a scope outside `WithDefinedScopes`, or a reserved-prefix secret | `oauth: invalid static client: …` (panic in `WithClient` / `Build`) |
| `upload.maxFiles` or `upload.maxMemory` zero or negative; `upload.maxFileSize` negative or larger than `upload.maxMemory`; invalid `upload.downloadCacheControl` | `prefab: invalid upload plugin configuration: upload: upload.maxFiles must be greater than zero, got 0` (panic in `prefab.New`) |
| SQL schema, prefix or model name that is not a valid identifier | `invalid identifier: ...` (`storage.ErrInvalidIdentifier`) |

Config values for the server keys are checked before options are applied: fix the config even if a `With...` option sets the same limit. A `server.*` key that is present but null or blank is treated as not set.

**Lists from the environment now work.** Keys registered with type `[]string` (`server.security.corsOrigins`, `server.incomingHeaders`, `auth.redirectAllowlist`, `templates.exposeConfig`, `upload.validTypes`, ...) take a comma-separated value: `PF__AUTH__REDIRECT_ALLOWLIST="https://a.example.com,https://b.example.com"`.

- A deployment that already sets a list key through the environment (for example `PF__SERVER__SECURITY__CORS_ORIGINS`) had no effect before and takes effect now. An empty value now means "empty list" and overrides the list in `prefab.yaml`.
- Code that read a list key with `prefab.ConfigString(key)` and split it itself must use `prefab.ConfigStrings(key)`: `ConfigString` no longer returns the raw string for these keys.
- If you reload the environment after `LoadConfigFile` / `LoadConfigDefaults` by loading koanf's `env.Provider("PF__", ...)` into `prefab.Config`, replace that call with `prefab.LoadConfigEnv()`. Symptom if missed: list keys set from the environment read as empty in code that runs before `prefab.New`, such as plugin constructors.
- For your own list settings, register the key with `Type: "[]string"` in an `init()` function. Without it the environment value stays a single string and `ConfigStrings` returns an empty list (unchanged).

### New options worth adopting

- `prefab.StartValidatorPlugin` (`ValidateStart(ctx) error`): a plugin hook that runs after every plugin is initialized and before the server listens; an error aborts startup.
- `Secret: true` on `prefab.ConfigKeyInfo` registers a key as a credential, so that templates can never read it: `prefab.RegisterConfigKey(prefab.ConfigKeyInfo{Key: "billing.stripe.restricted", Type: "string", Secret: true})`.
- `prefab.WithListener` serves on a caller-supplied `net.Listener`.
- `prefab.ServerFromContext`, `Server.GRPCServiceInfo` and `prefab.CSRFSigningKeyFromContext` for plugins.

## Cookies, CSRF and the gateway

### Compile-time breaks

None. `auth.IdentityTokenCookieName` (`"pf-id"`) still compiles but is now only the base name, not necessarily the name on the wire.

### Behaviour changes

**Cookie names and the `Secure` attribute.**

- Whenever cookies are `Secure`, the identity cookie is `__Host-pf-id` and the CSRF cookie is `__Host-pf-ct`. The plain names `pf-id` and `pf-ct` are used only where cookies are not `Secure`. A secure deployment ignores cookies with the old names.
- Cookies are `Secure` when `address` is an `https://` URL, when the server terminates TLS itself, or when `server.security.secureCookies` is `true`. They are not `Secure` only when `address` is `http://localhost...`, `http://127.0.0.1...` or `http://[::1]...`, or when `server.security.secureCookies` is `false`. See [step 3](#3-set-address-to-the-public-url) for the other cases.
- A server terminating TLS with an `http://` `address` now issues `Secure` cookies. If you also serve the same app over plain http, browsers drop them; set `server.security.secureCookies: false` if that is intended.
- Server code or tests that build a `Cookie: pf-id=...` header, or look the cookie up by `auth.IdentityTokenCookieName`, must use `auth.IdentityCookieName(ctx)` (and `prefab.CSRFCookieName(ctx)` for the CSRF cookie). Symptom: 401 `identity not found`.
- Local setups that put a dev proxy (Vite, webpack) in front of prefab and forward `X-Forwarded-*` headers see the warning `... cookies are issued WITHOUT the Secure attribute, but a request does not look like local development ...` once per server start. It is harmless there; `secureCookies: false` silences it.

**Caching.** Every response under `/api/auth/` and `/api/meta/`, the Google callback, and any gateway response that sets a cookie is sent with `Cache-Control: no-store`, replacing whatever `Cache-Control` the handler set. There is no opt-out.

**CSRF.**

- The `X-CSRF-Protection` header must have the value `1`. Other values (`true`, `yes`, an empty string) get `400 FAILED_PRECONDITION` `csrf: the x-csrf-protection header must have the value "1"`. JavaScript `"X-CSRF-Protection": 1` is fine.
- Signed CSRF tokens need `server.csrfSigningKey` ([step 2](#2-set-strong-signing-keys)).
- A CSRF token sent as `Grpc-Metadata-Csrf-Token` no longer works; use the `csrf-token` query parameter.
- `auto` mode fails closed: verification is skipped only when `pf-http-method` metadata is absent (native gRPC client) or is a single safe method. Native gRPC clients that set `pf-http-method` themselves with an empty, lower-case, repeated or non-standard value are now CSRF-checked (`FailedPrecondition: csrf: missing token in request`). Do not send that key.
- Review `server.security.corsAllowHeaders`: if it lists `x-csrf-protection`, every origin in `corsOrigins` can pass CSRF checks for a logged-in user. Unchanged, now documented.

**Request headers and metadata.**

- `Grpc-Metadata-*` request headers are dropped. If an HTTP client sends `Grpc-Metadata-X-Foo` and a handler reads metadata `x-foo`, the value is now missing, without an error. Either send a normal header, allow-list it (`server.incomingHeaders: [x-foo]` or `prefab.WithIncomingHeaders("X-Foo")`) and read it with `serverutil.HTTPHeader(ctx, "x-foo")`; or keep the client unchanged and allow-list the full name: `prefab.WithIncomingHeaders("Grpc-Metadata-X-Foo")`.
- Reserved keys cannot be allow-listed (startup panic): `pf-*`, `grpcgateway-*`, `grpc-*`, `authorization`, `cookie`, `csrf-token`, `x-forwarded-for`, `x-forwarded-host`, `x-forwarded-proto`, `forwarded`, `x-real-ip`, `content-type`, `user-agent`, `host`, `te`, `connection`.
- Response headers (`serverutil.SendHeader`) are unaffected.
- `X-HTTP-Method-Override` is ignored. A form-encoded `POST` with `X-HTTP-Method-Override: PUT|PATCH|DELETE|GET` is handled as a plain `POST`: `404`/`405` if the path has no `POST` binding, otherwise the `POST` binding runs (for a path that only has a `GET` binding, that RPC, with a CSRF check).
- Only `application/grpc` and `application/grpc+<codec>` reach the gRPC server. `application/grpc-web*` now gets the HTTP mux's answer (usually 404) instead of a gRPC error; prefab never served gRPC-Web.

### New options worth adopting

- `prefab.WithSecureCookies(bool)` / `server.security.secureCookies` to state the cookie mode explicitly.
- `serverutil.SendNoStore(ctx)` (gRPC handlers) and `serverutil.SetNoStore(w)` (HTTP handlers) mark a response as uncacheable.
- `serverutil.CookieName(ctx, name)` and `serverutil.SecureCookies(ctx)` for plugins that set their own cookies.

## Streaming RPCs and SSE

Only applications with streaming RPCs or `WithSSEStream` endpoints are affected. In 0.6.x streaming RPCs ran with no interceptors at all.

### Compile-time breaks

None.

### Behaviour changes

- **Annotated streaming methods are enforced.** Callers must be authenticated and allowed. Symptom: `Unauthenticated`/`PermissionDenied` on streams (HTTP `401`/`403` on SSE), or `Internal` "no policies configured for ..." if the action was never given a policy.
- **SSE clients must send credentials if the method is protected.** Use `new EventSource(url, { withCredentials: true })` cross-origin, and make sure the starter function passes its `ctx` to the gRPC call.
- **SSE errors are HTTP errors.** A stream that fails before its first event returns an HTTP error status derived from the gRPC code, instead of `500 Failed to start stream: ...` or `200` followed by an error comment; `EventSource` reports it through `onerror`. Code that parsed the old comment (`: error: rpc error: code = ...`) must be updated: the text is now a short user-presentable message. Response headers are sent with the first event.
- **Your own interceptors do not cover streams unless you register a stream half.** Replace `prefab.WithGRPCInterceptor(u)` with `prefab.WithGRPCInterceptors(u, s)` for anything that enforces auth, rate limits or auditing. Use `prefab.StreamPassthrough` when unary-only is intended. Symptom if missed: the startup warning `N unary interceptor(s) registered with WithGRPCInterceptor [...] do not run for the streaming method(s) [...]`.
- **Client-streaming and bidirectional handlers with object-scoped annotations start only after the client's first message.** A handler that sends before receiving appears to hang until the client sends; use a request type without id/scope fields if the server must speak first. Each later message naming another object is authorized; `Recv` returns `PermissionDenied` for a denied one. A later message with no id and no scope continues the last authorized object, so do not give an id-less message another meaning (such as "all objects").
- **CSRF on streams.** A browser calling a streaming method through the gateway with `POST` needs the `X-CSRF-Protection` header or the double-submit token. Symptom: `FailedPrecondition: csrf: missing token in request`.
- **Panics.** A recovered panic in a unary or streaming handler is reported as `codes.Internal` "internal server error" instead of `codes.Unknown` with the panic text. The detail is in the server log (`error.panic=true`).
- Stream handlers can rely on `auth.IdentityFromContext(stream.Context())` and `logging.Track(stream.Context(), ...)`; remove workarounds that re-parsed tokens from metadata.

### New options worth adopting

`prefab.WithGRPCStreamInterceptor`, `prefab.WithGRPCInterceptors`, `logging.StreamInterceptor`, `authz.AuthzPlugin.StreamInterceptor`.

## Errors

Two changes: `*errors.Error` values are immutable, and internal error text is no longer sent to clients. `Error()`, `errors.Is`/`As` and logs do not change.

### Compile-time breaks

None. Both changes are silent, so run the greps below.

### Behaviour changes: immutability

1. **A mutator called for its side effect now does nothing.** `Append`, `WithCode`, `WithDetails`, `WithLogField`, `WithLogFields`, `WithUserPresentableMessage` and `WithHTTPStatusCode` return a copy. `go vet` does not report a discarded result.

   ```go
   // before: worked, because the method modified err
   err := errors.New("lookup failed")
   if notFound {
       err.WithCode(codes.NotFound)
   }
   err.WithLogField("id", id)
   return err

   // after: keep the result
   err := errors.New("lookup failed")
   if notFound {
       err = err.WithCode(codes.NotFound)
   }
   err = err.WithLogField("id", id)
   return err
   ```

   The same applies to the package-level helpers when the argument is already an `*errors.Error`: `errors.WithCode(err, c)`, `errors.WithLogField(err, k, v)` and the others return a copy and leave `err` alone.

   Symptom if missed: the error keeps its old code (often `Unknown`, so HTTP 500), and the log field, detail or presentable message is missing.

   ```sh
   grep -rnE '^\s*[A-Za-z_][A-Za-z0-9_.]*\.(Append|WithCode|WithDetails|WithLogFields?|WithUserPresentableMessage|WithHTTPStatusCode)\(' --include='*.go' .
   ```

2. **`errors.Wrap(sentinel, 0)` is a copy, not the sentinel.** Compare with `errors.Is(err, ErrX)`. `err == ErrX` and `switch err { case ErrX: }` are false for anything that went through `Wrap`, `WrapPrefix`, `Append` or a `With...` method.
3. **`Details()` and `LogFields()` return copies.** Code that added to the returned map or slice must use `WithLogField` / `WithDetails` and keep the result.

Code that already used the returned value (`return errors.Wrap(err, 0).WithCode(...)`) behaves as before and is now safe on sentinels. Copying sentinels with `errors.Mark` before decorating them still works.

### Behaviour changes: what clients receive

The rules, applied by `errors.ClientStatus` to native gRPC, gRPC Gateway and JSON handler responses:

- Server-fault codes (`Unknown`, `Internal`, `DataLoss`, `Unavailable`, `DeadlineExceeded`), plain Go errors and panics get a generic message.
- For other codes the client sees only a message written for clients: the text given to `NewC` or `Codef`, or a `WrapPrefix` prefix added while the error had a client-facing code. It never sees a wrapped cause, a `%w` message, `Append` text, or text written before the error was given a client-facing code.
- `WithUserPresentableMessage` always wins, with any code.
- `status.Error` values pass through for client-facing codes and are made generic otherwise.
- gRPC codes and HTTP statuses do not change for gRPC and gateway responses.

| Handler returns | 0.6.2 client message | 0.7.0 client message |
| --- | --- | --- |
| `errors.New("could not load widget")` | `could not load widget` | `internal error` |
| `fmt.Errorf("load: %w", dbErr)` / any plain error | `load: pq: ...` | `internal error` |
| `errors.Wrap(dbErr, 0)` | `pq: ...` | `internal error` |
| `errors.NewC("quota service down", codes.Internal)` | `quota service down` | `internal error` |
| `errors.NewC("try later", codes.Unavailable)` | `try later` | `service unavailable` |
| `errors.NewC("widget not found", codes.NotFound)` | `widget not found` | `widget not found` (unchanged) |
| `errors.Codef(codes.InvalidArgument, "bad id %q", id)` | `bad id "x"` | `bad id "x"` (unchanged) |
| `errors.New("widget not found").WithCode(codes.NotFound)` | `widget not found` | `not found` |
| `errors.WithCode(errors.Errorf("widget %s not found", id), codes.NotFound)` | `widget 7 not found` | `not found` |
| `errors.Wrap(dbErr, 0).WithCode(codes.NotFound)` | `sql: no rows in result set` | `not found` |
| `errors.NewC(fmt.Errorf("widget %s not found", id), codes.NotFound)` | `widget 7 not found` | `not found` |
| `errors.Codef(codes.NotFound, "widget: %w", err)` | `widget: ...` | `not found` |
| `errors.WrapPrefix(dbErr, "widget lookup", 0).WithCode(codes.NotFound)` | `widget lookup: sql: ...` | `not found` |
| `errors.WrapPrefix(errors.WithCode(dbErr, codes.NotFound), "widget lookup", 0)` | `widget lookup: sql: ...` | `widget lookup` |
| `errors.Mark(ErrNotFound, 0).Append("id=7")` | `record not found: id=7` | `record not found` |
| `status.Error(codes.NotFound, "no widget")` | `no widget` | `no widget` (unchanged) |
| `status.Error(codes.Internal, "db down")` | `db down` | `internal error` |
| `ctx.Err()` (deadline) | `context deadline exceeded` | `deadline exceeded` (code and 504 unchanged) |

What to check:

1. **Errors with no code or a server-fault code whose message your UI displays or matches on** (`errors.New`, `errors.Errorf`, `fmt.Errorf`, `errors.NewC(..., codes.Internal)`, `codes.Unavailable`, `codes.DeadlineExceeded`, `codes.Unknown`, `codes.DataLoss`). Give them a client-facing code when you create them, or mark the message:

   ```go
   // before: client saw "could not save your changes"
   return nil, errors.New("could not save your changes")

   // after, option 1: mark the message as presentable (works with any code)
   return nil, errors.Wrap(dbErr, 0).WithCode(codes.Internal).
       WithUserPresentableMessage("Could not save your changes, please retry")

   // after, option 2: it is really the caller's fault, say so with a code
   return nil, errors.NewC("could not save: name is taken", codes.AlreadyExists)
   ```

   ```sh
   grep -rnE '\b(errors\.New|errors\.Errorf|fmt\.Errorf)\(' --include='*.go' --exclude='*_test.go' ./internal ./cmd
   ```

   You can also exercise the application and search its log for entries with an `error.client_message` field: each is an error whose own text the client did not receive.

2. **A client-facing code set after the message was written**: `errors.New("...").WithCode(...)`, `errors.WithCode(err, ...)`, `errors.Wrap(err, 0).WithCode(...)`, `errors.WrapPrefix(err, "...", 0).WithCode(...)`, `errors.NewC(err, ...)`, and `Codef` formats that use `%w`. The client now gets the generic message for the code (`not found`, `invalid argument`, ...). To keep a specific message, write it with the code, or after it:

   ```go
   errors.NewC("widget not found", codes.NotFound)                             // message and code together
   errors.Codef(codes.NotFound, "widget %s not found", id)                     // use %s/%v, not %w
   errors.WrapPrefix(errors.WithCode(err, codes.NotFound), "widget lookup", 0) // prefix added after the code
   errors.Wrap(err, 0).WithCode(codes.NotFound).WithUserPresentableMessage("Widget not found")
   ```

   ```sh
   grep -rnE '\.WithCode\(|errors\.NewC\([a-zA-Z_]*[eE]rr' --include='*.go' --exclude='*_test.go' .
   ```

3. **`.Append(`**: appended text is diagnostic only. If clients need it, use `.WithUserPresentableMessage("...")`.
4. **Do not format internal errors into the message of a client-facing error**: `errors.Codef(codes.InvalidArgument, "bad input: %v", err)` still sends `err`'s text. Prefer `errors.WrapPrefix(errors.WithCode(err, codes.InvalidArgument), "bad input", 0)`.
5. **`err.UserPresentableMessage()` and `err.GRPCStatus()`** now return the client-safe message. Use `err.Error()` for the full text, server side only. Custom HTTP handlers that write error bodies should use `errors.ClientStatus(err).Message()` and `errors.HTTPStatusCode(err)`.
6. **JSON handlers**: a returned `status.Error` or context error gets its matching HTTP status instead of 500, an error can no longer produce a 2xx/3xx status (`WithHTTPStatusCode` with a status below 400 is ignored), responses send `Content-Type: application/json` and include `details`.
7. **`errdetails.DebugInfo`** attached with `WithDetails`, or relayed from other services, is removed from every status sent to a client. Other detail types are unaffected.
8. **A non-nil error whose code is `OK`** is reported to clients as `Unknown`.
9. Error responses to native gRPC clients carry a `prefab-error-presented: 1` trailer. Ignore it; do not forward it.

Messages from prefab's own plugins that changed are in the [status code table](#changed-http-statuses-and-error-messages).

### New options worth adopting

- **Development switch.** `server.exposeErrorDetails: true` (or `PF__SERVER__EXPOSE_ERROR_DETAILS=true`, or `prefab.WithExposeErrorDetails(true)`) returns full error text on native gRPC, gRPC Gateway and JSON handler responses. It does not cover the upload plugin's plain-text responses. A warning is logged at startup. Do not set it in production; the detail is always in the server log.
- `errors.ClientStatus`, `errors.IsServerFault`, `errors.GenericMessage` for code that presents errors itself.

## Auth core

### Compile-time breaks

- **`auth.SigningKeyFromContext`** now returns `([]byte, error)`; handle the error.
- **Custom `auth.Blocklist` implementations.** Change

  ```go
  func (b *MyBlocklist) Block(ctx context.Context, key string) error
  ```

  to

  ```go
  func (b *MyBlocklist) Block(ctx context.Context, key string, expiresAt time.Time) (added bool, err error)
  ```

  - Store `expiresAt` and use it to expire the entry (a TTL or a periodic delete). A zero `expiresAt` means keep the entry. Optionally implement `auth.BlocklistPurger`: the plugin then calls `PurgeExpired` from its background loop; bound the work per call and honour the context.
  - Return `added == true` only if this call inserted the key, and `false, nil` if it was already there. Make it atomic: a unique-key insert or `SET NX`, not a read followed by a write. If it is not atomic, magic links can be redeemed more than once under concurrency.
  - Return real errors. `Logout` now fails when `Block` fails.
- **`auth.MaybeBlock(ctx, id)` is removed.** Use `auth.Block(ctx, id, auth.RevocationExpiry(ctx, tokenExpiry))`; pass the zero `time.Time` as `tokenExpiry` if you do not have it. `Block` returns `auth.ErrNoBlocklist` on a context that did not come from a server with the auth plugin.
- **`auth.Authorizer`** is now `AuthorizeAction(ctx context.Context, params auth.AuthorizeParams) error` (was `Authorize(ctx, params any) error`). If you implemented it yourself, rename the method and take `auth.AuthorizeParams`. Symptom: a compile error, or a startup error `does not implement auth.Authorizer` if the plugin is registered under the name `authz`.

### Behaviour changes

**Tokens.**

- Signing keys are required and must be strong ([step 2](#2-set-strong-signing-keys)). `auth.IdentityToken`, `auth.ParseIdentityToken` and login handlers called on a context without a key fail with `auth: no signing key in context`.
- Tokens without a `jti` are rejected (`token is invalid: missing jti`). All providers shipped with prefab set one. New tokens from a custom provider with an empty `SessionID` get a generated ID; set `SessionID` yourself if you want to record it at login.
- Custom login providers must set `Identity.Subject`: `auth.IdentityToken` returns `auth: cannot issue an identity token for an identity with no subject`, and the login fails.
- Session IDs must not start with `magiclink:`; `auth.IdentityToken` refuses them.
- Tokens signed with the identity key but carrying a custom `typ` header are rejected by `auth.ParseIdentityToken`. Tokens typed `JWT`, or with no `typ`, are unaffected.
- `auth.expiration` / `auth.WithExpiration` under one second stops startup. `auth.expiration: 3600`, `PF__AUTH__EXPIRATION=86400` and `auth.WithExpiration(3600)` were nanoseconds all along (tokens expired immediately) and need a unit (`1h`, `time.Hour`). Remove the setting to get the 24h default.
- A token that is signed correctly but not acceptable (missing claims, wrong issuer or audience), and an unknown or expired OAuth bearer token, now return 401 `UNAUTHENTICATED` instead of 400 `INVALID_ARGUMENT`. Go code that compared `errors.Code(err)` or `status.Code(err)` of `auth.ErrInvalidToken` with `codes.InvalidArgument` must compare with `codes.Unauthenticated`, or better use `errors.Is(err, auth.ErrInvalidToken)`.
- An expired token is `token has expired` and matches `errors.Is(err, auth.ErrExpired)` (it used to be the JWT library's error). Any other token that fails parsing is `unauthenticated`; claim validation details (`missing provider`, ...) are logged and the client sees `token is invalid`.

**Audience.** Services that share `auth.signingKey` accept each other's tokens by default, as before. To stop that, give each a distinct `auth.audience`. Changing a service's audience invalidates its outstanding tokens. If instances of one service are reached at different `address` values, set the same `auth.audience` on all of them; the issuer (`address`) must still match.

**Logout and revocation.**

- Revocation now works without a storage plugin, but per process: with more than one instance and no shared store, a token revoked on one instance is still accepted by the others, and the startup log says `auth is using the built-in in-memory token blocklist`. Register a storage plugin on a shared database or pass a shared `auth.WithBlocklist`.
- `/api/auth/logout` can fail with HTTP 503 / `Unavailable` when a token cannot be revoked. The user is still signed in (the cookie was not cleared): show an error or retry.
- A logout without a session is a 302 / success, not a 401. Do not use the logout endpoint to probe for a session; use `/api/auth/me`.
- A request that sends an `Authorization: Bearer` identity token to logout has that token revoked too.
- An `auth.logout` event is published per session revoked: a request presenting two sessions produces two, and a logout with nothing to revoke produces none.
- `Logout` does not end OAuth tokens; see [OAuth server](#oauth-server).
- If the storage plugin cannot create the blocklist table, the server fails to start instead of running without revocation.

**Storage-backed blocklist rows from 0.6.x** have no `ExpiresAt` and are kept forever (they still revoke). Once every token that was valid at the upgrade has expired, delete them. The statements keep two days, which covers the default 24h `auth.expiration`; use a longer interval if yours is longer. The table name assumes the default `prefab_` prefix. New rows are removed automatically.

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

**Delegation (`AssumeIdentity`).** Only for applications that set `auth.WithDelegationEnabled(true)` or `auth.delegation.enabled`.

- Delegation with the authz plugin was silently dead in 0.6.x (every call failed with `FailedPrecondition`) and now works. Decide who may use it: add `authz.WithPolicy(authz.Allow, <role>, authz.Action(auth.DelegationAction))` and register a role describer for exactly `auth.DelegationResource`. Both must be explicit: an allow-all policy (`Allow role "*"`) does not grant delegation and the `"*"` describer is not used for it.
- Symptom if either is missing: `AssumeIdentity` returns `Internal` ("authorization check failed", with `no policies configured for 'auth.assume_identity'` or `no role describer registered for exactly 'auth:delegation'` in the server log). If the policy exists but the caller only holds a wildcard-allow role: `PermissionDenied`.
- `AssumeIdentity` must be called with a first-party session: the identity token returned by login, as a bearer token or the identity cookie. Calls authenticated with an OAuth access token, an API key (`apikey` plugin) or a custom identity extractor get `PermissionDenied` (`delegation requires a first-party session`, or `oauth: access tokens cannot be used to assume identities`), also when `auth.WithAdminChecker` would approve them. Support tooling that used such a credential must log in instead.
- The caller must have a subject, provider and session ID. Whitespace-only target subjects and providers are rejected.
- `auth.WithAdminChecker` still takes precedence over authz. If you added a checker that returns `true` unconditionally to work around the bug, remove it and use an authz policy.
- Delegated tokens issued without a reason carry the reason `"unspecified"`. Code that compares `Delegation.Reason == ""` should compare with `auth.DelegationReasonUnspecified`.
- When the identity validator fails, the client sees `target identity validation failed`, followed by the validator's message only if that error was created with a client-facing code. In logs the order changed from `<validator error>: target identity validation failed` to `target identity validation failed: <validator error>`.

**API keys.** When the function given to `WithKeyFunc` fails, the client sees `apikey: invalid api key`, followed by its message only if that error was created with a client-facing code.

**Login redirects in logs.** The `redirectUri` field of the `Sending redirect` log entry now holds only scheme, host and path, for all providers.

### New options worth adopting

- `auth.WithAudience` / `auth.audience`.
- `auth.DelegationGuard`, `auth.WithDelegationGuard` and `AuthPlugin.AddDelegationGuard`: extra checks every `AssumeIdentity` call must pass.

## Magic link

### Compile-time breaks

None.

### Behaviour changes

- **A magic link works once.** A second use shows `this link has already been used, request a new one` (HTTP 400).
- **The emailed link opens a confirmation page.** If you do not pass `redirect_uri` when requesting a link, the user sees a page served by prefab at `/api/auth/magiclink/confirm` and presses "Sign in"; they are then redirected to the path of your server `address` with the identity cookie set. The page sets the cookie `__Host-pf-ml-confirm` (`pf-ml-confirm` over plain http on localhost; `SameSite=Strict`, 10 minutes) and repeats its value in a hidden form field. The button only works when the cookie comes back and matches the field, so a proxy or CDN must not strip `Set-Cookie` / `Cookie` on that path, and `address` must be the public URL. A POST from another site, or one without the matching cookie, is answered with `403` and does not use the link up; in the second case the page is shown again so the user can press the button once more. If you render the email yourself, keep using the `MagicLink` value the plugin passes to the template.
- **`GET /api/auth/login?provider=magiclink&creds[token]=...` no longer logs in.** It returns HTTP 400 `a magic link cannot be redeemed with a GET request`.
- **Frontends in the `redirect_uri` flow** (the email links to your page with `?token=...`):
  - exchange the token with a `POST` to `/api/auth/login` (`{"provider":"magiclink","creds":{"token":"..."}}`, plus `"issue_token": true` if you want the identity token instead of a cookie);
  - do it on a user gesture (a "Sign in" button), then remove the token from the URL (`history.replaceState`). Mail scanners fetch links, and some run the page's scripts; a page that posts the token as soon as it loads can have the link used up before the user arrives. `examples/magiclinkauth/static/index.html` shows the pattern;
  - call the endpoint once per token. A retry, a double-fired effect, or a reload that resubmits gets "already been used". Treat that as "ask for a new link".
- **Restarts and instances.** With the default in-memory blocklist a restart forgets which links were redeemed, and with more than one instance a link can be redeemed once per instance. `auth.magiclink.expiration` bounds both. To close them, use a shared blocklist as for logout revocation. A custom blocklist must make `Block` atomic.
- **Signing key.** `auth.magiclink.signingKey` must be set, strong, and different from `auth.signingKey`.
- **Email addresses are validated and normalised.** `creds.email` must be a plain address. `InvalidArgument` `magiclink: invalid email address` is returned for input such as `Jane <jane@example.com>`, an address with leading or trailing spaces, `user@localhost`, `user@[10.0.0.1]`, a quoted local part, or any non-ASCII character (`jörg@example.com`, `user@bücher.example`; the `xn--` form of the domain is accepted). Trim the input in your client. The domain is lower-cased before the token is minted; the local part is not changed.
- **Session ID.** The session ID of a magic-link login is an independent random ID, no longer the link token's `jti`.
- A bad token is reported as `magiclink: invalid or expired token`.
- The email subject has leading, trailing and repeated whitespace removed.
- Sending requires TLS to the SMTP server ([step 8](#8-check-that-your-smtp-server-offers-tls)).

### New options worth adopting

None.

## Google

Only for applications using `plugins/auth/google`.

### Compile-time breaks

None.

### Behaviour changes

1. **The request that starts a Google login must be able to store a cookie** (`__Host-pf-google-oauth`; `pf-google-oauth` on http://localhost; `HttpOnly`, 5 minutes).
   - A link or `window.location` navigation to `/api/auth/login?provider=google&redirect_uri=...`: nothing to change.
   - A `fetch`/XHR call to `/api/auth/login` that reads `redirect_uri` from the JSON and then navigates: pass `credentials: 'include'` (or `'same-origin'` when the API is same-origin). For a frontend on another origin this also needs `server.security.corsAllowCredentials: true` and the origin in `corsOrigins`.
   - A frontend on a different site (different registrable domain) from the API cannot complete the flow via fetch, because browsers do not store the `SameSite=Lax` cookie from a cross-site fetch; navigate to the login URL instead.

   Symptom if missed: after choosing an account the user lands on `google: invalid oauth state` (HTTP 400) and the server logs `google: rejected callback: google: login was not started in this browser, has expired, or was already completed`.
2. **One login per browser at a time.** Starting a second Google login (another tab, a double click) replaces the cookie; only the most recent one can complete. The earlier tab gets the 400 above.
3. **Logins in flight during the upgrade fail** and must be restarted. The `state` format and its signing key both changed, so states issued by 0.6.x do not verify on 0.7.0 and vice versa.
4. **Send Google ID tokens with POST.** A client that calls `GET /api/auth/login?provider=google&creds[idtoken]=...` must switch to `POST` with a JSON body and the `X-CSRF-Protection` header. Clients that add a `Grpc-Metadata-Pf-Http-Method` header must stop sending it. Native gRPC clients need no change. Symptom: HTTP 400 ``google: an `idtoken` must be sent in a POST request``.
5. **Clients that post the authorization `code` themselves** must do so from the browser that started the login (so the cookie is sent), and with the same `redirect_uri` they started with. Symptom: 400 `google: failed to parse state: ...` or `google: redirect_uri does not match the one the login was started with`.
6. **A cancelled Google sign-in shows a 400 page** (`google: sign in was cancelled or failed`) instead of bouncing back to Google's account chooser.
7. A bad ID token is reported as `google: failed to validate id token`.
8. No Google Cloud Console change is needed: the callback URL is unchanged and PKCE needs no client configuration. Do one manual Google sign-in on a staging deployment before rolling out: the PKCE exchange was tested against a fake token endpoint, not against Google.

### New options worth adopting

None.

## Password auth

### Compile-time breaks

- `pwdauth.TestHasher` is removed. In tests and examples use `pwdauthtest.PlaintextHasher{}` from `github.com/dpup/prefab/plugins/auth/pwdauth/pwdauthtest`.
- `pwdauth.DefaultHasher` is declared as a `Hasher`, not a concrete bcrypt type.

### Behaviour changes

- `pwdauth.DefaultHasher.Generate` returns Argon2id hashes (97 bytes; bcrypt's were 60). Widen the hash column first ([step 14](#14-widen-the-password-hash-column)). Existing bcrypt hashes keep verifying with no action. Use `pwdauth.BcryptHasher{}` to keep producing bcrypt.
- If you pass your own `pwdauth.WithHasher(...)`, nothing changes. To tune Argon2id and still accept existing bcrypt hashes, use `pwdauth.MigratingHasher{Current: pwdauth.Argon2idHasher{...}}`; a bare `Argon2idHasher` rejects bcrypt hashes.
- Each login uses about 19 MiB of memory while it hashes, with at most `max(4, 2×GOMAXPROCS)` running at once. Size small containers accordingly.
- Login for an unknown email performs a password comparison against a throwaway hash instead of returning early.

### New options worth adopting

Implement `pwdauth.PasswordUpdater` on your account store to migrate hashes as users sign in. It must be a conditional update (`... WHERE id = $id AND password_hash = $old`). A failed update is logged and never fails the login.

## Authz

### Compile-time breaks

- Code constructing `authz.PolicyEvaluation{role, effect}` without field names must add names (the struct has a new `Action` field).

### Behaviour changes

**Wildcard policies are evaluated.**

- Review every `authz.Action("*")` policy. `Deny X "*"` starts denying every annotated action to callers with role X (or a role that inherits X), even when another role allows it. `Allow X "*"` starts granting every annotated action to role X. Symptom: users with a role you had "suspended" on paper are really denied (`PermissionDenied`, "all actions are denied for role ..."), and roles with an allow-all policy gain access they did not have.
- A wildcard Deny does not configure actions. Every annotated action still needs its own policy, or a wildcard Allow somewhere. Symptom if an action has neither: `Internal`, `authz error: no policies configured for '<action>' on <method>` (as in 0.6.x), even on `default_effect: allow` methods.
- Glob actions panic at startup. A policy whose action contains `*` but is not exactly `"*"` (`"documents.*"`, `"admin.*"`), or is empty, makes `authz.Plugin(...)` / the builder panic with `authz: unsupported action pattern ...`.

**Empty subjects and owners never match.**

- `OwnershipRole`, `IdentityOwnershipRole` and `MembershipRoles` grant no role to an identity with an empty `Subject` (OAuth client-credentials tokens, custom providers that only set `Email`), or for objects with an empty owner or scope ID. Symptom: `PermissionDenied` ("no roles assigned") for service tokens. Grant the role explicitly, e.g. `authz.StaticRole(role, func(_, id, _, _) bool { return id.Provider == "oauth:my-client" })`.
- Hand-written describers need their own guard. `owner == identity.Subject` in your own `RoleDescriber` still matches an anonymous caller against an object with an empty owner. Use `OwnershipRole`, or add `identity.Subject != ""`. (The 0.6.x docs and `examples/authz/custom` showed the unguarded form.)

**Annotations fail closed.**

- **Startup error `/pkg.Svc/Method is annotated with (prefab.authz.resource) = "x" but its request type ... has no field tagged (prefab.authz.id)`.** Tag the id field; or annotate the method with the resource the request does identify (for a `Create` RPC, the parent: `resource = "org"` with `(prefab.authz.id)` on `org_id`); or drop the resource annotation to make the method action-only. If your fetcher relied on being called with a `nil` key for such methods, move that logic to the parent resource's fetcher.
- **Startup error `... is annotated with (prefab.authz.resource) = "x" but has no (prefab.authz.action)`.** Add the action and a policy for it, or remove the resource annotation. In 0.6.x such a method ran with no authorization at all, so check whether it was meant to be protected.
- **Requests with an empty id get `InvalidArgument`.** Clients that sent `""`/`0` in the id field of a resource-annotated method (relying on the fetcher, e.g. "empty id means the current user") must send a real id, or the method should be action-only. If `0` is a real id, declare the field `optional` in the proto: an explicitly sent `0` is then accepted and only an absent field is rejected.
- Streaming methods are enforced: see [Streaming RPCs and SSE](#streaming-rpcs-and-sse).
- `authz.AsObjectFetcher` / `AsRoleDescriber` return `Internal` on a type mismatch.

**Strict mode notice.** The plugin logs `authz: strict mode is off ...` at startup unless you choose. Either adopt strict mode (below) or set `authz.requireAnnotations: false` to keep the current behaviour and silence the notice. Strict mode will become the default in a later release.

### New options worth adopting

**Strict mode.** `authz.RequireAnnotations()` (config `authz.requireAnnotations: true`) denies unary and streaming RPCs that have no authz annotation, unless they are listed with `authz.WithPublicMethods(...)`. `prefab.MetaService` and `prefab.auth.AuthService` are public by default.

- Before you turn it on, read the startup warning: it lists every method that would be denied, including gRPC reflection and health.
- Symptom of a missing marker: `PermissionDenied` "Access denied: this method is not available" for clients and, in the server log, `strict mode: /pkg.Svc/Method has no (prefab.authz.action) annotation and is not listed in authz.WithPublicMethods`.
- The startup warning `authz.WithPublicMethods entr(ies) match no registered GRPC method` means an entry has a typo or names a service that is not registered; it marks nothing public.
- Strict mode does not cover plain HTTP handlers.

## OAuth server

Only for applications using `plugins/oauth`. Do [step 5](#5-give-every-oauth-client-its-scopes), [step 6](#6-mark-first-party-oauth-clients-trusted-and-check-redirect_uri-handling) and [step 7](#7-migrate-a-persistent-oauth-tokenstore-and-check-stored-client-secrets) first.

### Compile-time breaks

None. `oauth.Client` has new fields (`Trusted`, `AllowAnyScope`) that a custom `ClientStore` must persist and return; a store that does not return them leaves them `false`.

### Behaviour changes: consent and the authorization endpoint

- **Consent is required.** `/oauth/authorize` shows a consent page and issues a code only after the user approves with a POST, unless the client is `Trusted`.
- **`WithUserAuthorizationHandler` only identifies the user.** It runs after the client and redirect URI have been validated, and after the plugin has refused requests carrying an `Authorization` header or a delegated identity. It also runs on the consent form POST, so it must not assume a GET or consume one-time state. A handler that redirects unauthenticated users to login and returns `""` keeps working.
- **Had your own consent step in the handler?** Either mark the client `Trusted` and keep your step (first-party clients only; for a `Trusted` client that step is then the only one), or remove it and use the built-in page or `WithConsentPage`. Symptom if missed: users are asked twice.
- **`/oauth/authorize` needs a browser session.** A request with an `Authorization` header (bearer token, API key, identity JWT in the header), or a delegated identity, gets `error=access_denied` at the redirect URI, for `Trusted` clients too. The endpoint does not distinguish a browser from a script: the identity cookie is a bearer credential, and a script that holds a user's session cookie (named `auth.IdentityCookieName(ctx)`) can obtain grants as that user. If you registered your own identity extractor that accepts a non-browser credential from somewhere other than `Authorization`, reject it in `WithUserAuthorizationHandler`; the plugin cannot see it.
- **Consent signing key.** By default it is derived from the server's CSRF signing key (`server.csrfSigningKey` or `prefab.WithCSRFSigningKey`); `oauth.consentSigningKey` or `WithConsentSigningKey` set a dedicated one. Give all instances the same key. Symptom if missed: pressing Approve shows the consent page again whenever the POST reaches a different instance or the server restarted. An empty key is a startup error, as is a short or placeholder value in `oauth.consentSigningKey`. With no key from any source the server does not start (0.6.2 logged a warning and used a random per-process key). This does not depend on your clients: a server that only uses the client-credentials grant, or whose clients are all `Trusted`, needs the key too, because the plugin cannot know at startup which clients a `ClientStore` will hold. A server that already sets `server.csrfSigningKey` needs nothing more.
- **`redirect_uri` is required** and must exactly match a registered URI, also for clients with a single registered URI.
- **Registered redirect URIs are validated.** Check `ClientStore` rows and `WithClient` calls for a `#fragment`, a space, a `javascript:`/`data:`/`vbscript:`/`file:` scheme, or a query containing `code`, `state`, `error`, `error_description`, `error_uri` or `iss`. Symptoms: `WithClient` panics with `oauth: invalid static client: … redirect_uri must not …`; for a row in your own store, authorization requests for that URI get `400 invalid_request`. Custom schemes (`myapp://callback`) and `http://127.0.0.1:port/…` still work. A registered URI's query is now returned exactly as registered with `code` and `state` appended; previously it was re-encoded and re-sorted.
- **Authorize errors are redirected.** Errors other than an invalid client or redirect URI (missing PKCE, unsupported `response_type`, invalid scope, unauthenticated user) are reported as `error=` parameters on the client's redirect URI, not as an HTTP 400 JSON body. An unauthenticated user is `access_denied` (was `server_error`). Failures before the client and redirect URI are validated return `400` and are never redirected.
- **Repeated parameters and other methods.** A request in which any parameter appears more than once (in the query, the body, or one in each) is refused with `400 invalid_request` "A request parameter is repeated"; previously the first value was used. Methods other than GET and POST get `405` with `Allow: GET, POST`. A health check that sends `HEAD /oauth/authorize` starts failing.
- **Consent forms.** The consent response forbids framing: a consent UI rendered inside an iframe must become a top-level page. A form can be submitted once; back plus resubmit shows a fresh consent page. At most 50 accepted decisions per user are remembered at a time (each for 12 minutes); beyond that the consent POST gets `429 Too Many Requests` with `Retry-After: 60`.
- **PKCE.** Confidential clients that sent `code_challenge_method=plain`, or a challenge with no method, must switch to `S256` or set `oauth.enforcePkce: false`. `oauth.enforcePkce` accepts `true`/`false`, `1`/`0`, `t`/`f`, `yes`/`no` and `on`/`off` in any case.
  - `yes` and `on` now enforce. Before, any value `strconv.ParseBool` did not understand silently disabled enforcement. Symptom: public clients that send no `code_challenge` are redirected back with `error=invalid_request`.
  - Any other value stops startup. If the plugin is built with `WithEnforcePKCE(...)`, the option decides and the bad config value is only a warning.
  - A missing key enforces, also for code that builds the plugin without `prefab.New` (tests, mostly).
- **Issuer.** It comes from `oauth.WithIssuer`, `oauth.issuer` or `address` only ([step 3](#3-set-address-to-the-public-url)). Scheme and host are reported in lower case in `issuer` and `iss`; a client that compares the issuer as a string must expect that form.
- **Request size.** A body over 64 KB to `/oauth/token`, `/oauth/authorize`, `/oauth/revoke` or `/oauth/introspect` gets `413`.

### Behaviour changes: scopes

- **Clients without `Scopes` get none** ([step 5](#5-give-every-oauth-client-its-scopes)). Symptoms: `/oauth/token` returns `400 {"error":"invalid_scope"}` for client credentials or refresh; `/oauth/authorize` redirects back with `error=invalid_scope`; a client that never asked for a scope sees no change. A refused refresh does not remove the grant: a refresh token the client still holds works again once the registration is fixed. Clients passed to `WithClient` with `AllowAnyScope` produce a startup warning.
- **Reducing a client's `Scopes` affects existing grants, permanently.** At a grant's next refresh, any scope the client may no longer be granted is dropped: the refresh succeeds, the response's `scope` says what is left, and the log shows `oauth: refresh downscoped`.
  - The dropped scope does not come back when you add it to the client again; those users have to authorize again.
  - A refresh is refused with `invalid_scope` if the request names a scope the client has lost (send no `scope`, or only scopes it still has), or if none of the grant's scopes is left.
  - The same applies to scopes removed from `WithDefinedScopes`. Access tokens already issued keep their scopes until they expire.
- **Scope strings are parsed strictly.** Only a single space separates scopes; commas, tabs, newlines, a `+` that is not form-encoding, or different letter case from the registered scope fail with `invalid_scope`. A token request with more than one `scope` parameter is `invalid_request`. Grants already stored with other separators can still be refreshed. A `scope` longer than 1,000 bytes (`oauth.MaxScopeLength`) or naming more than 50 scopes (`oauth.MaxScopeItems`) is refused for every client.
- **`Scopes` entries must be single scopes.** `[]string{"read write"}` makes `WithClient` panic with `Scopes entry "read write" is not a single scope`; `AddClient` and the built-in store return an error. Setting both `Scopes` and `AllowAnyScope` is rejected.
- **`oauth.HasAllScopes(ctx)` with no scopes returns false**, and `oauth.HasScope` returns false for an empty scope name. Skip the call when nothing is required.
- **On v0.7.0 exactly, register the oauth plugin after `auth.Plugin()`.** With `prefab.WithPlugin(oauthPlugin)` ahead of `prefab.WithPlugin(auth.Plugin(...))`, v0.7.0 authenticates an OAuth access token as its user but drops the token's client ID and scopes.
  - Symptom: for a request with a valid access token, `oauth.IsOAuthRequest(ctx)` is false, `oauth.OAuthClientIDFromContext(ctx)` is empty and `oauth.HasScope` is false for every scope, while `auth.IdentityFromContext(ctx)` returns the user with provider `oauth:<client>`. `oauth.RequireScope` and `oauth.RequireOAuth` reject every OAuth request (`oauth: bearer token required`).
  - Why it matters: code of the form `if oauth.IsOAuthRequest(ctx) { require a scope }` skips the check, so a token limited to one scope gets everything its user may do. Code that calls `HasScope` or `RequireScope` unconditionally denies instead.
  - The same applies to code that treats "not an OAuth request" as "the user's own session" (an endpoint that refuses OAuth clients with `if oauth.IsOAuthRequest(ctx) { deny }`), and to code that reads empty `oauth.OAuthScopesFromContext(ctx)` as unrestricted.
  - 0.6.2 is not affected, and releases after v0.7.0 remove the requirement: request config injectors run in plugin dependency order whatever the registration order (see [plugins.md](plugins.md#registration-order)), and a token the oauth plugin could not attach scopes for does not authenticate the request either (see the [oauth README](../plugins/oauth/README.md#authentication-and-scope-based-authorization)). If you are on v0.7.0, put `auth.Plugin()` first or upgrade.

### Behaviour changes: tokens, secrets and stores

- **Codes and tokens are hashed at rest.** A `TokenStore` receives `oauth.TokenDigest(value)` instead of the value and is queried by digest. Custom stores need no code change provided they store `Code`, `Access` and `Refresh` as given and match them exactly. Check:
  - matching is exact and case-sensitive (a case-insensitive collation or prefix match is rejected: lookups fail with `invalid_grant`);
  - the store does not hash or encrypt those fields itself;
  - columns hold 43 characters (they held 48 before, so existing columns fit).
- **A `TokenStore` must report a missing record with `oauth.ErrInvalidGrant`** (returned or wrapped) from every `GetBy…` method. Any other error, including a driver's `sql.ErrNoRows`, is treated as a store failure: a replayed or mistyped code produces `500 server_error` instead of `invalid_grant`.
- **`oauth.legacyRawTokenLookup`** (migration option of step 7). While it is on, old rows are still usable tokens to anyone who can read the store, and the store is sent the raw value of every presented code or token whose digest matches no record. Each use of an old token logs a warning. It only runs after a miss reported with `oauth.ErrInvalidGrant`: if your store returns something else for a miss, old tokens still do not work, unknown bearer tokens fail with `Unavailable` (HTTP 503) instead of 401, refreshes return `503 temporarily_unavailable`, and the log shows `oauth: token store lookup failed with an error other than ErrInvalidGrant`.
- **Code that calls `GetTokenStore()` directly** must pass `oauth.TokenDigest(token)` to `GetBy…`/`RemoveBy…`, and sees digests in `TokenInfo.Code`/`Access`/`Refresh`. Symptom: lookups return not-found.
- **`SessionID` values for OAuth requests change** (22 characters, previously the first 16 of the access token). Anything that stored or matched the old values will not match new ones. Compute the new value from a stored record with `oauth.SessionIDForTokenDigest(info.Access)`; this also works for a pre-0.7.0 record whose `Access` is still the raw token.
- **Ending OAuth tokens: use `/oauth/revoke`, not `Logout`.** `Logout` acts on the identity session only; grants outlive it. Server side, delete the grant's records from your `TokenStore` (every row with that `UserID` if a session may have been stolen), or block the access token's session: `auth.Block(ctx, oauth.SessionIDForTokenDigest(info.Access), info.RefreshCreateAt.Add(info.RefreshExpiresIn))` (this replaces `auth.MaybeBlock`, which is removed). Give it the time the refresh token expires, not the access token's: if the entry expires first, the refresh token can be used again. New in 0.7.0, that block is honoured: the access token fails with `auth.ErrRevoked`, and its refresh token is refused with `invalid_grant` and the grant removed. The block must be on the grant's current access token, a blocklist must be configured, and if your blocklist returns errors, OAuth bearer requests and refreshes are refused (refresh: `503 temporarily_unavailable`) until it recovers.
- **Static clients are stored hashed.** `GetClientStore().GetClient(id)` returns `sha256:…` in `Secret` for clients registered with `WithClient`, and a persistent `ClientStore` row for such a client is rewritten to the hashed form at startup. Code that read the plaintext secret back from the store must take it from its original source.
- **The prefix `sha256:` is reserved in `Client.Secret`.**
  - `sha256:` followed by anything other than 43 base64url characters: `Client.Validate` rejects it (`WithClient` panics; `CreateClient`/`UpdateClient` on the built-in store return the error; a row from a custom store always gets `invalid_client`).
  - `sha256:` followed by exactly 43 base64url characters: taken to be a digest, nothing is reported, and the client gets `invalid_client` on every token, revoke and introspect request.
  - Fix for both: issue a new secret, or keep the old one by storing `"sha256:" + oauth.TokenDigest(secret)`. `oauth.HashClientSecret` returns a value that already looks hashed unchanged, so it does not help for the second shape.
- **Authorization codes are single use** within one process. Across instances sharing a `TokenStore` they are single use only if the store implements `oauth.CodeConsumer` (below).

### New options worth adopting

- **`oauth.CodeConsumer`** for stores shared between instances: `ConsumeCode(ctx, digest) (TokenInfo, error)` deletes the record for a code digest and returns it in one atomic step (`DELETE … RETURNING`), returning `oauth.ErrInvalidGrant` when there is none. It is detected automatically.
- **Hash existing client secrets.** Rewrite each stored secret as `oauth.HashClientSecret(secret)`; clients keep using the same secret. Issue new secrets with `oauth.GenerateClientSecret()`.
- **`WithDefinedScopes(...)`** listing every scope your application checks, so a misspelt scope in a `WithClient` registration fails at startup. The set is advertised as `scopes_supported`.
- **`WithConsentPage`** to render the consent page yourself.

## Uploads

With the default configuration (the four image types, images used in `<img>`, authz on downloads) no action is needed apart from the file-count limit.

### Compile-time breaks

None.

### Behaviour changes: upload requests

- **`upload.maxFiles` counts files, not field names.** Requests with more than `upload.maxFiles` files (default 10) under one field name used to succeed and now fail with HTTP 400 `upload: too many files uploaded, the limit is 10 per request`.
- **Oversized bodies return 413.** A request body over `upload.maxMemory` returns 413 `upload: request body too large, the limit is N bytes per request` (was 400 with a Go multipart message).
- **Requests that are not `multipart/form-data`** (JSON, a raw file body, `multipart/mixed`, a missing boundary) return 415 `upload: request is not multipart/form-data` (was 400).
- **`upload.maxMemory` is a hard cap on the whole request**, including multipart overhead, not a buffering threshold. To accept files up to N bytes, set it somewhat above N. Each concurrent upload holds up to `maxMemory` of memory (about 2.5 times that for chunked encoding).
- **More parts count as files.** A part is a file when its `Content-Disposition` has a non-empty `filename`. A `form-data` part with a `filename` but no `name`, and a part with `Content-Disposition: attachment; filename="..."`, were ignored and are now validated, counted and stored. Browsers send neither. Parts with `filename=""` are still ignored.
- **Which error a bad request gets.** Files are checked in the order sent and the request stops at the first failure; a file of a disallowed type is refused after its first 512 bytes. A request with several problems can get a different error than before.
- **Invalid limits panic in `prefab.New`** (`upload.maxFiles: 0` or `upload.maxMemory: 0` previously rejected every upload).
- **A failed upload may have stored some of its files.** When the storage backend fails part-way, the response is a 500 without a file list and the files saved before the failure remain. Record uploads from successful responses only. Requests rejected by validation (400, 413, 415) store nothing. This is not new, only documented now.
- **`upload.validTypes` entries are normalised** (lower-cased, trimmed, parameters stripped). Entries such as `Text/HTML`, `" image/png"` or `text/html; charset=utf-8` never matched before and now allow that type. Read your list as if every entry were lower case with no parameters, and remove anything you do not want.
- **Startup warnings.** `upload: upload.validTypes allows active content` lists risky types; remove them unless needed, and make sure nothing other than the plugin's download endpoint (a CDN, a bucket URL, a static file server) serves the same storage. `upload: upload.validTypes contains types that will never match` lists entries such as `image/svg+xml` or `audio/basic` that never had any effect.
- **Stored paths are not secrets.** Names are, and always were, the plain SHA-256 of the file's content (the docs used to say "salted hash"). Anyone who has a copy of a file can compute its download path. If you relied on unguessable URLs, install authz policies for `upload.download`.
- **Stored extensions are fixed per detected type** (`.html`, `.xml`, `.txt`, `.pdf`, `.mp4`, ...). Where the host previously chose differently (for example `.ehtml` or `.htm` for `text/html`), the same content uploaded again gets a new path, so de-duplication by path does not span the upgrade. Old paths keep working; files with extensions not in the plugin's tables are served as `application/octet-stream` attachments.

### Behaviour changes: downloads

- **Anything other than a raster image downloads instead of displaying.** Only `.jpg .png .gif .webp .bmp .ico` are served inline. PDFs, text, audio and video linked for viewing in a tab are now saved by the browser. `<audio>`, `<video>` and `@font-face` pointing at the download URL keep working. For inline PDF or similar, serve those files from your own handler, ideally on a separate origin.
- **HTML, XML and SVG uploads cannot be rendered or embedded.** They are served as `application/octet-stream` attachments. To display user-supplied SVG, sanitise it and convert it to PNG, or serve it from an origin with no session.
- **Headers.** Every download has `X-Content-Type-Options: nosniff` and `Content-Security-Policy: default-src 'none'; sandbox`. Image downloads have a correct `Content-Type` (it was empty), `Content-Disposition: inline; filename="<hash>.<ext>"` and an `ETag`.
- **Caching.** Responses are `Cache-Control: private, no-cache`. A CDN or proxy that used to store them stops; one configured to ignore `private` must be fixed, or it serves access-controlled files to anyone. Error responses are `no-store`, except `416 Range Not Satisfiable`, which has no `Cache-Control` and no `ETag`.
- **Public uploads.** If anyone may read any file and you relied on a CDN or browser caching, set `upload.downloadCacheControl: "public, max-age=31536000, immutable"` (or `upload.WithDownloadCacheControl`). Do not do this for access-controlled files. Symptom if missed: every image view makes a bodiless revalidation request and CDN hit rates for downloads drop to zero.
- **No gzip.** Downloads are sent as stored, with a `Content-Length`. Code that asserted `Content-Encoding: gzip` on a download fails.
- **Conditional and range requests.** The endpoint answers `If-None-Match` and single-range `Range` requests. A matching `If-None-Match` is answered with `304` from the file name, after authorization, without looking in the backend. Deleting a file therefore stops new downloads (404) but does not remove copies browsers already hold; if a deletion must reach those, change who is authorized.
- **Files you put in the backend yourself.** A stored name of exactly 64 lower-case hex digits plus an extension is treated as the SHA-256 of its content and used as the `ETag`. Use the real hash, or a name of a different shape.
- A denied download is answered with a fixed sentence rather than the authz explanation.

### New options worth adopting

- `upload.maxFileSize` / `upload.WithMaxFileSize` caps each file (default 0: limited only by `upload.maxMemory`). `upload.WithMaxFiles` and `upload.WithMaxMemory` set the other limits in code.
- If uploads are open to many or untrusted users, set `server.readTimeout` to a value your largest upload can meet (it applies to every request on the server), or enforce a body timeout and connection limit for the upload path at your reverse proxy.

## Email

### Compile-time breaks

- **`EmailPlugin.Send` takes `*email.Message`** instead of `*gomail.Message`. Symptom: `cannot use msg (variable of type *gomail.Message) as *email.Message value in argument to ...Send`.

  Before:

  ```go
  import "gopkg.in/gomail.v2"

  msg := gomail.NewMessage()
  msg.SetHeader("From", "billing@example.com")      // optional
  msg.SetHeader("To", user.Email)
  msg.SetAddressHeader("Cc", "ops@example.com", "Ops")
  msg.SetHeader("Subject", "Your invoice")
  msg.SetBody("text/plain", textBody)
  msg.AddAlternative("text/html", htmlBody)
  msg.SetHeader("List-Unsubscribe", "<mailto:unsub@example.com>")
  msg.Attach("/path/to/invoice.pdf")
  err := emailPlugin.Send(ctx, msg)
  ```

  After:

  ```go
  import "github.com/dpup/prefab/plugins/email"

  pdf, err := os.ReadFile("/path/to/invoice.pdf")
  if err != nil {
      return err
  }
  err = emailPlugin.Send(ctx, &email.Message{
      From:    "billing@example.com",                // optional, defaults to email.from
      To:      []string{user.Email},
      Cc:      []string{"Ops <ops@example.com>"},
      Subject: "Your invoice",
      Text:    textBody,
      HTML:    htmlBody,                             // both set => multipart/alternative
      Headers: map[string]string{"List-Unsubscribe": "<mailto:unsub@example.com>"},
      Attachments: []email.Attachment{
          {Filename: "invoice.pdf", ContentType: "application/pdf", Data: pdf},
      },
  })
  ```

  - `msg.SetBody("text/html", body)` alone becomes `HTML: body`.
  - Several addresses in one string (`"a@x.com, b@x.com"`) must become two slice entries.
  - `msg.SetAddressHeader("To", addr, name)` / `msg.FormatAddress(addr, name)` become `email.FormatAddress(name, addr)` (note the argument order). Do not build `name + " <" + addr + ">"` yourself: a name such as `Doe, Jane` or `Jane (Acme)` is rejected or loses its parenthesised part.
  - `email.Message` does not have, and gomail did: a custom `Message-ID` or `Date`; a `Sender` header or an envelope sender different from `From`; multi-valued or repeated headers; more than one `Reply-To`; streaming attachments (`Attach(path)`, `SetCopyFunc`); inline (`cid:`) images (`msg.Embed`); per-part encodings and charsets (always UTF-8). If you need any of these, implement `email.Sender` and build the message with the library of your choice.

- **`email.Sender` is now `Send(ctx context.Context, msg *email.Message) error`** (was `DialAndSend(*gomail.Message) error`). This mostly affects test mocks. Symptom: `... does not implement email.Sender (missing method Send)`.

  ```go
  // before
  func (m *mockSender) DialAndSend(msg *gomail.Message) error {
      m.to = msg.GetHeader("To")
      return nil
  }

  // after
  func (m *mockSender) Send(ctx context.Context, msg *email.Message) error {
      m.to = msg.To
      return nil
  }
  ```

  The message a `Sender` receives is a copy with `From` filled in; the caller's message is no longer modified by `Send`.

- Remove `gopkg.in/gomail.v2` from your own `go.mod` if nothing else uses it (`go mod tidy`).

### Behaviour changes

- **TLS is mandatory** ([step 8](#8-check-that-your-smtp-server-offers-tls)). For a local server without TLS:

  ```yaml
  email:
    smtp:
      host: localhost
      port: 1025
      requireTLS: false   # or PF__EMAIL__SMTP__REQUIRE_TLS=false
  ```

  A warning is logged at startup and on every send.
- **Credentials are never used without TLS**, except towards `localhost` or a loopback IP. If you leave dummy credentials in place with `requireTLS: false`, the send fails: for loopback hosts with `email: the SMTP server offers no authentication mechanism that is usable without TLS; remove email.smtp.username and email.smtp.password ...` (or `server does not support SMTP AUTH`), for any other host (for example a `mailhog` container name) with `email: credentials configured but connection is not encrypted: ...`.
- **Spell the keys exactly.** Near misses (`PF__EMAIL__SMTP__REQUIRETLS`, `require_tls`, `tlsmode`, ...) stop startup. An environment variable does not replace a file key with different capitalisation: `PF__EMAIL__SMTP__REQUIRE_TLS` sets `email.smtp.requireTls`, and startup fails with `email: email.smtp.requireTLS is false but email.smtp.requireTls ... is true: set only one of them ...` when the two disagree. If you want the environment variable to override the file, write the file key as `requireTls`.
- **`email.smtp.username` / `email.smtp.password` are optional, as a pair.** An application that relied on the startup error (`config missing smtp username`) to detect missing credentials now starts and gets an authentication error from the relay at send time. With `email.WithSender(...)` the plugin starts without any `email.smtp` settings.
- **Messages are validated.** `Send` returns `InvalidArgument`, and contacts no server, when there is no recipient, no body, an address that does not parse, or a CR, LF, tab, other control character or invalid UTF-8 in an address, the subject, a custom header or an attachment name (`email: subject contains a line break, control character or invalid UTF-8`, `email: invalid to address`, ...). If you build subjects from templates or user input, collapse whitespace first (`strings.Join(strings.Fields(s), " ")`). Also rejected:
  - a subject or header value with more than about 990 ASCII characters without a space;
  - `Headers` entries for `Received`, `DKIM-Signature`, `Return-Path`, `Resent-*`, `ARC-*`, `Authentication-Results`, `Sender`, `Date`, `Message-ID`, `Content-*` and the address/subject headers (`email: header "X" cannot be set through Message.Headers: ...`);
  - attachment names that are `.`/`..`, longer than 255 bytes, or contain `/`, `\`, `"` (`email: attachment 0 filename must be a plain file name ...`); pass `filepath.Base(name)` and strip quotes yourself if names come from users;
  - attachment content types that are not a bare `type/subtype`;
  - with the built-in SMTP sender, addresses with non-ASCII characters in the local part or domain (no SMTPUTF8 or IDN support). Convert the domain with `golang.org/x/net/idna` (`idna.Lookup.ToASCII`) before sending.
- **EHLO and Message-ID.** The SMTP client says `EHLO <host of the "address" setting>` (or `EHLO localhost`) instead of the machine's host name, and `Message-ID` ends in the from address's domain. A relay that validates the EHLO name against the client IP may need `address` to be the server's real public name.

### New options worth adopting

`email.NormalizeAddress` for validating addresses supplied by users, `email.FormatAddress`, `email.ParseAddress`, `Message.Validate`, `email.WithRequireTLS`, `email.WithTLSMode`, `email.WithRootCAs`.

## Templates

If you only use the built-in magic-link templates, nothing to do.

### Compile-time breaks

None. `templates.Plugin` now accepts options.

### Behaviour changes

1. **`.Config` holds only `name`, `address` and the keys you expose.** Every other key renders as an empty string. How you find out depends on where the reference is:
   - **Literal key at the top level of a template file** (`{{index .Config "app.version"}}`): the server fails to start, or `Load` returns an error, naming the template and the key.
   - **Literal key inside a `{{define "..."}}` block** (the usual layout): no error. A line is written to the log when templates load, `templates: template "welcome" (defined in "welcome.tmpl") reads config key "app.version", which is not exposed to templates; ...`, and the value renders as empty. Read the startup log after upgrading.
   - **Anything else** (a key computed at run time such as `{{index .Config .Data.Key}}`, `{{$c := .Config}}{{index $c "app.version"}}`, `{{with .Config}}`, `{{range .Config}}`, `{{template "x" .Config}}`, `{{(.Config).x}}`): no error and no log line.
   - **Fix:** list the key, or a prefix. The list is read once, when `templates.Plugin()` is called.

     ```yaml
     templates:
       exposeConfig:
         - app              # keys beneath app, filtered (see 2)
         - auth.expiration  # exactly this key, exposed as it is
     ```

2. **A prefix entry does not expose everything beneath it.** Keys whose name looks like a secret (contains `secret`, `password`, `pass`, `pwd`, `token`, `apiKey`, `dsn`, `salt`, `pepper`, `webhook`, `cert`, ...; has a segment ending in `key`; or ends in `auth`) or whose value looks like a credential are skipped. This also catches non-secrets such as `app.passwordResetUrl` or `app.tokenLifetime`.
   - Symptom: the value renders as empty and the log has, once at load, `templates: these config keys are covered by templates.exposeConfig or templates.WithExposedConfig but are not exposed to templates, or only in part, and read as empty: app.passwordResetUrl (name contains "password"); ...`. A template file that names such a key literally fails to load.
   - Fix: add the key itself next to the prefix: `exposeConfig: [app, app.passwordResetUrl]`. An exact entry is exposed as it is, with no check of its name or value, so only list keys whose values may appear in rendered output.
3. **Credentials cannot be exposed.** Keys prefab registers as secret (`auth.signingKey`, `auth.magiclink.signingKey`, `auth.google.secret`, `email.smtp.password`, `server.csrfSigningKey`) and any key you register with `Secret: true` are never available. Listing one, or reading one from a template file, fails startup. If a template truly needs such a value, read it in Go and pass it in the data:

   ```go
   body, err := tmpl.Render(ctx, "widget.tmpl", map[string]any{
       "User":    user,
       "MapsKey": prefab.ConfigString("maps.apiKey"),
   })
   ```

4. **Wildcards are not supported.** `*` or `app.*` in `templates.exposeConfig` is a startup error; an entry exposes the key itself and every key beneath it (use `app`).
5. **Only plain values reach templates**: strings, numbers, booleans, lists and string-keyed maps of those. A value set programmatically as a struct, pointer, `map[string]string` or `[]map[string]string` is dropped, also when listed exactly. Values loaded from YAML or the environment are always plain.
6. **`.Config` is a flat map keyed by the full dotted name.** Use `{{index .Config "app.version"}}`. The form `{{.Config.app.version}}` shown in older docs never worked for nested keys: it reads the key `app` and renders empty, before and after this release. In a template file it now fails startup when `app` is not listed; do not "fix" that by exposing `app`, which then loads and still renders empty. Switch to `index`.
7. **`templates.alwaysParse` is development-only.** Check that production configuration does not set it to `true` (the sample `prefab.yaml` does, and it is easy to copy). With it on, the log has `templates: templates.alwaysParse is enabled, ...`, every render re-parses every file, and a template file that is broken on disk fails every render. It is no longer a crash risk under load.
8. **A failed `Load` changes nothing.** If you relied on a failed `Load` still registering its directory, call `Load` again after fixing the file. `Load` can now be called after templates have been rendered, and `Render` and `Load` are safe for concurrent use.

### New options worth adopting

Register your application's own credential keys with `Secret: true` (see [Configuration and startup](#configuration-and-startup)), so that no allow-list entry can ever expose them.

## Storage

Most applications need no change: default options and struct-derived model names (`CapitalCity` → `capital_cities`) are valid, and existing tables are found as before.

### Compile-time breaks

None.

### Behaviour changes

**Identifiers are validated.** Check the following if you use `postgres.WithSchema`, `WithPrefix`, or call `InitModel` (directly, or through a plugin that does, such as the auth blocklist). Everything in this list worked in 0.6.2 and is now rejected with an error wrapping `storage.ErrInvalidIdentifier` (`invalid identifier: ...`): from `SafeNew` (a panic from `New`) for a schema or prefix, from `InitModel` for a model name.

1. **A prefix or model name containing a character other than `A-Z a-z 0-9 _`** (`WithPrefix("pre$_")`, a model named `a$b` or `cafés`). Fix: choose an ASCII name (implement `Name() string` on the model) and rename the table: `ALTER TABLE "prefab_a$b" RENAME TO prefab_a_b;`.
2. **A PostgreSQL schema that is not `^[A-Za-z_][A-Za-z0-9_]*$`**, including one hand-quoted to make it case-sensitive: `WithSchema("\"CaseSchema\"")`. The store lower-cases and quotes the schema itself, so a case-sensitive schema cannot be selected. Fix: `ALTER SCHEMA "CaseSchema" RENAME TO caseschema;` and `WithSchema("caseschema")`.
3. **A model named `default` or `<prefix>default`, in any case.** Fix: give it another `Name()`.
4. **A model with an empty name** (an anonymous struct type). Fix: use a named type or implement `Name()`, and rename the table.
5. **A table name (prefix plus model name) longer than 63 bytes.** Symptom: `table name "..." (prefix "..." plus model name "...") is 64 bytes long`. Fix: shorten the prefix or the model's `Name()`. On PostgreSQL the existing table has the truncated name; rename it to the new, shorter name. On SQLite rename the full-length table.
6. **A prefix longer than 56 bytes.** Fix: shorten it and rename the tables.

A prefix that starts with a digit, a model name that starts with a digit when the prefix is empty, and names containing `-`, `.`, spaces or quotes were syntax errors from the database in 0.6.2 and are now validation errors. A model name that starts with a digit behind a non-empty prefix (`2fa_codes` with `prefab_`) still works.

**Other changes.**

- **Connection errors from `postgres.SafeNew` (and the panic from `postgres.New`)** are a `*postgres.ConnectError` with fixed text, such as `failed to connect to PostgreSQL: connection refused (driver detail withheld ...)`. The driver's message (host, port, user, SQLSTATE text) is gone and `errors.As(err, &pqErr)` no longer matches. Log `Category()`; when debugging by hand print `Unredacted()`, which may contain credentials:

  ```go
  var ce *postgres.ConnectError
  if errors.As(err, &ce) {
      fmt.Fprintln(os.Stderr, "DEBUG ONLY:", ce.Unredacted())
  }
  ```

- **Retrying `InitModel` after a failure.** A failed `InitModel` now leaves the model in the shared table rather than half-registered, so operations between the failure and a successful retry read and write the shared table.
- **SQLite busy timeout.** Connections now wait up to 5 seconds on a locked database. To keep the old fail-fast behaviour pass `?_pragma=busy_timeout(0)` in the connection string.
- **Error text.** Storage errors show the sentinel message (`record not found`, `invalid model`) to clients without the driver detail. An insert of a model that cannot be encoded is `storage.ErrInvalidModel` (`InvalidArgument`) rather than an uncoded error.
- PostgreSQL has always looked for lower-case table names and still does; it will not find a table you created yourself with a quoted, mixed-case name.

### New options worth adopting

Switch `postgres.New` / `sqlite.New` to `postgres.SafeNew` / `sqlite.SafeNew` and handle the error.

## Event bus, work queue and shutdown

No code changes are required. This section concerns the in-memory implementations (`membus`, `memqueue`) and `Server.Shutdown`.

### Compile-time breaks

None.

### Behaviour changes

1. **`Publish` / `Enqueue` never block, and can drop.** In 0.6.x they blocked the caller once 500 deliveries were queued and nothing accepted was dropped. Now a delivery published while 10,000 are already waiting is dropped. Symptom: the log line `eventbus: message dropped` (or `workqueue: task dropped`) with `reason: backlog is full`, a rising `Dropped()` count, and events that never reach their handler. Fix: raise the bound with `membus.WithMaxPending(n)` / `memqueue.WithMaxPending(n)`, remove it with `WithMaxPending(-1)` (memory then grows while handlers are behind), add workers with `WithWorkerPool`, or move work that must not be lost to a durable queue.
2. **Producers are no longer slowed down** by a full queue. If you relied on that back-pressure, producers now run ahead and you see item 1.
3. **Handlers get the grace period to finish at shutdown** (2 seconds by default). At the deadline, deliveries that have not started are discarded and the handlers' context is cancelled. Symptom: `Plugin shutdown error: eventbus: shutdown deadline reached with N handlers still running, M queued messages discarded` in the log, and `context canceled` in handlers. Fix: `prefab.WithShutdownGracePeriod(10 * time.Second)` or `server.shutdownGracePeriod: 10s`.
4. **`Server.Shutdown` can take twice the grace period** (4s by default instead of 2s): one period for the HTTP drain, then one for plugins. Keep the total below your platform's SIGTERM-to-SIGKILL window. It now also returns plugin shutdown errors, joined with the HTTP error.
5. **The handlers' context is cancelled when `Shutdown` returns**, also after a clean drain. Symptom: `context canceled` from work a handler handed to a goroutine that outlives it.
6. **Calling the bus's `Shutdown` or `Wait` from inside a handler** with the handler's context returns an error (`eventbus: Shutdown called from inside a handler...`); with any other context it blocks until that context is done, as before.
7. **Messages published after shutdown** are dropped with an error log (reason `bus is shut down`). Before, this crashed the process.

### New options worth adopting

Monitor drops. Read the counter through the interface `New` returns: `bus.(interface{ Dropped() uint64 }).Dropped()`.

## Server limits and security headers

### Compile-time breaks

None. Two values changed meaning:

- `prefab.XFramesOptionsNone` is now `"NONE"` instead of `""`. Code that relied on `""` meaning "no header" must use the constant: the zero value of `SecurityHeaders.XFramesOptions` now means the default (`SAMEORIGIN`).
- The zero value of `SecurityHeaders.HSTSExpiration` means "default", which is one year when prefab terminates TLS. This also applies if you pass your own struct to `WithSecurityHeaders`. Use `prefab.HSTSDisabled` to send no header.

### Behaviour changes

1. **HSTS is on by default when prefab terminates TLS** and `hstsExpiration` is unset: `max-age=31536000`, without `includeSubDomains`. Opt out with `server.security.hstsExpiration: 0` or `SecurityHeaders{HSTSExpiration: prefab.HSTSDisabled}`. Subdomains are only covered if you set `hstsIncludeSubdomains: true`. Servers behind a TLS-terminating proxy are unaffected.
2. **`hstsExpiration` and `corsMaxAge` must be `0` or a duration with a unit, at least `1s`.** Write `8760h`, not `31536000`, `1y` or `365d`. Before, such values silently sent `max-age=0` or no header.
3. **`hstsPreload: true` needs `hstsIncludeSubdomains: true`** and at least one year.
4. **`X-Frame-Options: SAMEORIGIN` by default.** If other origins embed your pages, set `server.security.xFrameOptions: NONE` or `XFramesOptions: prefab.XFramesOptionsNone`, ideally with a CSP `frame-ancestors` list.
5. **`server.security.xFrameOptions` in your YAML now works.** If your config has `xFrameOptions: DENY` (as the old docs showed) it was ignored until now and starts being enforced. The old spelling `xFramesOptions` keeps working with a deprecation warning; rename it. If both keys are present with different values the server panics at startup; delete the old one. An empty `xFrameOptions:` no longer means "no header": use `NONE`. The environment variable is `PF__SERVER__SECURITY__X_FRAME_OPTIONS`.
6. **Idle connections are closed after 120s.** HTTP keep-alive and gRPC clients reconnect on their own; for a client that cannot, send keep-alive pings or raise `server.idleTimeout` (0 disables). Open streams (SSE, gRPC) are not idle and are unaffected.
7. **Do not set `server.readTimeout` / `server.writeTimeout`** if the server has SSE endpoints, gRPC streams, uploads or large downloads: they are cut off when the deadline passes. Both remain 0 by default.
8. **Durations for the timeout keys need a unit** (`10s`). `server.maxHeaderBytes` is a plain number of bytes, at least 4096.
9. **TLS.** Nothing to do unless `server.tls.minVersion` holds something other than `1.2` / `1.3`, which now stops a TLS server at startup.

### New options worth adopting

- `server.tls.minVersion: "1.3"` (or `WithTLSMinVersion`) if every client supports TLS 1.3; only TLS 1.3 connections get the hybrid post-quantum key exchange.
- `server.security.contentSecurityPolicy`, `crossOriginOpenerPolicy`, `crossOriginResourcePolicy`, `permissionsPolicy` (and the matching `SecurityHeaders` fields). Not sent unless set.
- `WithReadHeaderTimeout`, `WithReadTimeout`, `WithWriteTimeout`, `WithIdleTimeout`, `WithMaxHeaderBytes`.

## Testing helpers that changed

| What your tests do | Change |
| --- | --- |
| Start a server without signing keys | Add `prefab.WithEphemeralSigningKeys()` to `prefab.New(...)`, or `prefab.Config.Set("server.ephemeralSigningKeys", true)` in a `TestMain`. Loopback `address` only; tests that configure a public `address` must set real random keys. |
| Start an OAuth server, or call the OAuth plugin's `Init`, with no consent key and no CSRF key | Fails with `prefab: the OAuth consent signing key is not set. ...`. Use the ephemeral opt-in above, or `WithConsentSigningKey` with a random key. |
| Pass a literal key such as `"test-signing-key-32-bytes-long!!!"` to `auth.WithSigningKey` | Rejected as weak. Use a random hex string. |
| Call `auth.IdentityToken`, `auth.ParseIdentityToken` or a login handler on a bare context | Fails with `auth: no signing key in context`. Wrap the context with `auth.WithSigningKeyForTest(ctx)`. Contexts from `auth.WithIdentityForTest` or `auth.WithIdentityExtractorsForTest` need no change. |
| Validate tokens or call `Logout` on a hand-built context | The context needs a blocklist: `auth.WithBlockist(ctx, auth.NewMemoryBlocklist())`. Otherwise `ParseIdentityToken`, `IsBlocked`, `Block` and `Logout` return `auth.ErrNoBlocklist`. Contexts from `auth.WithSigningKeyForTest` / `auth.WithIdentityForTest` already have one. |
| Use `auth.WithIdentityForTest(ctx, id)` | Unchanged when `id` has a `Subject` and a `SessionID`. When either is missing, `IdentityFromContext` returns `id` as given and no `authorization` token is attached, so `AssumeIdentity` and code that reads the token itself find none: give the test identity both fields. |
| Mint a token with `auth.IdentityToken` and compare the parsed identity with the original | Set `SessionID` (it is otherwise generated). Tokens minted on test contexts expire after 24h instead of 30 days. |
| Build a `Cookie: pf-id=...` header | Use `auth.IdentityCookieName(ctx)`; `serverutil.WithCookieMode` sets the cookie mode on a test context. |
| Use `pwdauth.TestHasher` | Use `pwdauthtest.PlaintextHasher{}`. |
| Mock `email.Sender` | Implement `Send(ctx context.Context, msg *email.Message) error`. |
| Build the OAuth plugin and serve its handlers without `prefab.New` | PKCE is enforced; use `WithEnforcePKCE(false)` where a test needs it off. |
| Approve more than 50 OAuth authorizations for one user within 12 minutes against a client that is not `Trusted` | The consent POST gets `429`. Use a `Trusted` client or several users. |
| Call `/oauth/authorize` with a bearer token | Refused with `access_denied`. Send the identity cookie. |
| Call code that uses the OAuth plugin on a bare context | Fails with `auth: no blocklist in context`. Add one with `auth.WithBlockist(ctx, auth.NewMemoryBlocklist())`. |
| Assert on error message strings from the API | Update to the new messages ([Errors](#errors)); assert on `code` / `codeName` where you can. |
| Match the panic text or `codes.Unknown` for a crashed handler | Now `codes.Internal` / "internal server error". |
| Assert `Content-Encoding: gzip`, or `no-store` on every error, for downloads | See [Uploads](#uploads). |
| Time `Server.Shutdown`, or ignore its error | It can take 4s by default and returns plugin errors. |

## Configuration keys and environment variables

Environment variables follow the usual mapping: `PF__` prefix, `__` between segments, underscores become camelCase (`PF__SERVER__IDLE_TIMEOUT` → `server.idleTimeout`). "—" means the key did not exist.

### New keys

| Key | Environment variable | 0.6.2 | 0.7.0 default |
| --- | --- | --- | --- |
| `server.ephemeralSigningKeys` | `PF__SERVER__EPHEMERAL_SIGNING_KEYS` | — (missing keys were generated with a warning) | `false` |
| `server.exposeErrorDetails` | `PF__SERVER__EXPOSE_ERROR_DETAILS` | — (full text always sent) | `false` |
| `server.security.secureCookies` | `PF__SERVER__SECURITY__SECURE_COOKIES` | — (`Secure` only when `address` started with `https`) | unset: decided from `address` and TLS |
| `server.security.contentSecurityPolicy` | `PF__SERVER__SECURITY__CONTENT_SECURITY_POLICY` | — | unset (no header) |
| `server.security.crossOriginOpenerPolicy` | `PF__SERVER__SECURITY__CROSS_ORIGIN_OPENER_POLICY` | — | unset (no header) |
| `server.security.crossOriginResourcePolicy` | `PF__SERVER__SECURITY__CROSS_ORIGIN_RESOURCE_POLICY` | — | unset (no header) |
| `server.security.permissionsPolicy` | `PF__SERVER__SECURITY__PERMISSIONS_POLICY` | — | unset (no header) |
| `server.readHeaderTimeout` | `PF__SERVER__READ_HEADER_TIMEOUT` | — (fixed 10s) | `10s` |
| `server.readTimeout` | `PF__SERVER__READ_TIMEOUT` | — (none) | none |
| `server.writeTimeout` | `PF__SERVER__WRITE_TIMEOUT` | — (none) | none |
| `server.idleTimeout` | `PF__SERVER__IDLE_TIMEOUT` | — (none) | `120s` |
| `server.maxHeaderBytes` | `PF__SERVER__MAX_HEADER_BYTES` | — (Go default, 1 MiB) | `1048576` |
| `server.shutdownGracePeriod` | `PF__SERVER__SHUTDOWN_GRACE_PERIOD` | — (fixed 2s, shared by HTTP and plugins) | `2s`, applied twice |
| `server.tls.minVersion` | `PF__SERVER__TLS__MIN_VERSION` | — (TLS 1.2) | `1.2` |
| `auth.audience` | `PF__AUTH__AUDIENCE` | — | the server `address` |
| `authz.requireAnnotations` | `PF__AUTHZ__REQUIRE_ANNOTATIONS` | — | `false`; unset logs a notice |
| `email.smtp.requireTLS` | `PF__EMAIL__SMTP__REQUIRE_TLS` (sets `email.smtp.requireTls`) | — (opportunistic STARTTLS) | `true` |
| `email.smtp.tlsMode` | `PF__EMAIL__SMTP__TLS_MODE` | — | `auto` (`starttls`, `implicit`) |
| `templates.exposeConfig` | `PF__TEMPLATES__EXPOSE_CONFIG` | — (whole config exposed) | empty: only `name` and `address` |
| `oauth.consentSigningKey` | `PF__OAUTH__CONSENT_SIGNING_KEY` | — (consent was not asked for) | unset: derived from the CSRF signing key; a startup error if that is unset too; when set, at least 32 bytes and not a placeholder |
| `oauth.legacyRawTokenLookup` | `PF__OAUTH__LEGACY_RAW_TOKEN_LOOKUP` | — | `false` |
| `upload.maxFileSize` | `PF__UPLOAD__MAX_FILE_SIZE` | — | `0` (limited by `upload.maxMemory`) |
| `upload.downloadCacheControl` | `PF__UPLOAD__DOWNLOAD_CACHE_CONTROL` | — (no `Cache-Control`) | `private, no-cache` |

### Changed keys

| Key | Environment variable | 0.6.2 | 0.7.0 |
| --- | --- | --- | --- |
| `address` | `PF__ADDRESS` | `http://localhost:8000`; `https` prefix decided `Secure` | same default; must not be empty with the auth plugin; decides cookie mode, OAuth issuer, EHLO name and whether ephemeral keys are allowed |
| `auth.signingKey` | `PF__AUTH__SIGNING_KEY` | generated with a warning when missing or empty | required, at least 32 random bytes; empty is an error |
| `auth.magiclink.signingKey` | `PF__AUTH__MAGICLINK__SIGNING_KEY` | generated with a warning when missing or empty | required, at least 32 random bytes, different from `auth.signingKey` |
| `server.csrfSigningKey` | `PF__SERVER__CSRF_SIGNING_KEY` | generated with a warning when missing | unset: signed CSRF tokens disabled, and an OAuth server needs `oauth.consentSigningKey` instead; weak: panic |
| `auth.expiration` | `PF__AUTH__EXPIRATION` | `24h`; a bare number was nanoseconds | `24h`; under one second is a startup error |
| `server.security.xFrameOptions` | `PF__SERVER__SECURITY__X_FRAME_OPTIONS` | ignored (no header) | `SAMEORIGIN`; `DENY`, `SAMEORIGIN` or `NONE` |
| `server.security.xFramesOptions` | `PF__SERVER__SECURITY__X_FRAMES_OPTIONS` | the only spelling read | deprecated alias of `xFrameOptions` |
| `server.security.hstsExpiration` | `PF__SERVER__SECURITY__HSTS_EXPIRATION` | unset: no header; bare numbers were nanoseconds | unset: `8760h` when prefab terminates TLS, otherwise no header; `0` disables; needs a unit |
| `server.security.hstsPreload` | `PF__SERVER__SECURITY__HSTS_PRELOAD` | invalid combinations failed every request with 500 | needs `hstsIncludeSubdomains` and one year, else startup panic |
| `server.security.corsMaxAge` | `PF__SERVER__SECURITY__CORS_MAX_AGE` | bare numbers were nanoseconds | `0` or a duration with a unit, at least `1s` |
| `server.security.corsOrigins` | `PF__SERVER__SECURITY__CORS_ORIGINS` | `*` with `corsAllowCredentials` failed every request with 500; env value ignored | that combination is a startup panic; env value is a comma-separated list |
| `server.incomingHeaders` | `PF__SERVER__INCOMING_HEADERS` | env value ignored; `Grpc-Metadata-*` always forwarded | env list works; `Grpc-Metadata-<key>` forwarded only when listed; reserved keys rejected |
| `auth.redirectAllowlist` and other `[]string` keys | e.g. `PF__AUTH__REDIRECT_ALLOWLIST` | env value produced an empty list | comma-separated list |
| `email.smtp.username`, `email.smtp.password` | `PF__EMAIL__SMTP__USERNAME`, `PF__EMAIL__SMTP__PASSWORD` | both required | optional, as a pair |
| `email.from` | `PF__EMAIL__FROM` | not validated | must be a valid address |
| `templates.alwaysParse` | `PF__TEMPLATES__ALWAYS_PARSE` | `false` | `false`; `true` logs a warning |
| `oauth.enforcePkce` | `PF__OAUTH__ENFORCE_PKCE` | `yes`, `on`, unreadable values and a missing key disabled enforcement | enforced unless the value says off; unreadable values stop startup |
| `oauth.issuer` | `PF__OAUTH__ISSUER` | unset: built from request headers | unset: `address`; must be an http(s) origin without a path |
| `upload.maxFiles` | `PF__UPLOAD__MAX_FILES` | `10`, counted field names | `10`, counts files; zero or negative is a startup panic |
| `upload.maxMemory` | `PF__UPLOAD__MAX_MEMORY` | `4194304`, parse buffer and body limit | `4194304`, hard cap on the request body; zero or negative is a startup panic |
| `upload.validTypes` | `PF__UPLOAD__VALID_TYPES` | matched exactly as written | entries lower-cased, trimmed, parameters stripped |

## Changed HTTP statuses and error messages

Statuses and messages a client may depend on. gRPC codes map to HTTP as before (`FAILED_PRECONDITION` and `INVALID_ARGUMENT` are 400).

### Gateway, CSRF and errors in general

| Situation | 0.6.2 | 0.7.0 |
| --- | --- | --- |
| Error with no code or a server-fault code | full error text | `internal error`, `service unavailable` or `deadline exceeded` ([Errors](#errors)) |
| Client-facing code set after the message was written | full error text | generic message for the code (`not found`, `invalid argument`, ...) |
| Panic in a handler | `Unknown` (500) with the panic text | `Internal` (500) `internal server error` |
| JSON handler returns `status.Error` or a context error | 500 | the status for the code; never 2xx/3xx; `Content-Type: application/json` |
| `X-CSRF-Protection` with a value other than `1` | accepted | 400 `FAILED_PRECONDITION` `csrf: the x-csrf-protection header must have the value "1"` |
| Form post with no CSRF signing key configured | accepted (random key) | 400 `csrf: missing token in request` or `csrf: signed tokens are disabled` |
| Form `POST` with `X-HTTP-Method-Override` | routed as the overriding method | routed as `POST`; `404`/`405` if there is no `POST` binding |
| `Content-Type: application/grpc-web*` | gRPC error | HTTP mux answer (usually 404) |
| `POST` to a streaming method through the gateway without CSRF proof | accepted | 400 `FailedPrecondition` `csrf: missing token in request` |
| SSE stream rejected or failing before its first event | `500 Failed to start stream: ...`, or `200` and an error comment | HTTP status for the gRPC code (`401`, `403`, ...), short message |
| Annotated streaming method, caller not allowed | stream opened | `Unauthenticated` / `PermissionDenied` |
| Responses under `/api/auth/`, `/api/meta/`, and gateway responses with `Set-Cookie` | handler's `Cache-Control` | `Cache-Control: no-store` |

### Auth

| Situation | 0.6.2 | 0.7.0 |
| --- | --- | --- |
| Correctly signed token that is not acceptable; unknown or expired OAuth bearer token | 400 `INVALID_ARGUMENT` | 401 `UNAUTHENTICATED` |
| Expired identity token | JWT library message | `token has expired` |
| Token that fails parsing / claim validation | library or claim detail | `unauthenticated` / `token is invalid` |
| `/api/auth/logout` without a session | 401 | 302 / success |
| `/api/auth/logout` when revocation fails | success | 503 `Unavailable`; cookie not cleared |
| `AssumeIdentity` with the authz plugin | `FailedPrecondition` always | works; `Internal` "authorization check failed" if the policy or describer is missing; `PermissionDenied` if not allowed |
| `AssumeIdentity` with an OAuth token, API key or custom extractor | as above | `PermissionDenied` `delegation requires a first-party session` |
| Delegation identity validator fails | validator's text | `target identity validation failed` |
| API key function fails | function's text | `apikey: invalid api key` |
| `GET /api/auth/login?provider=magiclink&creds[token]=...` | signed in | 400 `a magic link cannot be redeemed with a GET request` |
| Magic link used a second time | signed in | 400 `this link has already been used, request a new one` |
| POST to `/api/auth/magiclink/confirm` from another site, or without the matching confirmation cookie | n/a | `403`; the link is not used up |
| Bad magic-link token | library message | `magiclink: invalid or expired token` |
| Magic-link request with a non-plain email address | mail attempted | `InvalidArgument` `magiclink: invalid email address` |
| Magic-link request when the SMTP server offers no TLS | mail sent without TLS | `Internal` `magiclink: email sending failed: ...` |
| Google callback without the flow cookie, or a second login in another tab | signed in | 400 `google: invalid oauth state` |
| `GET /api/auth/login?provider=google&creds[idtoken]=...` | signed in | 400 ``google: an `idtoken` must be sent in a POST request`` |
| Google authorization code posted with another `redirect_uri` | accepted | 400 `google: redirect_uri does not match the one the login was started with` |
| Google sign-in cancelled | redirect back to Google | 400 `google: sign in was cancelled or failed` |
| Bad Google ID token | library message | `google: failed to validate id token` |

### Authz

| Situation | 0.6.2 | 0.7.0 |
| --- | --- | --- |
| Resource-annotated method called with an unset id | reached the fetcher | `InvalidArgument` |
| Caller holds a role with `Deny role "*"` | allowed if another policy allowed | `PermissionDenied` "all actions are denied for role ..." |
| Identity with an empty `Subject` relying on ownership or membership roles | could match objects with an empty owner | `PermissionDenied` "no roles assigned" |
| Unannotated method in strict mode | n/a | `PermissionDenied` "Access denied: this method is not available" |
| Denied upload download | authz explanation | fixed sentence |

### OAuth server

| Situation | 0.6.2 | 0.7.0 |
| --- | --- | --- |
| `/oauth/authorize` for a client that is not `Trusted` | `302` with a code | `200` consent page; code after the approving POST |
| `/oauth/authorize` without `redirect_uri` | registered URI used | `400 invalid_request` |
| `/oauth/authorize` errors after client and redirect URI are validated (missing PKCE, bad `response_type`, invalid scope) | `400` JSON (PKCE) | redirect to the client with `error=` and `state` |
| `/oauth/authorize` with no signed-in user | `error=server_error` | `error=access_denied` |
| `/oauth/authorize` with an `Authorization` header or a delegated identity | code issued | `error=access_denied` |
| `/oauth/authorize` with a repeated parameter | first value used | `400 invalid_request` "A request parameter is repeated" |
| `/oauth/authorize` with a method other than GET or POST | handled | `405`, `Allow: GET, POST` |
| More than 50 outstanding consent decisions for one user | n/a | `429`, `Retry-After: 60` |
| Body over 64 KB to `/oauth/token`, `/oauth/authorize`, `/oauth/revoke`, `/oauth/introspect` | read | `413` |
| Scope requested by a client without `Scopes`; refresh of such a client's grant | granted | `400 {"error":"invalid_scope"}` (authorize: `error=invalid_scope`) |
| `scope` with tabs, commas, newlines, wrong case, over 1,000 bytes or 50 scopes | accepted | `invalid_scope` |
| Token request with more than one `scope` parameter | first value used | `invalid_request` |
| Replayed authorization code | `500` | `invalid_grant` |
| `plain` PKCE challenge from a confidential client | accepted | refused |
| Access or refresh token stored by 0.6.x (no migration) | accepted | `401` / `invalid_grant` |
| Access token whose session is blocked | accepted | `auth.ErrRevoked`; refresh `invalid_grant` |
| Blocklist or token store failing | n/a | refresh `503 temporarily_unavailable`; bearer requests `Unavailable` (503) |
| Client whose stored secret starts with `sha256:` | compared as plaintext | `invalid_client` |

### Uploads, email and storage

| Situation | 0.6.2 | 0.7.0 |
| --- | --- | --- |
| More than `upload.maxFiles` files under one field name | accepted | 400 `upload: too many files uploaded, the limit is 10 per request` |
| Upload body over `upload.maxMemory` | 400, multipart parse message | 413 `upload: request body too large, the limit is N bytes per request` |
| Upload that is not `multipart/form-data` | 400 | 415 `upload: request is not multipart/form-data` |
| Download of a non-image file | empty `Content-Type`, displayed inline | `Content-Disposition: attachment`; active types as `application/octet-stream` |
| Download with `Accept-Encoding: gzip` | compressible files gzip-encoded | stored bytes with `Content-Length` |
| Download with a matching `If-None-Match` | 200 | 304 |
| Any download | no `Cache-Control` | `Cache-Control: private, no-cache`, `ETag`, `nosniff`, CSP; errors `no-store` |
| `EmailPlugin.Send` with an invalid message | passed to SMTP | `InvalidArgument` `email: ...` |
| Storage insert of a model that cannot be encoded | `Unknown` | `InvalidArgument` (`storage.ErrInvalidModel`) |
| Storage error reaching a client | driver detail | sentinel message (`record not found`, `invalid model`) |

## Known limitations

These ship with 0.7.0. None needs action to upgrade; check the ones that touch your deployment.

**Auth and sessions**

- The `GET` bindings of login and logout are not CSRF-checked: `GET /api/auth/login` and `GET /api/auth/logout`. `GET /api/auth/logout` is reachable by a cross-site top-level navigation (logout CSRF). If your frontend only uses the `POST` forms, block the `GET` forms at your proxy. See [security.md](security.md).
- Login over `GET` with attacker-supplied credentials remains possible for the password provider. The Google `idtoken` and magic-link token cases are closed.
- No rate limiting. Prefab does not limit the rate of logins, password guesses, magic-link requests (each sends an email), OAuth token requests or uploads. Put a limiter in front of the server or in an interceptor. The only cap of this kind is the per-user bound on OAuth consent decisions.
- With the built-in in-memory blocklist, revocation and magic-link single use are per process and are forgotten at restart.
- Revoking a session does not cascade to delegated tokens. Logging an admin out, or blocking the admin's session, does not revoke the tokens that admin minted with `AssumeIdentity`: each has its own session ID and lives until its own expiry unless it is blocked itself. There is no per-admin cap on delegated tokens.
- A token an application issues for the same session ID after a logout, with an expiry beyond the blocklist entry's, becomes valid when the entry expires.
- `PurgeExpired` on the storage-backed blocklist reads the whole table on each run; deletes are capped per run.
- The weak-key check is a heuristic. It refuses prefab's sample keys, unrendered templates, placeholder words with little else and filler; it is not a strength test. A hand-written passphrase of 32 or more characters passes, and so does any weak key that looks random (the SHA-256 of `password`, a key copied from a tutorial).
- A key passed to `oauth.WithConsentSigningKey` is only checked for being empty, not for length or placeholders. (The `oauth.consentSigningKey` config value and the CSRF key are checked.)
- A deployment that leaves `address` at its `http://localhost:8000` default cannot be told apart from a developer's machine: ephemeral signing keys are allowed there, and cookies are `Secure` only when the proxy sends `X-Forwarded-Proto: https`.
- A secure deployment does not expire a stale legacy `pf-id` cookie; it is ignored and expires on its own.
- Google: any site can navigate a visitor's browser to `/api/auth/login?provider=google`, which cancels a login the visitor had in progress (denial of service only). A cancelled sign-in ends on a plain-text 400 page instead of returning to the application. The PKCE exchange has not been tested against Google itself.

**OAuth server**

- v0.7.0 only: the oauth plugin must be registered after `auth.Plugin()`, or access tokens lose their client ID and scopes while still authenticating as the user. Fixed in later releases; see [Behaviour changes: scopes](#behaviour-changes-scopes).
- Authorization codes are single use across instances only if the `TokenStore` implements `oauth.CodeConsumer`. Consent forms are single use per process.
- Tokens are not revoked when a code is replayed.
- No remembered consent: `Trusted` is the only way to skip the prompt. No `iss` authorization response parameter (RFC 9207). Issuers with a path are not supported.
- An anonymous caller of `/oauth/authorize` can tell a registered client ID from an unregistered one.
- Removing a scope from a client takes effect at the next refresh, not on live access tokens (one hour by default), and a code issued before the change is redeemed with the approved scope for up to ten minutes. Revoke or block the session for an immediate effect.
- The scope limits (1,000 bytes, 50 scopes) are constants. There is no limit on the query string beyond the server's header limit.
- `WithDefinedScopes` does not validate clients held in a `ClientStore`; their undefined scopes are refused at request time.
- The once-per-client warning for scope refusals is per process: later refusals for the same client are logged at info level until restart.
- Grants outlive the session that created them: `Logout` does not end OAuth tokens.

**Errors and streaming**

- On SSE, the message for server-fault codes is always blank, also when the error has a `WithUserPresentableMessage`.
- `server.exposeErrorDetails` does not cover the upload plugin's plain-text responses or prefab's fixed `http.Error` responses.
- Panics in plain HTTP/JSON handlers are left to `net/http`.
- `status.Convert(fmt.Errorf("x: %w", prefabErr))` in your own code still yields the wrapper's full text; use `errors.ClientStatus`.
- authz strict mode does not cover plain HTTP handlers.

**Server**

- No default CSP, COOP, CORP or Permissions-Policy. `Referrer-Policy` is fixed at `strict-origin-when-cross-origin`. TLS curve preferences are not configurable. No BREACH mitigation (gzip token masking).
- An invalid config value for a server timeout key stops the server even when a valid `With...` option would have replaced it.
- `server.tls.minVersion: 1.30` written unquoted in YAML is accepted as `1.3`.
- Plugins are shut down sequentially within one grace period, so a plugin that uses all of it leaves later plugins an expired context. Errors from plugin shutdown are not prefixed with the plugin name.

**Event bus and work queue (in-memory)**

- Delivery is at-most-once, not durable, with no retry; a full backlog drops.
- `Shutdown` called from a handler with an unrelated context (for example `context.Background()`) still blocks.
- A chain of handlers that republishes forever keeps a graceful drain going until the deadline; with a context that has no deadline, `Shutdown` never returns. The server always supplies a deadline.
- A handler taken by a worker at the instant of the shutdown deadline can still start; it sees a cancelled context from its first statement.

**Uploads**

- No option to serve more types inline (for example PDF). Serve those files yourself.
- No per-user or per-folder quota and no limit on concurrent uploads: any caller allowed to upload can store as much as they send, and each request in flight holds up to `upload.maxMemory`. There is no read deadline of the plugin's own either. Use `server.readTimeout`, your reverse proxy, or your own accounting.
- A chunked upload costs about twice its size in memory.
- No rollback after a backend failure part-way through a request.
- A deleted file still revalidates with `304` for browsers that hold a copy.
- The `416` response has no `Cache-Control`. `Vary: Accept-Encoding` is still present on downloads. No `Cross-Origin-Resource-Policy` header is set. The download handler accepts only `GET`, not `HEAD`.
- Type detection is `http.DetectContentType` on the first 512 bytes: a classifier, not a validator.
- Stored names are the unsalted SHA-256 of the content.

**Email**

- No SMTPUTF8 or internationalised domain names with the built-in sender; no option to skip certificate verification; the `email.Message` type lacks the gomail features listed under [Email](#email).

**Templates**

- The load-time check for unexposed config keys is best effort: computed keys and references through variables, `with`, `range` or `template` are not seen and render empty silently.

**Storage**

- Errors from queries made after construction are not sealed: they can name the user, database and table (never the connection string).
- Filters use the Go field name, not the `json` tag, so filtering on a field with a renaming tag never matches; a filter with a non-zero unexported field panics.
- Two registered model names differing only in case map to the same table.
- PostgreSQL index and trigger names can exceed 63 bytes when the table name is near the limit; PostgreSQL truncates them.
- No encryption at rest for SQLite files.
