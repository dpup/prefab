# Upgrading from 0.7.0 to 0.8.0

v0.8.0 fixes a security bug in the OAuth plugin that shipped in 0.7.0, makes TLS 1.3 the default minimum, and adds signing key rotation. It is a much smaller upgrade than 0.7.0: a working 0.7.0 configuration starts unchanged unless one of the steps below applies, and tokens, cookies, magic links and consent forms issued by 0.7.0 keep working.

The full list of changes is in [CHANGELOG.md](../CHANGELOG.md).

## Contents

- [Before you deploy](#before-you-deploy)
- [OAuth: scopes and registration order](#oauth-scopes-and-registration-order)
- [TLS](#tls)
- [Signing keys](#signing-keys)
- [Request-config injectors](#request-config-injectors)
- [Configuration keys and environment variables](#configuration-keys-and-environment-variables)
- [Rolling back to 0.7.0](#rolling-back-to-070)

## Before you deploy

Each step says how to tell whether it applies to you and what happens if you skip it.

### 1. If prefab terminates TLS, check that every client supports TLS 1.3

Applies when TLS is enabled in prefab (`server.tls.certFile` / `keyFile`, or `prefab.WithTLS`). It does not apply to a server without TLS, including one behind a proxy or load balancer that terminates TLS and forwards plain HTTP. If a proxy re-encrypts to prefab, the client that matters is the proxy's backend connection.

TLS 1.3 is now the default minimum. A client that can only speak TLS 1.2 cannot connect at all: it reports a handshake failure (`tls: protocol version not supported` in Go, `tlsv1 alert protocol version` in OpenSSL and curl), and nothing appears in the request log because no request is made.

If you are not sure about your clients, do not find out by upgrading. Use this sequence:

1. Upgrade with the old behaviour set explicitly. Keep the quotes: an unquoted `1.20` is read as the number 1.2.

   ```yaml
   server:
     tls:
       minVersion: "1.2"
   ```

   The equivalents are `prefab.WithTLSMinVersion(tls.VersionTLS12)` and `PF__SERVER__TLS__MIN_VERSION=1.2`. The server logs a warning at startup while this is set.
2. Watch the gRPC request log for `tls.version` = `1.2` for long enough to cover infrequent clients such as batch jobs and health checkers. The field shows that TLS 1.2 is in use and for which methods, not who the client is.
3. When none remain, remove the setting.

### 2. If you use the OAuth plugin, review code that branches on `IsOAuthRequest`

Applies to applications that registered the OAuth plugin before `auth.Plugin()` on 0.7.0. See [OAuth: scopes and registration order](#oauth-scopes-and-registration-order) for what was exposed and what to check after upgrading. Applications that registered `auth.Plugin()` first were not affected.

### 3. Remove `oauth.consentSigningKey` from `templates.exposeConfig`

Applies only if `templates.exposeConfig` or `templates.WithExposedConfig` lists `oauth.consentSigningKey`. The key is now treated as a secret like the other signing keys, and listing it stops the server at startup. A prefix entry such as `oauth` still works and skips the key.

### 4. Remove a reserved header from your allow-list

Applies only if `server.incomingHeaders` or `prefab.WithIncomingHeaders` lists `Grpc-Metadata-Prefab-Gateway-Tls`. That name is now reserved and listing it stops the server at startup. Nothing in prefab used it before.

### 5. Upgrade every instance before configuring a key list

Do not set any of the new plural keys (`auth.signingKeys` and the others) until every instance runs 0.8.0, and read [Rolling back to 0.7.0](#rolling-back-to-070) before you do. 0.7.0 ignores the plural keys.

## OAuth: scopes and registration order

### The bug in 0.7.0

On 0.7.0, if the OAuth plugin was passed to `prefab.WithPlugin` before `auth.Plugin()`, every OAuth access token authenticated as its user but the request carried no client ID and no scopes: `oauth.IsOAuthRequest(ctx)` was false and `oauth.OAuthScopesFromContext(ctx)` was empty. The order shown in the plugin's README (auth first) was not affected, and neither was 0.6.2.

What that meant depends on how your handlers check scopes:

- **Exposed:** a check that only runs for OAuth requests, such as `if oauth.IsOAuthRequest(ctx) { require a scope }`, was skipped, so a scope-limited token had its user's full access. The same applies to endpoints that refuse OAuth clients with `if oauth.IsOAuthRequest(ctx) { deny }`, and to code that reads an empty scope list as unrestricted.
- **Failed closed:** unconditional checks (`oauth.RequireScope`, `oauth.RequireOAuth`, a bare `oauth.HasScope` that denies when false) rejected every OAuth request.

If your application was in the affected order, review what scope-limited tokens could reach while it ran 0.7.0. See the security advisory linked from the release notes.

### Behaviour changes

- **Registration order no longer matters.** The OAuth plugin's per-request setup always runs after the auth plugin's. After upgrading an affected application, handlers behind `IsOAuthRequest` start enforcing scopes for OAuth clients, and handlers using `RequireScope` or `RequireOAuth` stop rejecting every OAuth request.
- **A token the OAuth plugin could not accept when the request started does not authenticate that request later.** If the token store or blocklist returns an error at that moment, or the request is already cancelled and the store or blocklist honours the context, `auth.IdentityFromContext` returns that error on every call for the rest of the request, even if the store recovers meanwhile. On 0.7.0 a later call could succeed, leaving the request authenticated without its scopes.
- A revoked token can be reported with a different error when the blocklist or token store fails as the request starts: the request gets that failure on every identity call, where 0.7.0 returned the revocation error on the next call. The token is refused either way.
- An access token whose stored record has no client ID is refused as invalid. The plugin never stores such a record; this only affects a custom `TokenStore` that returns one.
- A bearer token shaped like a JWT is never treated as an OAuth access token.

Everything else is as in 0.7.0: the client ID and scopes are attached when the request starts and stay for its duration, and `auth.IdentityFromContext` checks expiry and revocation on every call, including on long-running streams.

## TLS

### Behaviour changes

- **TLS 1.3 is the default minimum** for TLS that prefab terminates. `server.tls.minVersion: "1.2"` or `prefab.WithTLSMinVersion(tls.VersionTLS12)` keeps the old behaviour. A `minVersion: "1.3"` you had set is now redundant.
- `prefab.WithTLSMinVersion(0)` and an empty `server.tls.minVersion` now mean TLS 1.3, not 1.2.
- The Gateway's loopback connection to the gRPC server always requires TLS 1.3, whatever minimum is configured for clients.
- The header and gRPC metadata key `prefab-gateway-tls` is reserved. It is removed from incoming requests before handlers see it, and a direct gRPC call that sends it gets no TLS values reported.
- Requiring TLS 1.3 does not guarantee a hybrid post-quantum key exchange: a TLS 1.3 client that offers no hybrid group still connects with a classical one.

### New options worth adopting

- The gRPC request log carries `tls.version` and `tls.group` for servers that terminate TLS, for unary and streaming calls, direct or through the Gateway or SSE. Log pipelines with a strict schema will see two new string fields.
- `prefab.TLSInfoFromContext(ctx)` returns the same values to handlers as a `prefab.TLSInfo`, with `VersionName()`, `GroupName()` and `HybridPostQuantum()`.
- Behind a proxy that re-encrypts to prefab, these values describe the proxy's connection, not the end client's. Behind a proxy that forwards plain HTTP, nothing is reported.

See "TLS Configuration" and the cryptography roadmap in [security.md](security.md).

## Signing keys

### Behaviour changes

- A YAML list or map under a singular signing key (`auth.signingKey`, `auth.magiclink.signingKey`, `server.csrfSigningKey`, `oauth.consentSigningKey`) is a startup error that names the plural key. 0.7.0 started with such a value and used its text form (`[a b]`) as the key.
- A single key that looks like a comma-separated list of keys, for example `PF__AUTH__SIGNING_KEY="new,old"`, is still one key, as in 0.7.0, but now logs a startup warning naming the plural variable.
- `prefab.SendCSRFToken` and `/api/meta/config` keep the browser's CSRF cookie while the key they were given, or any of the server's CSRF keys, verifies it, and issue a new one otherwise. 0.7.0 sent any cookie value back unchanged.
- Identity and magic-link tokens carry a `kid` header. 0.7.0 accepts these tokens with the same key, and 0.8.0 accepts tokens without one, so instances can be upgraded one at a time.
- `AuthPlugin.UsesSigningKey` reports true for any key in the list, not only the first.

### New options worth adopting

- **Key rotation.** Each signing key has a list form: `auth.signingKeys`, `auth.magiclink.signingKeys`, `server.csrfSigningKeys` and `oauth.consentSigningKeys` (comma-separated in the matching `PF__..._SIGNING_KEYS` variable), with the options `auth.WithSigningKeys`, `magiclink.WithSigningKeys`, `prefab.WithCSRFSigningKeys` and the OAuth builder's `WithConsentSigningKeys`. The first key signs and every key verifies, up to 8 keys. Setting both the singular and the plural form of a key is a startup error.
- Follow "Rotating a signing key" in [security.md](security.md) for the procedure and how long to keep the old key. Removing an old CSRF key costs each browser still holding one of its tokens a single failed form post.
- Handlers that set the CSRF cookie themselves should call `prefab.SendCSRFTokenWithKeys(ctx, prefab.CSRFSigningKeysFromContext(ctx))`.
- `auth.TokenSigner` and `auth.WithTokenSigner` put identity-token signing behind an interface, with HS256 as the default. Prefab still validates every claim after the signer returns.

## Request-config injectors

Injectors added with `prefab.WithRequestConfig` by a plugin now run after the injectors of every plugin it depends on (`Deps()`, and registered `OptDeps()`), whatever order the plugins were registered in. On 0.7.0 they ran strictly in registration order. If you register plugins in dependency order, nothing changes.

If a plugin is registered before one of its dependencies, the dependency's injectors move ahead of it and of everything registered between the two. For an injector your application adds directly between them:

- it now runs after the dependency's injectors, so it sees their context values where before it did not;
- the dependency's injectors no longer see what it put in the context;
- for a context value both write, its value now wins where the dependency's did.

Also:

- Application injectors are not reordered. One that reads a plugin's context must still be added after that plugin.
- A plugin with an empty `Name()` is treated as the application: its injectors are not ordered by its dependencies.
- `Deps()` and `OptDeps()` are now first called at `prefab.New`, not at `Start`. An implementation that depends on state set in `Init` needs to change.

See "Registration order" in [plugins.md](plugins.md).

## Configuration keys and environment variables

| Key | Environment variable | Change |
| --- | --- | --- |
| `server.tls.minVersion` | `PF__SERVER__TLS__MIN_VERSION` | Default is now `"1.3"` (was `"1.2"`) |
| `auth.signingKeys` | `PF__AUTH__SIGNING_KEYS` | New: list form of `auth.signingKey` |
| `auth.magiclink.signingKeys` | `PF__AUTH__MAGICLINK__SIGNING_KEYS` | New: list form of `auth.magiclink.signingKey` |
| `server.csrfSigningKeys` | `PF__SERVER__CSRF_SIGNING_KEYS` | New: list form of `server.csrfSigningKey` |
| `oauth.consentSigningKeys` | `PF__OAUTH__CONSENT_SIGNING_KEYS` | New: list form of `oauth.consentSigningKey` |
| `oauth.consentSigningKey` | `PF__OAUTH__CONSENT_SIGNING_KEY` | Now a secret: cannot be listed in `templates.exposeConfig` |

## Rolling back to 0.7.0

Tokens, cookies, magic links and consent forms interoperate in both directions when both versions hold the same single key, so a rollback is safe as long as no key list is configured.

If a plural key is set, move the signing key back to the singular key before rolling back. 0.7.0 ignores the plural keys:

| Only the plural key is set | What 0.7.0 does |
| --- | --- |
| `auth.signingKeys` | Refuses to start: the identity token signing key is not set |
| `auth.magiclink.signingKeys` | Refuses to start: the magic-link signing key is not set |
| `server.csrfSigningKeys` | Starts with signed CSRF tokens disabled, and logs that |
| `oauth.consentSigningKeys`, no CSRF key | Refuses to start: the OAuth consent signing key is not set |
| `oauth.consentSigningKeys`, with `server.csrfSigningKey` | Starts and serves consent pages, falling back to the CSRF key |

If you kept TLS 1.2 clients working with `server.tls.minVersion: "1.2"`, 0.7.0 reads the same setting.
