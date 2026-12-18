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

The OAuth plugin requires the auth plugin to authenticate users during the authorization flow. Run the full working demo at [examples/oauthserver](../../examples/oauthserver) to see every flow end-to-end, including the built-in consent page.

The snippet above is the bare minimum for local development. See the [Integration Checklist](#integration-checklist) below for what to configure before taking this to production.

## Integration Checklist

Before going to production, make sure you've done the following:

- [ ] **Set `oauth.issuer`** to your public HTTPS origin (e.g., `https://api.example.com`): scheme, host and optional port, no path. It falls back to the server's `address`, never to request headers, and startup fails if neither is such a URL (see [Issuer](#issuer)).
- [ ] **Register every redirect URI exactly** — no wildcards, and clients must send `redirect_uri` on every authorization request. URIs that are relative, contain spaces or control characters, carry a fragment, or use the `javascript:`, `data:`, `vbscript:` or `file:` scheme are rejected at registration (`WithClient` will panic).
- [ ] **Keep `oauth.enforcePkce` enabled** (the default). It requires public clients to use `S256` PKCE and rejects the `plain` method (which provides no protection). Only disable it if you have a specific reason and understand the authorization-code interception risk. The value may be `true`/`false`, `1`/`0`, `t`/`f`, `yes`/`no` or `on`/`off` (any case); only one that says off turns it off. Anything else, including an empty value, stops the server at startup.
- [ ] **List each client's `Scopes`.** A client is granted only the scopes it lists, and a client with no `Scopes` is granted none (see [Scopes](#scopes)). Avoid `AllowAnyScope`. Consider `WithDefinedScopes` so a misspelt scope fails at startup.
- [ ] **Use a persistent `TokenStore`** (see [Storage](#storage)). The default in-memory store loses all tokens on restart and doesn't scale past a single instance.
- [ ] **Mark only your own clients `Trusted`.** Every other client gets a consent prompt on each authorization request (see [Consent](#consent)). Never set `Trusted` from user input or for a client a third party registered.
- [ ] **Set the consent signing key, the same on every instance**: `server.csrfSigningKey` / `prefab.WithCSRFSigningKey`, or a dedicated `oauth.consentSigningKey` / `WithConsentSigningKey`. The server does not start without one of them, even if no client is ever asked for consent (see [Consent](#consent)). Instances with different keys reject each other's approvals.
- [ ] **Several instances on one token store?** Implement `oauth.CodeConsumer` on the store so an authorization code is single use across instances, and return `oauth.ErrInvalidGrant` for missing records (see [Persistent Storage](#persistent-storage)).
- [ ] **Store client secrets hashed.** Generate secrets with `oauth.GenerateClientSecret()` and persist only the stored form it returns (see [Client secrets](#client-secrets)). Confidential clients must have a non-empty secret — `WithClient` panics if `Public: false` and `Secret` is empty.
- [ ] **Require `state` on all authorization requests** from your clients as a CSRF defense (OAuth 2.0 §10.12).

## OAuth Flows

### Authorization Code Flow

Standard OAuth2 flow for web and mobile applications. Users authorize access, receive an authorization code, then exchange it for an access token.

1. Redirect user to `/oauth/authorize`:
   ```
   /oauth/authorize?client_id=my-app&response_type=code&redirect_uri=https://myapp.com/callback&scope=read&state=random
   ```

2. User authenticates. Unless the client is [trusted](#consent), the server shows a consent page and the user approves or denies the request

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

The refreshed token's scope is capped at the original grant's scope — clients cannot escalate scope via refresh. Omitting `scope` retains the grant's scope; passing a subset is allowed, and the grant keeps that narrower scope from then on. A scope the client may no longer be granted is dropped from the grant at the next refresh: see [Scopes](#scopes) for what happens when a client's `Scopes` are reduced.

Refresh tokens rotate on use (the old refresh token is invalidated and a new one is issued). A `refresh_token` in the response replaces any previous one; revoking either the access or refresh token invalidates both.

## Configuration

### Builder Options

```go
oauth.NewBuilder().
    WithClient(client).                             // Add OAuth client
    WithAccessTokenExpiry(time.Hour).               // Default: 1 hour
    WithRefreshTokenExpiry(7 * 24 * time.Hour).     // Default: 14 days
    WithAuthCodeExpiry(10 * time.Minute).           // Default: 10 minutes
    WithIssuer("https://api.example.com").          // Public base URL; see "Issuer"
    WithEnforcePKCE(true).                          // Require PKCE for public clients
    WithDefinedScopes("read", "write").             // Optional: the only scopes the server issues
    WithClientStore(customStore).                   // Custom client storage
    WithTokenStore(customStore).                    // Custom token storage
    WithLegacyRawTokenLookup(false).                // Migration aid, see "Tokens at rest"
    WithUserAuthorizationHandler(resolveUser).      // How the signed-in user is resolved
    WithConsentPage(renderConsent).                 // Your own consent page
    WithConsentSigningKey(key).                     // Key shared by all instances
    Build()
```

### Config Keys

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `oauth.enforcePkce` | bool | `true` | Require PKCE (`S256`) for public clients. Accepts `true`/`false`, `1`/`0`, `t`/`f`, `yes`/`no`, `on`/`off` in any case. A missing key enforces; any other value is a startup error naming the key (only a logged warning when `WithEnforcePKCE` is used, which always wins) |
| `oauth.issuer` | string | `address` config | Public origin of the OAuth server: the issuer and the prefix of every metadata endpoint URL. Must be `http(s)://host[:port]` with no path |
| `oauth.consentSigningKey` | string | derived from the server's CSRF signing key | Key that authenticates consent forms, at least 32 random bytes. Share it between instances. Required when the server has no CSRF signing key: with neither, startup fails. See [Consent](#consent) |
| `oauth.legacyRawTokenLookup` | bool | `false` | Migration aid: also look up codes and tokens by raw value, for token stores written before v0.7.0. See [Tokens at rest](#tokens-at-rest) |

## Client Types

`WithClient` validates each registered client and **panics at startup** if the configuration is invalid. This surfaces bootstrap mistakes immediately rather than at the first request. The validation rules are:

- `ID` must be non-empty.
- Confidential clients (`Public: false`) must have a non-empty `Secret`.
- Public clients (`Public: true`) must not have a `Secret`.
- `Trusted` defaults to `false`, which means the user is asked for consent. See [Consent](#consent).
- Each `Scopes` entry must be one scope name: printable ASCII with no space, `"` or `\`. `Scopes: []string{"read write"}` is rejected; write `[]string{"read", "write"}`. A client must not set both `Scopes` and `AllowAnyScope`. With `WithDefinedScopes`, `Build` panics if a client lists a scope outside the defined set. See [Scopes](#scopes).
- Each `RedirectURIs` entry must be an absolute URI with a scheme. It must not contain spaces or control characters, must not have a fragment (`#`), must not use the `javascript:`, `data:`, `vbscript:` or `file:` scheme, and must not already carry one of the query parameters the authorization response sets (`code`, `state`, `error`, `error_description`, `error_uri`, `iss`). Custom application schemes (`myapp://callback`, `com.example.app:/oauth`) and `http://` URIs, including loopback addresses for native apps, are accepted. `Client.Validate` enforces this; `WithClient` panics on a violation, and a URI that would fail it is not redirected to even if a `ClientStore` returns it.
- The authorization response is appended to the registered URI as text: an existing query is kept byte for byte, in order, and `code`/`state` (or `error`/…) are added after it.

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
    Scopes:       []string{"read"},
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

## Scopes

A client is granted a scope only if the scope is in its `Scopes` list. The rule is the same for every grant type, and a request either succeeds with exactly the scope it asked for or fails with `invalid_scope`; nothing is dropped or added silently.

| Client registration | `scope` requested | Result |
|---|---|---|
| `Scopes: []string{"read", "write"}` | `read` | token with `read` |
| | `read admin` | `invalid_scope` (not a token with `read`) |
| | none | token with no scopes |
| no `Scopes` | any | `invalid_scope` |
| | none | token with no scopes |
| `AllowAnyScope: true` | any well-formed scope | token with that scope |

**An empty `Scopes` list means "no scopes", not "any scope".** (Before v0.7.0 it meant any scope.) A token with no scopes still authenticates its client or user; it fails every `RequireScope`, `RequireAnyScope` and `HasScope` check.

`AllowAnyScope` is the explicit opt-in to the old behaviour:

```go
oauth.Client{
    ID:            "internal-tooling",
    Secret:        stored,
    AllowAnyScope: true, // may be granted any scope it asks for
}
```

Such a client can obtain every scope your application checks, including scopes you add later, so prefer listing `Scopes`. When upgrading from 0.6.x, give every client that has no `Scopes` either its list or `AllowAnyScope` **before** deploying: until it has one, refreshes of its existing grants that carry scopes are refused with `invalid_scope`, and many client libraries discard a refresh token on any 400. The plugin logs a warning at startup for each `WithClient` client that sets it. The zero value is the safe one: a `ClientStore` that does not persist the field returns clients limited to their `Scopes`. Never set it from user input. Setting both `Scopes` and `AllowAnyScope` is rejected by `Client.Validate`; if a `ClientStore` returns both, `Scopes` wins.

### Scope syntax

The `scope` parameter follows RFC 6749 §3.3:

- Scopes are separated by the space character only. Leading, trailing and repeated spaces are ignored, and a scope named twice is granted once. The token response, introspection and the stored grant all carry the normalised form (`"read  read write"` becomes `"read write"`).
- A scope name is printable ASCII without space, `"` or `\`. A request containing anything else (a tab, a newline, a non-breaking space, any non-ASCII character) fails with `invalid_scope`; those characters are never treated as separators.
- A comma is an ordinary character: `read,write` is one scope with that name, so it fails unless the client lists exactly that.
- Scopes are case-sensitive and matched exactly. `Read` is not `read`, and there are no wildcards or prefixes: `*` and `read:all` are just names.
- A token request with more than one `scope` parameter is refused with `invalid_request`.
- The `scope` parameter may be at most 1,000 bytes long (`oauth.MaxScopeLength`) and name at most 50 distinct scopes (`oauth.MaxScopeItems`). Beyond either the request fails with `invalid_scope`. The length is checked before the value is parsed and before the client or user is known, and it applies to every client, `AllowAnyScope` included. The limits are fixed; a client's `Scopes` list may be longer than 50, but one request cannot name more than 50 of them.
- Request bodies sent to `/oauth/token`, `/oauth/authorize`, `/oauth/revoke` and `/oauth/introspect` are limited to 64 KB; a larger one gets `413` with `invalid_request`.
- These rules are for requests. The scope of a grant that is already stored is read leniently when it is refreshed (any whitespace separates, and an item that is not a valid scope name is dropped), so grants written by 0.6.x, which stored the parameter as it arrived, can still be refreshed. The refreshed grant is stored in the normal form.

### Defining the server's scopes

By default the plugin has no list of valid scopes; each client's `Scopes` is the only limit. `WithDefinedScopes` declares the full set:

```go
oauth.NewBuilder().
    WithDefinedScopes("read", "write", "admin").
    WithClient(oauth.Client{ID: "app", Secret: stored, Scopes: []string{"read", "amdin"}}). // Build panics: "amdin" is not defined
    Build()
```

- A scope outside the set is never granted, to any client. For an `AllowAnyScope` client, "any" then means any defined scope.
- `Build` panics if a `WithClient` client lists an undefined scope, which catches a misspelt scope at startup. Clients in a `ClientStore` are not checked when they are registered; their undefined scopes are refused when requested.
- The set is advertised as `scopes_supported` in the server metadata.

### Each grant type

- **Authorization code.** The scope is validated before the user is asked. The consent page lists exactly the scopes that will be granted, the approval is bound to that scope, and the scope is validated again when the form is submitted. The token issued for the code carries that scope.
- **Client credentials.** The requested scope is validated against the client's `Scopes`.
- **Refresh.** What a refresh can carry is the grant's scope cut down to what the client may be granted *now*. The new access and refresh token get exactly that, or the requested scope when the request names one. So if you remove a scope from a client (or from `WithDefinedScopes`), the client's next refresh succeeds without it: the grant is downscoped, not refused, and the response's `scope` says what is left. The downscoped scope is what the new grant stores, so giving the scope back to the client later does **not** return it to existing grants; the user has to authorize again. A refresh is refused with `invalid_scope` only when the request names a scope outside that intersection (a scope the grant never had, or one the client has lost), when the requested scope is malformed or over the limits, or when the grant had scopes and none of them can be granted any more; a token with no scope is never issued in place of one that had some. In particular, a client registered with no `Scopes` and without `AllowAnyScope` cannot refresh a grant that has scopes. A refused refresh leaves the grant as it was. Each refusal and each downscoping is logged with `client_id` and the reason: as a warning the first time it happens for a client in a process, at info level after that. Access tokens already issued keep their scopes until they expire (one hour by default): to cut a scope off immediately, revoke the tokens or block their sessions (see [Token Management](#token-management)). An authorization code issued before the change (valid for ten minutes) is redeemed with the scope the user approved.

## Consent

Being signed in is not the same as agreeing. Any website can send a signed-in user's browser to `/oauth/authorize`, so the endpoint never issues a code just because a session exists. Unless the client is marked `Trusted`, the user must approve the request on a consent page first.

1. `GET /oauth/authorize?...` for an untrusted client returns the consent page. No code is issued.
2. The page shows the client's name and ID, the requested scopes, the signed-in user and the redirect URI, with **Approve** and **Deny** buttons.
3. The form POSTs back to `/oauth/authorize`. On approve the code is issued and the browser is redirected to the client; on deny the client receives `error=access_denied`.

Consent is **not remembered**. Every authorization request for an untrusted client is confirmed again.

### What protects the approval

- The decision is only accepted from the body of a `POST`. A `GET`, or a decision in the query string, shows the page again.
- The form carries a token and the browser holds a matching `HttpOnly`, `SameSite=Lax` cookie (`pf-oauth-consent`, scoped to `/oauth/authorize`), built on prefab's signed CSRF tokens. Another site can neither read the token nor set the cookie.
- The token is an HMAC over the cookie value, the signed-in user, and the request's `client_id`, `redirect_uri`, `response_type`, `scope`, `state`, `code_challenge` and `code_challenge_method`. Changing any of them, or submitting the form as a different user or from a different browser, invalidates it, so an approval cannot be replayed for a different request.
- A form is valid for 10 minutes and for one decision. Each rendered form has its own random identifier; once a decision made with it is accepted, approve or deny, the same form is refused, even when it is resubmitted with the original cookie. The server process remembers used forms until they would have expired, at most 50 per user: a user with 50 accepted decisions in the last 12 minutes gets `429 Too Many Requests` with `Retry-After` for further decisions until earlier ones age out (the refused form can be resubmitted), a warning naming the user is logged, and no other user is affected. This memory is **per process**: an instance that did not see the first submission would accept a replay of it. Only someone who already holds the user's consent cookie and the submitted form can attempt that, within the form's 10 minutes.
- Anything that fails these checks shows the consent page again. It is never treated as approval.
- The page is served with `Cache-Control: no-store`, `X-Frame-Options: DENY` and a Content-Security-Policy with `frame-ancestors 'none'` and `default-src 'none'`, contains no script, and escapes every value it displays.

The signing key comes from the first of: `WithConsentSigningKey`; the `oauth.consentSigningKey` config key; the server's CSRF signing key, whether that was set with `prefab.WithCSRFSigningKey` or `server.csrfSigningKey`. The consent key is always derived from the chosen key, so consent forms and CSRF tokens are not interchangeable. A key that is supplied but empty fails startup, and so does an `oauth.consentSigningKey` that is shorter than 32 bytes or plainly a placeholder (see [Signing keys](../../docs/security.md#signing-keys)).

To replace the key without rejecting the consent pages that are open in browsers, give a list, of which the first key signs and all verify: `WithConsentSigningKeys(newKey, oldKey)`, or the `oauth.consentSigningKeys` config key (`PF__OAUTH__CONSENT_SIGNING_KEYS="<new>,<old>"` from the environment). `oauth.consentSigningKey` itself is always a single key, and only one of the two may be set. When the consent key is derived from the server's CSRF key and that is a list (`prefab.WithCSRFSigningKeys`), a consent key is derived from each. Add the new key second and deploy everywhere, then move it first, then remove the old key ten minutes or more later; see [Rotating a signing key](../../docs/security.md#rotating-a-signing-key). Every key in a list is validated, including through the option.

**One of the three is required.** Since v0.7.0 a server with the OAuth plugin and none of them does not start: `Server.Start()` returns an error that names all three. There is no generated fallback key. The rule does not depend on your clients: it applies equally to a server that only issues client-credentials tokens, or whose clients are all `Trusted`, and so never shows a consent page. Whether a page will be shown depends on each client, and clients can be added to a `ClientStore` at runtime, so the plugin cannot tell at startup; requiring the key always means `/oauth/authorize` is never left to sign a form with a key the other instances do not have. A server that already sets `server.csrfSigningKey` needs nothing more. Otherwise:

```bash
export PF__OAUTH__CONSENT_SIGNING_KEY="$(openssl rand -hex 32)"   # generate once, store it, share it between instances
```

For local development and tests only, `prefab.WithEphemeralSigningKeys()` (or `server.ephemeralSigningKeys: true`) lets the server start without a key: the CSRF key is then random for each process, the consent key is derived from it, a warning is logged, and approvals do not survive a restart or cross instances. The opt-in is refused unless `address` is a loopback address.

### Who can use the authorization endpoint

`/oauth/authorize` is for a person in a browser. It refuses, with `error=access_denied`, any request that:

- carries an `Authorization` header, of any scheme and whether or not it is valid. That covers OAuth access tokens, prefab identity tokens sent as a bearer, and API keys. (`Grpc-Metadata-*` request headers are dropped by the server and are not a credential at all);
- is authenticated by an OAuth access token by any other route;
- resolves to a delegated identity (an administrator acting as the user).

This applies to the initial `GET` and to the consent `POST`, to `Trusted` clients as well, and before `WithUserAuthorizationHandler` runs. Without it, a client holding any access token for a user could run the authorization flow as that user: approve wider scopes for itself, or obtain first-party tokens through a `Trusted` client. What counts as a session is the identity cookie, plus any identity extractor you registered that does not read the `Authorization` header. If you have such an extractor and it accepts a credential that software can hold (an API key in a custom header, for example), reject it in your own `WithUserAuthorizationHandler`.

What this does and does not establish. The rule keeps a credential that arrives in the `Authorization` header out of the authorization flow; it does not, and cannot, tell a browser from a program. The identity cookie is itself a bearer credential: whatever holds a valid one is the user as far as the server can tell. So the same prefab identity token that is refused in the `Authorization` header is accepted when it is sent as the identity cookie, and a script that holds a user's session cookie (or an identity token obtained with `issue_token`, placed in a `Cookie` header) can load the consent page, submit it and obtain grants, exactly as that user's browser can. An OAuth access token placed in the cookie is not accepted: it is not an identity token.

Those grants are independent of the session they were made in. Signing out, or blocking that session, does not end them: the access and refresh tokens keep working until they expire or the grant is revoked. To revoke, the client calls `/oauth/revoke`; server side, delete the grant's records from your `TokenStore` (for a user, every record with that `UserID`) or block the access token's session with `auth.Block(ctx, oauth.SessionIDForTokenDigest(info.Access), expiresAt)`. See [Ending a token or a grant](#ending-a-token-or-a-grant). If a session may have been stolen, ending the session is not enough: remove that user's grants as well.

### Trusted (first-party) clients

```go
oauth.Client{
    ID:           "our-web-app",
    Secret:       stored,
    RedirectURIs: []string{"https://app.example.com/callback"},
    Trusted:      true, // operated by us: signing in is enough
}
```

A trusted client receives a code as soon as the user is signed in, with no prompt. That is appropriate only for applications operated by the same party as the server, because for such a client any site can trigger a code to be delivered to the client's registered redirect URI. `Trusted` is `false` unless you set it, including for clients loaded from a `ClientStore` that does not persist the field, so the default is always to ask. Do not expose it in any client-registration API.

### Your own consent page

```go
oauth.NewBuilder().
    WithConsentPage(func(w http.ResponseWriter, r *http.Request, c oauth.ConsentRequest) {
        // c.Client, c.UserID, c.Scopes, c.RedirectURI describe the request.
        // Render a form that POSTs to c.FormAction with every c.FormFields
        // entry as a hidden field, and a submit control named
        // oauth.ConsentDecisionField with value oauth.ConsentApprove or
        // oauth.ConsentDeny.
        consentTemplate.Execute(w, c) // html/template: escape everything
    }).
    Build()
```

The plugin still decides when consent is needed and still verifies the submission; the renderer only draws the page. The anti-framing and `no-store` headers and the cookie are set before the renderer runs. If you replace the Content-Security-Policy, keep `frame-ancestors 'none'`, and do not add a `form-action` directive that excludes your clients' redirect URIs (some browsers apply it to the redirect that follows the form submission). The decision must come from the user pressing a button: do not submit the form from script. The client's name is chosen by whoever registered the client, so show its ID and redirect URI as well.

### Resolving the user

`WithUserAuthorizationHandler` controls how `/oauth/authorize` finds the signed-in user. The default reads `auth.IdentityFromContext`; an unauthenticated request is answered with `error=access_denied` at the client's redirect URI. To send unauthenticated users to a login page instead:

```go
oauth.NewBuilder().
    WithUserAuthorizationHandler(func(w http.ResponseWriter, r *http.Request) (string, error) {
        identity, err := auth.IdentityFromContext(r.Context())
        if err != nil {
            http.Redirect(w, r, "/login?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusFound)
            return "", nil // response written; no code is issued
        }
        return identity.Subject, nil
    }).
    Build()
```

The handler runs on every request that reaches that step: the `GET` that starts an authorization and the `POST` of the consent form. It runs only after the client and redirect URI have been validated, the rest of the request has been checked, and requests carrying an `Authorization` header or a delegated identity have been refused. It identifies the user; it does not grant consent. Returning a subject for an untrusted client leads to the consent page, not to a code. Identify the user from a browser session only.

### Authorization request rules

- `client_id` must name a registered client and `redirect_uri` must be present and equal, character for character, to one of its registered URIs. There is no prefix, wildcard or normalised matching. If either check fails the response is a `400` and nothing is sent to the supplied URI.
- Only after both checks pass are errors reported by redirecting to the client (`error`, `error_description`, and `state` if one was sent).
- `state` is returned unchanged on success and on error.
- Only `response_type=code` is supported.
- A request parameter that appears more than once is rejected.
- With `oauth.enforcePkce` on (the default): public clients must send `code_challenge`, and any client that sends one must use `code_challenge_method=S256`.
- A code is single use and is bound to the client, the redirect URI and the PKCE challenge. The token request must repeat the same `redirect_uri` and present the matching `code_verifier`. Single use is enforced within a process always, and across instances when the token store implements `oauth.CodeConsumer` (see [Persistent Storage](#persistent-storage)).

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

The plugin checks a request's bearer token when the request starts and attaches the token's client ID and scopes to the context, where these helpers read them. The guarantee: on a context produced by the server's request config injectors, if `auth.IdentityFromContext` ever accepts the request's OAuth access token, then `IsOAuthRequest` is true and the client ID and scopes are that token's, for every call before or after on that context and contexts derived from it, unless the application itself replaced them with `WithOAuthClientID`/`WithOAuthScopes` or replaced the bearer in the metadata.

- The client ID and scopes stay on the context for the whole request. They do not show that the token has since expired or been revoked; `auth.IdentityFromContext` checks the token on every call and does. So on a long-lived stream, a handler that kept the identity from when the stream opened keeps seeing an OAuth request with the token's scopes, and asking for the identity again fails as soon as the token has expired or been revoked.
- If the token is not accepted when the request starts (it is unknown, expired or revoked, the token store or blocklist returned an error, or the request was already cancelled and the store or blocklist honours the context), the request is not an OAuth request and the token does not authenticate that request at all: `auth.IdentityFromContext` returns the same error on every call, even if the store recovers while the request is still running. The next request is checked afresh.
- `WithOAuthClientID` and `WithOAuthScopes` are for tests and contexts you assemble yourself. A context that did not come from the server, or whose `authorization` metadata you replaced with another bearer, is outside the guarantee.

The plugin can be registered before or after `auth.Plugin()`; it depends on the auth plugin, and prefab runs the auth plugin's request setup first either way. (On v0.7.0 exactly, registering it before `auth.Plugin()` dropped the client ID and scopes of every access token while still authenticating the user; see the [upgrade guide](../../docs/upgrading-0.7.md#behaviour-changes-scopes).)

Each argument is one scope name, matched exactly and case-sensitively: `HasScope(ctx, "read write")` is false for a token holding `read` and `write` (use `HasAllScopes`). All of these fail closed on an empty or missing scope set: a request with no OAuth token, or a token with no scopes, has no scope; an empty scope name never matches; and `HasAnyScope(ctx)`, `HasAllScopes(ctx)` and `RequireAnyScope(ctx)` called with no scopes are false (or an error), so a required-scope list that turns out to be empty denies rather than allows.

Scopes are space-separated strings, per RFC 6749 §3.3. See [Scopes](#scopes) for how requests are validated.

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

### Issuer

The issuer is the public base URL of the server. It is reported as `issuer` in the metadata document and `iss` in introspection responses, and every endpoint URL in the metadata document is built from it. It is resolved once, at startup, from the first of:

1. `oauth.WithIssuer(...)`
2. the `oauth.issuer` config key
3. the server's `address` config key

The chosen value must be an origin: `http://` or `https://`, a host, and optionally a port. The scheme and host are lower-cased and a trailing slash is dropped. Spaces, credentials, a query, a fragment and a path are rejected. If the value is not acceptable, or if none is set, the server fails to start with an error naming `oauth.issuer`. A malformed higher-precedence value is an error rather than a reason to fall through.

A path is rejected because the plugin serves its endpoints at fixed paths on the host root (`/oauth/authorize`, `/.well-known/oauth-authorization-server`, …) and scopes the consent cookie and form to `/oauth/authorize`. An issuer such as `https://example.com/auth` would advertise endpoint URLs under `/auth`, where nothing is served. Serve the OAuth endpoints on a host of their own. The consent cookie is marked `Secure` when the issuer's scheme is `https`.

The issuer is never derived from the request. `Host`, `X-Forwarded-Host`, `X-Forwarded-Proto` and `Forwarded` are controlled by the caller unless a proxy overwrites them, and a metadata document built from them would let an attacker point clients at endpoints of their choosing. Behind a TLS-terminating proxy, set `oauth.issuer` (or `address`) to the external `https://` URL.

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
| `invalid_scope` | Requested scope is malformed, not in the client's `Scopes` (always, for a client with none), or not a defined scope; longer than 1,000 bytes or more than 50 scopes; refresh named a scope outside the grant or one the client is no longer allowed, or none of the grant's scopes can be granted to the client any more |
| `access_denied` | User denied consent, or is not signed in |
| `unauthorized_client` | Client not allowed to use this grant type |

For the authorization endpoint, errors are delivered as a redirect to the client's `redirect_uri` with `error=` and `state=` query parameters, but only once the client and redirect URI have been validated. An unknown client, or a `redirect_uri` that is missing or not registered for the client, gets a plain `400` and no redirect.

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

// Optional. Implement it on a TokenStore that several instances share.
type CodeConsumer interface {
    ConsumeCode(ctx context.Context, code string) (TokenInfo, error)
}
```

Two rules for a `TokenStore`:

- **"No record" is `oauth.ErrInvalidGrant`.** Every `GetBy…` method (and `ConsumeCode`) must return `oauth.ErrInvalidGrant`, or an error wrapping it, when nothing is stored under the key. The plugin answers that with `invalid_grant`. Any other error is treated as a storage failure and answered with `500 server_error`, so a store that returns `sql.ErrNoRows` makes a replayed or mistyped code look like an outage.
- **Authorization codes are single use; across instances that is the store's job.** The plugin makes redemption atomic within one process. go-oauth2 reads a code and then removes it, so two instances sharing a store can both read it before either removes it, and both issue tokens. To close that window, implement the optional `oauth.CodeConsumer` interface: `ConsumeCode` deletes the record stored under a code digest and returns it, atomically, and returns `oauth.ErrInvalidGrant` when there is none (in SQL, one `DELETE … RETURNING`). The plugin detects it with a type assertion, calls it in place of `RemoveByCode`, and refuses the token request unless it returns the record. Stores that do not implement it keep working, with per-process single use only. The built-in in-memory store implements it.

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
  // Keep the block until the refresh token expires, so that it cannot outlive it.
  expiresAt := info.RefreshCreateAt.Add(info.RefreshExpiresIn)
  _, err = auth.Block(ctx, oauth.SessionIDForTokenDigest(info.Access), expiresAt)
  ```

  A blocked access token fails with `auth.ErrRevoked` and contributes no scopes. The refresh token issued with it is refused with `invalid_grant` and the grant's records are removed the next time it is presented. If the blocklist cannot be read, both the access token and the refresh are refused (the refresh with `503 temporarily_unavailable`) and nothing is removed. A block applies to one access token: it must be placed on the grant's current access token, not on one that has already been rotated away by a refresh. Blocklist entries expire: give `auth.Block` the time the refresh token expires (or the zero time, to keep the entry indefinitely), because a block that lapses first lets the refresh token be used again. The auth plugin's default blocklist is in memory and so per instance; with more than one instance register a storage plugin or pass `auth.WithBlocklist`. On a context that did not come from a server with the auth plugin, `auth.Block` returns `auth.ErrNoBlocklist`.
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
- **Redirect URIs**: Whitelist exact URIs, never use wildcards. Relative URLs, spaces and control characters, fragments and the `javascript:`, `data:`, `vbscript:` and `file:` schemes are rejected at registration.
- **HTTPS**: Use HTTPS in production for all OAuth endpoints. Set `oauth.issuer` to a stable https URL. The issuer and metadata URLs come from configuration only; `Host` and `X-Forwarded-*` headers are ignored.
- **Scopes**: Grant minimum necessary scopes for each client. Scope allowlists are enforced on all grant types, and a client with no `Scopes` is granted none; refresh tokens cannot escalate scope beyond the original grant, and a scope removed from a client is dropped from its grants at their next refresh. Avoid `AllowAnyScope`.
- **Consent**: Untrusted clients always get a consent prompt, protected against CSRF, replay and clickjacking. Mark a client `Trusted` only if you operate it, and never from user input.
- **Session cookie only**: `/oauth/authorize` refuses requests that carry an `Authorization` header or a delegated identity, so the holder of an access token or API key cannot authorize on the user's behalf. Whoever holds the user's session cookie can, like the user's browser, and grants made that way outlive the session until revoked.
- **Token expiry**: Use short-lived access tokens and longer refresh tokens. Revoking either side of a grant invalidates both.
