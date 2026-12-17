# Prefabricated gRPC Server and JSON/REST Gateway

**Prefab** is a library designed to streamline the setup of gRPC servers with a
gRPC Gateway. It provides sensible defaults to get your server up and running
with minimal boilerplate, while also offering configuration via environment
variables, config files, or programmatic options.

Prefab includes a suite of plugins, adding capabilities such as
authentication, authorization, logging, and templating.

## 🤖 Agentic Coding Support

Prefab is designed to make agentic coding simple. A Claude Code plugin is included
at `.claude-plugin/` with comprehensive skills and resources for building
Prefab servers. The plugin provides topic-specific documentation that is dynamically
loaded based on your task, covering server setup, authentication, authorization,
SSE streaming, configuration, storage, and more.

Install the plugin via: `/plugin marketplace add dpup/prefab`

## ✅ Features

- **Quick setup:** A production ready gRPC server in 6 lines of code.
- **Multiplex gRPC and HTTP:** Build hybrid monoliths serving both gRPC and HTTP on the same port.
- **Serve static files:** Serve static files for development or convenience.
- **Pluggable:** A plugin model provides easy customization and extensibility.
- **Configurable:** File, env, or functional options.
- **Logging & errors:** Request scoped field tracking, coded errors, stack traces, public/private error messages.
- **Security:** CSRF protection built-in and options for configuring CORS.
- **Authn:** Authenticate users with Google, Magic Links, or Email/Password.
- **Authz:** Use proto options to define access rules for RPC endpoints.
- **OAuth2:** Turn your Prefab server into an OAuth2 authorization server.
- **Templates:** Currently using standard go templates.

## 💡 Goals

gRPC is a powerful technology for building production-ready backends. Used with
a gRPC Gateway and an entity-oriented RPC design, it can greatly simplify the
construction and maintenance of web-facing REST-ish APIs.

Getting a project off the ground, however, often involves substantial
boilerplate and lacks features common in HTTP frameworks such as
[Gin](https://github.com/gin-gonic/gin) and [Echo](https://echo.labstack.com/).

The purpose of `prefab`, therefore, is to expedite the development of gRPC web
services, which can range from pure gRPC servers to hybrid monoliths that also
serve HTTP. It offers optional plugins for authentication, access control,
logging, email, and more, to further speed up the development of a minimally
viable product, while always being production ready.

## 🚚 Key dependencies

- [gRPC-go](https://github.com/grpc/grpc-go) and [gRPC Gateway](https://github.com/grpc-ecosystem/grpc-gateway)
- [Koanf](https://github.com/knadh/koanf) for configuration
- [Zap](https://github.com/uber-go/zap) was chosen as default logging library.
- [go-mail](https://github.com/wneessen/go-mail) for sending email via SMTP.
- Standard Go templates

## 🚀 Quick Start

Given a GRPC service implementation, the following snippet will start a running
server on `localhost:8000` serving both GRPC requests and JSON rest, with the
only constraint that the GRPC path bindings must be prefixed with `/api/`.

```go
package main

import (
  "fmt"
  "github.com/dpup/prefab"
)

func main() {
	s := prefab.New()
	s.RegisterService(
		&FooBar_ServiceDesc,
		RegisterFooBarHandler,
		&foobarImpl{},
	)
	if err := s.Start(); err != nil {
		fmt.Println(err)
	}
}
```

## 🔌 Plugins

- [Plugin Model Overview](#plugin-model-overview)
- [Authentication](#authentication)
- [Authorization](#authorization)
- [OAuth2](#oauth2)
- Email
- Event Bus
- [Storage](#storage)
- Templates
- Upload
- Work Queue

### Plugin Model Overview

The base server is intended to have everything need to run a standalone service
that multiplexes across a GRPC interface, a JSON/REST interface via the GRPC
Gateway, and arbitrary HTTP handlers, for non-GRPC functionality. Additional
functionality is exposed as plugins.

Plugins are essentially server scoped singletons which add functionality to the
base server, expose functionality for other plugins, or extend other plugins.

As an example, the `Magic Link Plugin` extends the `Auth Plugin` to add
authentication via email. It also depends on an `Email Plugin` for email sending,
and a `Template Plugin` for rendering HTML emails.

It is intended that plugins can be have interchangable implementations to allow
customization at various parts of the stack.

#### Plugin interfaces

Plugins can implement a number of discrete interfaces:

- `prefab.Plugin` : the required base interface which provides a name for each plugin.
- `prefab.DependentPlugin` : allows plugins to specify other plugins which they need to use.
- `prefab.OptionalDependentPlugin` : allows plugins to specify optional dependencies, which are not required, but must be initialized first.
- `prefab.InitializablePlugin` : allows plugins to be initialized in dependency order, allowing for more control of setup.
- `prefab.OptionProvider` : allows plugins to modify the server behavior, add services, or handlers. See `prefab.Option` for full functionality.

By convention, plugins should be created by a `Plugin` function. If the plugin
is intended to be used by other plugins, it's name should be exported as
`PluginName`. For example, `gpt.Plugin(...)` and `gpt.PluginName`.

Explore the GoDoc and examples to learn how to use each prefab plugin.

### Authentication

Prefab offers a number of authentication plugins that can speed up development
of logged in experiences.

Core functionality is provided by `auth.Plugin()`, however at least one auth
provider should be registered. The following providers are currently included.

- [Google SSO](./examples/googleauth/googleauth.go)
- [Magiclink passwordless login](./examples/magiclinkauth/magiclinkauth.go)
- [Password auth](./examples/pwdauth/pwdauth.go)
- [Fake auth](./examples/fakeauth/fakeauth.go)
- API Key

Login is initiated through the `auth.Login()` RPC or the `/api/auth/login`
endpoint.

Clients can access identity information through the `auth.Identity()` RPC or the
`/api/auth/me` endpoint.

Authentication can be performed through bearer tokens or cookies.

The identity cookie is `HttpOnly`, `SameSite=Lax` and, on any HTTPS deployment,
`Secure` and named `__Host-pf-id` (plain `pf-id` only on http://localhost). See
[Cookies](docs/security.md#cookies) for how `Secure` is decided and when to set
`server.security.secureCookies`. All auth responses are sent with
`Cache-Control: no-store`.

Importantly, the authentication plugins make an authenticated identity available,
however, it does not handle authorization. That must be handled by application
code.

#### Configuration

| Functional Option | Configuration Key | Description                          |
| ----------------- | ----------------- | ------------------------------------ |
| `WithSigningKey`  | `auth.signingKey` | Key used when signing JWT tokens. Required: at least 32 random bytes |
| `WithExpiration`  | `auth.expiration` | How long identity tokens are valid. Default 24h; at least one second, written with a unit (`1h`, not `3600`) |
| `WithAudience`    | `auth.audience`   | Audience (`aud`) tokens are issued for and must carry. Default: the server `address`. Must not be blank when set |
| `WithBlocklist`   | -                 | Customize blocklist implementation   |

The server does not start without a usable signing key. Generate one with
`openssl rand -hex 32` and supply it as `PF__AUTH__SIGNING_KEY`. For local
development, `prefab.WithEphemeralSigningKeys()` (or
`server.ephemeralSigningKeys: true`) generates random per-process keys instead;
it is refused unless `address` is a loopback address.
See [Signing keys](./docs/security.md#signing-keys).

#### Invalidation

By default, Prefab's identity tokens are valid until they expire. Logging out
will clear the cookie, but if the token was copied or compromised it can still
be used to identify the user. If the token is used for accessing sensitive
resources, then it is recommended that a short lifetime be configured via the
`auth.expiration` config or `auth.WithExpiration` option.

If you wish to utilize long-lived identity tokens, but need a way to ensure they
are revoked, then you can initialize your server with a Storage Plugin and the
Auth Plugin with persist blocked tokens. Everytime a token is validated, the
blocklist will be checked, which will introduce some latency.

```go
s := prefab.New(
  ...
  prefab.WithPlugin(storage.Plugin(store)),
  prefab.WithPlugin(auth.Plugin()),
  ...
)
```

If you wish you implement your own Blocklist, then you can do so like so:

```go
s := prefab.New(
  ...
  prefab.WithPlugin(auth.Plugin(
    auth.WithBlocklist(auth.NewBlocklist(store)),
  )),
  ...
)
```

### Authorization

The `authz` plugin provides declarative, protocol-buffer-based access control using AWS IAM-style precedence (Deny > Allow > Default).

**Key Features:**
- **Proto-based configuration**: Define access rules directly in your `.proto` files
- **Role-based access control (RBAC)**: Context-dependent roles determined by your business logic
- **Composable patterns**: Type-safe patterns for object fetchers and role describers eliminate boilerplate
- **Enhanced debugging**: Rich error messages, audit logging, and detailed policy evaluation tracking
- **Scope support**: Multi-tenant authorization with workspace/organization scoping

See [docs/authz.md](./docs/authz.md) for comprehensive documentation and [examples](./examples/authz/) for complete working examples.

### OAuth2

The `oauth` plugin turns your Prefab server into an OAuth2 authorization server, integrated with the auth plugin so the same protected endpoints can accept either user sessions or OAuth bearer tokens.

**Key Features:**
- **Standard OAuth2 flows (RFC 6749)**: authorization code with PKCE, client credentials, refresh tokens
- **PKCE enforcement**: `oauth.enforcePkce` requires public clients to use `S256`; the weaker `plain` method is rejected
- **Token management**: revocation (RFC 7009) and introspection (RFC 7662), with server metadata at `/.well-known/oauth-authorization-server` (RFC 8414)
- **Scope enforcement on every grant**: client allowlists apply to authorization code, client credentials, and refresh — refresh tokens cannot escalate scope
- **Pluggable consent**: `WithUserAuthorizationHandler` lets you interpose your own consent UI (defaults to auto-approve for first-party clients only)
- **Flexible storage**: in-memory by default (dev), pluggable `ClientStore` / `TokenStore` interfaces for production persistence

See [plugins/oauth/README.md](./plugins/oauth/README.md) for the integration checklist and detailed documentation, and [examples/oauthserver](./examples/oauthserver) for a complete working example with a CSRF-protected consent page.

### Storage

Prefab includes a simple Storage interface, primarily for use within plugins,
but also for simple applications. The interface exposes Create, Read, Update,
Upsert, Delete, List, and Exists (CRUUDLE) methods and can be backed by the
included memory, SQLite, and Postgres stores, or any custom implementation of
the `Store` interface.

Entities are modeled as Go structs which expose a `PK()` method. The internal
storage representation is implementation specific, however JSON is a common
default, and as such `List` operations may not be performant for many situations.

The included implementations are listed below; you can also back the interface
with any custom `Store` implementation (e.g. a filesystem, another RDBMS, or a
NoSQL database).

Included implementations:

**[In-Memory](./plugins/storage/memstore/)**: Stores data in simple Go maps.

**[SQLite3](./plugins/storage/sqlite/)**: SQLite backed storage. Explicitly
initialized models are stored in their own table, with a `prefab_` prefix.
Uninitialized models are stored in `prefab_default` indexed by `ID` and
`EntityType`.

**[Postgres](./plugins/storage/postgres/)**: Postgres backed storage. Explicitly
initialized models are stored in their own table, uninitialized models are
stored in a default table. There is an option to have tables automatically
created.

## 🔐 Security

- [**CSRF Protection**](#csrf-protection): header for XHR and double submit cookies for form posts.
- **Security headers**: `X-Frames-Options`, HTTP Strict Transport Security (HSTS), Cross origin requests (CORS), Referrer Policy etc.

### CSRF Protection

CSRF Protection is handled by middleware and is controlled by an option on the
method descriptor.

Possible values are "on", "off", and "auto", where "auto is
the default.

- "on" means CSRF protection is always needed.
- "off" means it is never needed.
- "auto" indicates CSRF protection is needed unless the HTTP method is `GET`,
  `HEAD`, or `OPTIONS`.

```proto
rpc Get(Request) returns (Response) {
  option (csrf_mode) = "on";
  option (google.api.http) = {
    get: "/get"
  };
}
```

CSRF Protection comes in two forms, an `X-CSRF-Protection: 1` header, which can be
set on XHR requests, or a [signed double-submit cookie](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html#signed-double-submit-cookie-recommended),
which are to be used for form posts and full-page navigations.

For the double-submit method, the CSRF Token can be requested from the
`/api/meta/config` endpoint. It is valid for 6 hours, querying the config
endpoint will extend the expiration. The token should be passed to the server in
a `csrf-token` query param.

The token can also be read from its cookie, which is named `__Host-pf-ct` when
cookies are Secure (any HTTPS deployment) and `pf-ct` on plain-http localhost.
Prefer the config endpoint, which works the same in both. If you are using the
cookie instead of requesting the token from the config endpoint then your server
code will need to call `prefab.SendCSRFToken(ctx, signingKey)` at somepoint in
the user journey to ensure the cookie is set. Server code can get the name from
`prefab.CSRFCookieName(ctx)`.

Signed tokens need `server.csrfSigningKey` (`PF__SERVER__CSRF_SIGNING_KEY`, at
least 32 random bytes). Without it the config endpoint returns no token and only
the `X-CSRF-Protection` header passes the check.

Example XHR:

```js
fetch("/api/users/154", {
  method: "PATCH",
  headers: {
    "Content-Type": "application/json",
    "X-CSRF-Protection": "1",
  },
  credentials: "include",
  body: JSON.stringify({
    name: "Frodo Baggins",
  }),
});
```

The header value must be exactly `1`. If your frontend is served from another
origin, the header has to be listed in `corsAllowHeaders`, which lets every
origin in `corsOrigins` act for a logged-in user. See
[docs/security.md](./docs/security.md#the-csrf-header-and-cors) for the details
and for how `auto` mode treats native gRPC clients.

### Security Headers

X-Frame-Options, HSTS, CORS and other response headers can be configured via the
config file or using `prefab.WithSecurityHeaders`. By default prefab sends
`X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN` and, when it
terminates TLS itself, a one year HSTS policy. See
[docs/security.md](./docs/security.md#security-headers) for all headers, HTTP
server timeouts and TLS options.

Example configuration that force HTTPS and allows cross-origin requests:

```yaml
server:
  security:
    # Prevent iframing.
    xFrameOptions: DENY

    # Force HTTPS
    hstsExpiration: 8760h
    hstsIncludeSubdomains: true
    hstsPreload: true

    # Allow CORS from a static app and a single 3rd party site.
    corsOrigins:
      - https://app.example.com
      - https://plugin.vendor.com
    corsAllowMethods:
      - GET
      - POST
      - PUT
    corsAllowHeaders:
      - x-csrf-protection
    corsAllowCredentials: true
    corsMaxAge: 72h
```
