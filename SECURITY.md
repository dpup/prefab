# Security Policy

Prefab provides authentication, authorization, OAuth2, and CSRF functionality,
so security reports are taken seriously.

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

Instead, use GitHub's private vulnerability reporting:

1. Go to the [Security tab](https://github.com/dpup/prefab/security) of the
   repository.
2. Click **Report a vulnerability** to open a private advisory.

Please include:

- A description of the vulnerability and its impact.
- Steps to reproduce, or a proof of concept.
- Affected version(s) and configuration.

You can expect an initial acknowledgement within a few business days. Once the
issue is confirmed, a fix and coordinated disclosure will be arranged.

## Supported Versions

Prefab is pre-1.0; only the latest tagged release receives security fixes.
Pin a specific version and review the [CHANGELOG](./CHANGELOG.md) before
upgrading.

## Security Notes for Operators

A few defaults are safe for development but **must** be configured for
production:

- **Signing keys** (`auth.signingKey` / `PF__AUTH__SIGNING_KEY`,
  `auth.magiclink.signingKey` / `PF__AUTH__MAGICLINK__SIGNING_KEY`,
  `server.csrfSigningKey` / `PF__SERVER__CSRF_SIGNING_KEY`): the server refuses
  to start when a key it needs is missing, blank, shorter than 32 bytes, or
  plainly a placeholder or a mistake (a sample key, an unrendered template,
  placeholder words such as `changeme` with little else, a repeated or
  counting sequence). That check catches obvious mistakes only and is not a
  test of key strength. Generate each with `openssl rand -hex 32`. Without a CSRF key,
  signed CSRF tokens are disabled with a startup warning and only the
  `X-CSRF-Protection` header is accepted, which plain form posts cannot send.
- **`server.ephemeralSigningKeys` / `prefab.WithEphemeralSigningKeys()`**: a
  development-only opt-in that generates random per-process keys for keys that
  are not set, with a logged warning for each. Sessions are lost on restart and
  not shared across instances. The server refuses to start with it unless
  `address` is a loopback address, and the sample `prefab.yaml` does not set it.
- **OAuth2 token/client stores**: in-memory by default (development only).
  Configure persistent `TokenStore` / `ClientStore` implementations for
  production.
- **`oauth.enforcePkce`**: enable it if you register any public clients.
- **`/debug/authz`**: disabled by default; only enable it via
  `authz.WithDebugEndpoint()` in trusted environments — it exposes the full
  authorization model.
