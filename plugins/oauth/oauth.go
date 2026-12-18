// Package oauth provides OAuth2 server functionality for Prefab applications.
//
// The OAuth plugin uses the go-oauth2/oauth2 library to provide a production-ready
// OAuth2 authorization server with minimal configuration.
//
// # Basic Usage
//
// Create an OAuth server with just a few lines:
//
//	oauthPlugin := oauth.NewBuilder().
//		WithClient(oauth.Client{
//			ID:           "my-app",
//			Secret:       "secret",
//			RedirectURIs: []string{"http://localhost:3000/callback"},
//			Scopes:       []string{"read", "write"},
//		}).
//		Build()
//
//	server := prefab.New(
//		prefab.WithPlugin(auth.Plugin()),
//		prefab.WithPlugin(oauthPlugin),
//	)
//
// # Consent
//
// The authorization endpoint does not treat a signed-in session as approval.
// Unless a client is marked Trusted (first-party), the user is shown a consent
// page and a code is issued only after they approve it with a POST that is
// protected against CSRF and bound to the exact request shown. Use
// WithConsentPage to render the page yourself.
//
// Consent forms are authenticated with a signing key, which the server
// requires at startup whether or not any client is ever asked: set
// WithConsentSigningKey or "oauth.consentSigningKey", or the server's CSRF
// signing key, from which one is derived. See WithConsentSigningKey.
//
// The endpoint is for an interactive browser session. A request that carries
// an Authorization header (an OAuth access token, an identity token sent as
// a bearer, an API key) or a delegated identity is refused: holding a token
// for a user is not the user being present.
//
// # Issuer
//
// The issuer and the metadata endpoint URLs come from WithIssuer, the
// oauth.issuer config key or the server's address, never from request
// headers. Startup fails unless one of them is an http(s) origin (scheme,
// host and optional port, no path).
//
// # Scopes
//
// A client is granted only the scopes listed in its Scopes field. A client
// with no Scopes is granted none: a request that names a scope fails with
// invalid_scope, and a request that names none yields a token with no scopes.
// Client.AllowAnyScope is the explicit opt-in to "any scope". WithDefinedScopes
// optionally declares the full set of scopes the server issues. The rule is
// the same for the authorization code, client credentials and refresh grants,
// and a refresh can neither widen a grant nor keep a scope the client has
// since lost.
//
// # Scope-Based Authorization
//
// OAuth tokens carry scopes that can be used in authorization decisions:
//
//	if oauth.HasScope(ctx, "write") {
//		// Allow write operation
//	}
//
//	if oauth.IsOAuthRequest(ctx) {
//		clientID := oauth.OAuthClientIDFromContext(ctx)
//	}
package oauth

import (
	"github.com/dpup/prefab"
	"github.com/dpup/prefab/errors"
	"google.golang.org/grpc/codes"
)

func init() {
	prefab.RegisterConfigKeys(
		prefab.ConfigKeyInfo{
			Key: "oauth.enforcePkce",
			Description: "Require PKCE (Proof Key for Code Exchange) for public OAuth clients. Accepts true/false, 1/0, " +
				"t/f, yes/no, on/off; any other value is a startup error",
			Type:    "bool",
			Default: "true",
		},
		prefab.ConfigKeyInfo{
			Key: "oauth.issuer",
			Description: "Public base URL of the OAuth server, used as the issuer and for metadata endpoint " +
				"URLs (defaults to the server's address config key). Never derived from request headers",
			Type: "string",
		},
		prefab.ConfigKeyInfo{
			Key: "oauth.consentSigningKey",
			Description: "Key that authenticates OAuth consent forms; share it between instances. " +
				"Defaults to a key derived from the server's CSRF signing key; the server does not start with neither. " +
				"Always a single key; see oauth.consentSigningKeys for a list",
			Type:   "string",
			Secret: true,
		},
		prefab.ConfigKeyInfo{
			Key: "oauth.consentSigningKeys",
			Description: "List form of oauth.consentSigningKey, for rotating the key: a list, or comma-separated " +
				"in the environment. The first key signs, all verify. Set only one of the two",
			Type:   "[]string",
			Secret: true,
		},
		prefab.ConfigKeyInfo{
			Key: "oauth.legacyRawTokenLookup",
			Description: "Migration aid: also look up OAuth codes and tokens by raw value, for " +
				"token stores written before tokens were hashed at rest. Leave off unless migrating",
			Type:    "bool",
			Default: "false",
		},
	)
}

// PluginName is the identifier for the OAuth plugin.
const PluginName = "oauth"

// Standard OAuth2 errors.
var (
	ErrInvalidClient      = errors.NewC("invalid_client", codes.Unauthenticated)
	ErrInvalidGrant       = errors.NewC("invalid_grant", codes.InvalidArgument)
	ErrInvalidScope       = errors.NewC("invalid_scope", codes.InvalidArgument)
	ErrAccessDenied       = errors.NewC("access_denied", codes.PermissionDenied)
	ErrPKCERequired       = errors.NewC("invalid_request: code_challenge required for public clients", codes.InvalidArgument)
	ErrPKCEMethodRequired = errors.NewC("invalid_request: code_challenge_method=S256 required", codes.InvalidArgument)
	// ErrPKCEInvalidChallenge indicates a code_challenge that is not 43-128
	// characters from the RFC 7636 unreserved set.
	ErrPKCEInvalidChallenge = errors.NewC("invalid_request: code_challenge is malformed", codes.InvalidArgument)
	ErrInvalidToken         = errors.NewC("invalid_token", codes.Unauthenticated)
	ErrTokenNotFound        = errors.NewC("token_not_found", codes.NotFound)
	ErrTokenRevoked         = errors.NewC("token_revoked", codes.Unauthenticated)
)
