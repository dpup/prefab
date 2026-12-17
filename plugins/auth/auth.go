// Package auth provides utilities for authenticating requests.
//
// Authentication is delegated to an identity provider, which is responsible for
// verifying the identity of the client and returning an identity token. The
// identity token is then signed and returned to the client as a JWT — either as
// a cookie or in the response.
//
// The client then uses the cookie, or token, to authenticate future requests.
//
// Identity Providers should implement the LoginHandler interface, and register
// it with AddLoginHandler. This will hook the provider into the Login endpoint
// and allow it to handle login requests.
//
// Observe the google or magiclink example for a complete example of how to use
// this package.
package auth

import (
	"time"

	"github.com/dpup/prefab/errors"
	"github.com/golang-jwt/jwt/v5"
	"google.golang.org/grpc/codes"
)

var (
	// No identity was found within the incoming context.
	ErrNotFound = errors.NewC("identity not found", codes.Unauthenticated)

	// The token's expiration date was in the past.
	ErrExpired = errors.NewC("token has expired", codes.Unauthenticated)

	// The token is not acceptable as a credential: it is not an identity
	// token, or one of its claims is missing or wrong. Like every other reason
	// a presented credential is refused it carries Unauthenticated (HTTP 401),
	// so that clients treat it as "sign in again" and not as a malformed
	// request. (It was InvalidArgument, HTTP 400, before v0.7.0.)
	ErrInvalidToken = errors.NewC("token is invalid", codes.Unauthenticated)

	// Invalid authorization header.
	ErrInvalidHeader = errors.NewC("bad authorization header", codes.InvalidArgument)

	// Identity token has been revoked or blocked.
	ErrRevoked = errors.NewC("token has been revoked", codes.Unauthenticated)

	// Allows for time to be stubbed in tests.
	timeFunc = time.Now
)

// Claims registered as part of a prefab identity token.
type Claims struct {
	// Standard public JWT claims per https://www.iana.org/assignments/jwt/jwt.xhtml
	jwt.RegisteredClaims
	Name          string           `json:"name"`
	Email         string           `json:"email"`
	EmailVerified bool             `json:"email_verified"`
	AuthTime      *jwt.NumericDate `json:"auth_time,omitempty"`

	// Custom claims.
	Provider string `json:"idp"`

	// Delegation claims (optional, only present when identity was assumed).
	DelegatorSub       string `json:"delegator_sub,omitempty"`
	DelegatorProvider  string `json:"delegator_provider,omitempty"`
	DelegatorSessionID string `json:"delegator_session_id,omitempty"`
	DelegationReason   string `json:"delegation_reason,omitempty"`
	DelegatedAt        int64  `json:"delegated_at,omitempty"`
}

func (c *Claims) Validate() error {
	if c.Provider == "" {
		return errors.Mark(ErrInvalidToken, 0).Append("missing provider")
	}

	// Validate delegation claims - if any delegation field is set, all must be set
	hasDelegation := c.DelegatorSub != "" || c.DelegatorProvider != "" ||
		c.DelegatorSessionID != "" || c.DelegationReason != ""

	if hasDelegation {
		if c.DelegatorSub == "" {
			return errors.Mark(ErrInvalidToken, 0).Append("missing delegator_sub")
		}
		if c.DelegatorProvider == "" {
			return errors.Mark(ErrInvalidToken, 0).Append("missing delegator_provider")
		}
		if c.DelegatorSessionID == "" {
			return errors.Mark(ErrInvalidToken, 0).Append("missing delegator_session_id")
		}
		if c.DelegationReason == "" {
			return errors.Mark(ErrInvalidToken, 0).Append("missing delegation_reason")
		}
		if c.DelegatedAt <= 0 {
			return errors.Mark(ErrInvalidToken, 0).Append("missing or invalid delegated_at")
		}
	}

	return nil
}
