package auth

import (
	"context"
	"crypto/rand"
	"encoding/hex"

	"github.com/dpup/prefab/errors"
)

const (
	// DelegationAction is the authz action required to assume identities.
	// When using the authz plugin, admins must be granted this action to use AssumeIdentity.
	DelegationAction = "auth.assume_identity"

	// DelegationResource is a synthetic resource type for delegation authorization.
	// Used with authz plugin to check if a user has permission to assume identities.
	DelegationResource = "auth:delegation"

	// DelegationReasonUnspecified is recorded as the reason in a delegated token
	// when reasons are not required (WithDelegationRequireReason(false)) and the
	// caller gave none. Delegated tokens must always carry a reason claim.
	DelegationReasonUnspecified = "unspecified"
)

// AdminChecker is a function that determines if an identity has admin privileges
// for identity delegation.
//
// A checker set with WithAdminChecker always takes precedence. Otherwise, when
// the authz plugin is registered, a checker is created that asks it whether the
// caller is allowed DelegationAction on DelegationResource. With neither,
// AssumeIdentity fails with FailedPrecondition.
//
// Return true if the identity is an admin, false otherwise. Return an error if
// the check cannot be completed; an error is never treated as "allowed".
type AdminChecker func(ctx context.Context, identity Identity) (bool, error)

// DelegationGuard is a check that an AssumeIdentity request must pass before a
// delegated token is issued. It receives the request context and returns nil
// to let the request continue, or an error to deny it. Guards can only deny:
// every guard must pass, and passing them grants nothing by itself (the
// built-in checks and the admin checker still apply).
//
// Register guards with WithDelegationGuard or AuthPlugin.AddDelegationGuard.
// The OAuth plugin registers one that rejects any request authenticated with
// an OAuth access token.
//
// A guard's error is returned to the caller with its own code when it has one,
// and as PermissionDenied otherwise.
type DelegationGuard func(ctx context.Context) error

// firstPartyIdentity returns the identity carried by a first-party identity
// token on the request: a JWT issued by this server, sent as a bearer token or
// in the identity cookie. It deliberately ignores every other registered
// identity extractor.
func firstPartyIdentity(ctx context.Context) (Identity, error) {
	for _, extract := range []IdentityExtractor{identityFromAuthHeader, identityFromCookie} {
		id, err := extract(ctx)
		if errors.Is(err, ErrNotFound) {
			continue
		}
		return id, err
	}
	return Identity{}, errors.Mark(ErrNotFound, 0)
}

// sameSession reports whether two identities describe the same authenticated
// session.
func sameSession(a, b Identity) bool {
	return a.SessionID == b.SessionID &&
		a.Subject == b.Subject &&
		a.Provider == b.Provider &&
		a.AuthTime.Equal(b.AuthTime) &&
		(a.Delegation == nil) == (b.Delegation == nil)
}

// Authorizer is implemented by authorization plugins that can decide whether
// the caller in ctx may perform an action. It lets the auth plugin use the
// authz plugin for delegation without an import cycle: the interface and its
// parameter type live here, and authz (which already imports auth) implements
// it. authz carries a compile-time assertion that it does.
type Authorizer interface {
	// AuthorizeAction checks if the current user (from context) has permission
	// to perform params.Action on the resource params.ObjectKey.
	//
	// Returns nil if authorized, an error with codes.PermissionDenied if denied,
	// and any other error if the check could not be completed.
	AuthorizeAction(ctx context.Context, params AuthorizeParams) error
}

// AuthorizeParams mirrors authz.AuthorizeParams to avoid import cycle.
// This struct is passed to Authorizer.AuthorizeAction() for delegation permission checks.
//
// When checking delegation permissions, use:
//   - ObjectKey: DelegationResource ("auth:delegation")
//   - Action: DelegationAction ("auth.assume_identity")
//   - DefaultEffect: 0 (Deny - fail closed)
type AuthorizeParams struct {
	// ObjectKey identifies the type of resource (e.g., "auth:delegation")
	ObjectKey string

	// ObjectID is the specific resource instance, if applicable
	ObjectID any

	// Scope limits the authorization check to a specific scope
	Scope string

	// Action is the operation being performed (e.g., "auth.assume_identity")
	Action string

	// DefaultEffect specifies what to do if no policy matches (0=Deny, 1=Allow)
	DefaultEffect int

	// Info provides additional context for logging/debugging
	Info string
}

// IsDelegated returns true if the identity was assumed by an admin user.
func IsDelegated(identity Identity) bool {
	return identity.Delegation != nil
}

// GetDelegator returns the original admin's details when an identity has been
// delegated. Returns ok=false if the identity is not delegated.
func GetDelegator(identity Identity) (sub, provider, sessionID string, ok bool) {
	if identity.Delegation == nil {
		return "", "", "", false
	}
	return identity.Delegation.DelegatorSub,
		identity.Delegation.DelegatorProvider,
		identity.Delegation.DelegatorSessionId,
		true
}

// generateSessionID creates a unique session identifier for delegated identities.
func generateSessionID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic("failed to generate session ID: " + err.Error())
	}
	return "delegated-" + hex.EncodeToString(b)
}
