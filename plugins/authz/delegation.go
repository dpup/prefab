package authz

import (
	"context"

	"github.com/dpup/prefab/plugins/auth"
)

// The auth plugin discovers the authz plugin through the registry and uses it,
// via the auth.Authorizer interface, to decide who may call AssumeIdentity.
// This assertion keeps the two packages in step: if either signature drifts the
// build fails, rather than delegation silently losing its authorizer.
var _ auth.Authorizer = (*AuthzPlugin)(nil)

// AuthorizeAction implements auth.Authorizer. It authorizes the caller in ctx
// for an action that the auth plugin describes with its own parameter type
// (auth cannot import authz).
//
// The auth plugin uses it for identity delegation, with the action
// auth.DelegationAction ("auth.assume_identity") on the synthetic resource
// auth.DelegationResource ("auth:delegation"). To allow a role to assume
// identities, grant it the action and register a role describer that says who
// holds the role:
//
//	authz.WithPolicy(authz.Allow, roleSupport, authz.Action(auth.DelegationAction)),
//	authz.WithRoleDescriberFn(auth.DelegationResource, func(ctx context.Context, id auth.Identity, _ any, _ authz.Scope) ([]authz.Role, error) {
//		if isSupportStaff(ctx, id) {
//			return []authz.Role{roleSupport}, nil
//		}
//		return nil, nil
//	}),
//
// Delegation must be granted explicitly. For auth.DelegationAction:
//
//   - only an Allow policy that names the action grants it; `Allow role "*"`
//     does not (wildcard and action-specific Deny policies still apply);
//   - only a role describer registered for exactly the resource key is used;
//     the "*" describer is not consulted;
//   - the default effect is always Deny.
//
// Being allowed to assume any user's identity is more than "may do everything
// this application defines", and a catch-all describer that answers "what is
// the caller's role on this object" would, with no object, turn "admin of some
// workspace" into "may impersonate anyone".
//
// When params.ObjectID is nil there is nothing to fetch, so no object fetcher
// is required: the describer receives a nil object unless a fetcher is
// registered for exactly that resource key (the "*" fetcher is not consulted).
//
// Everything else is identical to Authorize: no matching Allow means
// PermissionDenied (Unauthenticated without an identity), any Deny wins, and
// missing policies or describers are reported as Internal configuration errors.
func (ap *AuthzPlugin) AuthorizeAction(ctx context.Context, params auth.AuthorizeParams) error {
	cfg := AuthorizeParams{
		ObjectKey:     params.ObjectKey,
		ObjectID:      params.ObjectID,
		Scope:         Scope(params.Scope),
		Action:        Action(params.Action),
		DefaultEffect: Deny,
		Info:          params.Info,
	}
	// Anything other than an explicit Allow (1) is Deny.
	if params.DefaultEffect == int(Allow) {
		cfg.DefaultEffect = Allow
	}
	if cfg.ObjectID != nil {
		return ap.Authorize(ctx, cfg)
	}
	if err := ap.checkPoliciesExist(cfg); err != nil {
		return err
	}
	return ap.authorize(ctx, cfg, ap.objectFetchers[cfg.ObjectKey])
}
