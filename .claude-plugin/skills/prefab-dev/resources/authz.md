# Authorization

The authz plugin provides declarative, proto-based access control using AWS IAM-style policy evaluation.

## Proto Annotations

Annotate your proto files with authorization metadata:

```protobuf
import "plugins/authz/authz.proto";

rpc GetDocument(GetDocumentRequest) returns (GetDocumentResponse) {
  option (prefab.authz.action) = "documents.view";
  option (prefab.authz.resource) = "document";
  option (prefab.authz.default_effect) = "deny";
}

message GetDocumentRequest {
  string workspace_id = 1 [(prefab.authz.scope) = true];  // Optional scope
  string document_id = 2 [(prefab.authz.id) = true];      // Required resource ID
}
```

A method with `(prefab.authz.resource)` must have exactly one request field
tagged `(prefab.authz.id)`: without it the server fails to start, and an unset
id is rejected with `InvalidArgument` (`""`/`0` for plain proto3 fields; declare
the field `optional` if `0` is a real id, then only "not sent" is rejected).
A resource without an action is a startup error too. All misannotated methods
are listed in one startup error. Action-only methods (no resource) need no id.

## Strict Mode

Unannotated RPCs are open by default. Turn on strict mode so that every RPC
(unary and streaming) must be annotated or explicitly public; it will become
the default in a later release:

```go
authz.Plugin(
    authz.RequireAnnotations(), // or config: authz.requireAnnotations: true
    authz.WithPublicMethods("/acme.StatusService/Ping", "/grpc.health.v1.Health/*"),
)
```

`prefab.MetaService` and `prefab.auth.AuthService` are public by default (they
do their own checks); reflection and health are not. Annotated methods are
always authorized, public marker or not. Without strict mode a startup notice
is logged; `authz.requireAnnotations: false` silences it. `WithPublicMethods`
entries that match no registered method are listed in a startup warning.

## Server Setup

```go
import "github.com/dpup/prefab/plugins/authz"

const (
    roleUser  = authz.Role("user")
    roleOwner = authz.Role("owner")
    roleAdmin = authz.Role("admin")
)

s := prefab.New(
    prefab.WithPlugin(auth.Plugin()),
    prefab.WithPlugin(authz.Plugin(
        // Policies: Allow role X to perform action Y
        authz.WithPolicy(authz.Allow, roleUser, authz.Action("documents.view")),
        authz.WithPolicy(authz.Allow, roleOwner, authz.Action("documents.edit")),
        authz.WithPolicy(authz.Allow, roleAdmin, authz.Action("*")),

        // Object Fetcher: Convert ID to Object
        authz.WithObjectFetcher("document", authz.AsObjectFetcher(
            authz.Fetcher(db.GetDocumentByID),
        )),

        // Role Describer: Determine user roles for object
        authz.WithRoleDescriber("document", authz.Compose(
            authz.OwnershipRole(roleOwner, func(d *Document) string {
                return d.OwnerID
            }),
        )),
    )),
)
```

## Authorization Flow

When an RPC is invoked:
1. Extract action, resource type, ID, and scope from proto annotations
2. Fetch object using registered Object Fetcher
3. Determine user roles using registered Role Describer
4. Evaluate policies using AWS IAM-style precedence (Deny > Allow > Default)
5. Grant or deny access

## Object Fetchers

```go
// Database fetch
authz.Fetcher(db.GetDocByID)

// Static map
authz.MapFetcher(staticDocs)

// Fallback chain
authz.ComposeFetchers(cache, db, api)

// Add validation
authz.ValidatedFetcher(fetcher, validateFunc)
```

## Role Describers

```go
// Grant if user owns resource
authz.OwnershipRole(role, getOwnerID)

// Async identity to owner resolution
authz.IdentityOwnershipRole(role, resolve, getOwnerID)

// Grant roles from scope (validates scope)
authz.MembershipRoles(getScopeID, getRoles)

// Grant based on condition
authz.StaticRole(role, predicate)

// Combine multiple describers
authz.Compose(describer1, describer2, ...)
```

## Policy Precedence

Policies are evaluated in AWS IAM order:
1. **Explicit Deny** - Always takes precedence
2. **Explicit Allow** - Grants access if no deny
3. **Default Effect** - Applied if no matching policy

```go
// Deny always wins, including over a wildcard allow
authz.WithPolicy(authz.Deny, roleGuest, authz.Action("admin.delete"))

// Wildcard: applies to every action (authz.ActionWildcard == authz.Action("*"))
authz.WithPolicy(authz.Allow, roleAdmin, authz.Action("*"))
authz.WithPolicy(authz.Deny, roleSuspended, authz.ActionWildcard)
```

Wildcard and action-specific policies are evaluated together, across the caller's
roles and every role they inherit; any matching Deny wins (`Deny "*"` cannot be
overridden by a specific Allow). Only the exact action `"*"` is a wildcard:
patterns like `"documents.*"` are not supported and panic at startup.

Every annotated action needs a policy of its own or a wildcard **Allow**
somewhere; otherwise the call fails with `Internal` ("no policies configured"),
whatever the method's `default_effect`. A wildcard Deny alone does not count, so
a mistyped action on a `default_effect: allow` method stays an error.

Hand-written role describers must guard the empty subject themselves
(`identity.Subject != "" && owner == identity.Subject`); prefer `OwnershipRole`.

**Identities without a subject:** `OwnershipRole`, `IdentityOwnershipRole` and
`MembershipRoles` never match an identity with an empty `Subject` (anonymous
callers, OAuth client-credentials tokens) or an empty owner/scope ID. Grant
machine identities roles explicitly, e.g. `StaticRole` on `identity.Provider`.

## Identity Delegation

With `auth.WithDelegationEnabled(true)`, the authz plugin decides who may call
`AssumeIdentity`: the caller needs `auth.DelegationAction` on the synthetic
resource `auth.DelegationResource` (no object fetcher required, the describer
gets a `nil` object).

```go
authz.WithPolicy(authz.Allow, roleSupport, authz.Action(auth.DelegationAction)),
authz.WithRoleDescriberFn(auth.DelegationResource, describeStaffRoles),
```

Delegation needs this explicit grant: a wildcard `Allow role "*"` policy does
**not** grant `auth.assume_identity`, and the `"*"` role describer is not used
for it (Deny policies still apply). `auth.WithAdminChecker` overrides authz. With
neither, `AssumeIdentity` returns `FailedPrecondition`.

Only a first-party session can delegate: the caller's identity must come from an
identity token (bearer JWT or cookie). OAuth access tokens, API keys and
identities from any other extractor get `PermissionDenied`. Add further
conditions with `auth.WithDelegationGuard(func(ctx context.Context) error)`
(or `AuthPlugin.AddDelegationGuard` from a plugin's `Init`); any error denies.

## Complete Example

```go
s := prefab.New(
    prefab.WithPlugin(auth.Plugin()),
    prefab.WithPlugin(authz.Plugin(
        // Policies
        authz.WithPolicy(authz.Allow, "member", authz.Action("documents.view")),
        authz.WithPolicy(authz.Allow, "owner", authz.Action("documents.view")),
        authz.WithPolicy(authz.Allow, "owner", authz.Action("documents.edit")),
        authz.WithPolicy(authz.Allow, "admin", authz.Action("*")),

        // Fetcher
        authz.WithObjectFetcher("document", authz.AsObjectFetcher(
            authz.Fetcher(func(ctx context.Context, id string) (*Document, error) {
                return db.GetDocument(ctx, id)
            }),
        )),

        // Role describer
        authz.WithRoleDescriber("document", authz.Compose(
            authz.OwnershipRole("owner", func(d *Document) string {
                return d.OwnerID
            }),
            authz.MembershipRoles(
                func(d *Document) string { return d.WorkspaceID },
                func(ctx context.Context, wsID, userID string) ([]authz.Role, error) {
                    return workspace.GetUserRoles(ctx, wsID, userID)
                },
            ),
        )),
    )),
)
```

For complete documentation, see [/docs/authz.md](/docs/authz.md).
