package authz_test

import (
	"context"
	"testing"
	"time"

	"github.com/dpup/prefab"
	"github.com/dpup/prefab/errors"
	"github.com/dpup/prefab/logging"
	"github.com/dpup/prefab/plugins/auth"
	"github.com/dpup/prefab/plugins/authz"
	"github.com/dpup/prefab/plugins/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

const roleSupport = authz.Role("support")

// delegationDescriber grants the support role to the "admin" subject only.
func delegationDescriber(_ context.Context, id auth.Identity, _ any, _ authz.Scope) ([]authz.Role, error) {
	switch id.Subject {
	case "admin":
		return []authz.Role{roleSupport}, nil
	case "suspended-admin":
		return []authz.Role{roleSupport, "suspended"}, nil
	case "":
		return nil, nil
	default:
		return []authz.Role{"user"}, nil
	}
}

var assumeReq = &auth.AssumeIdentityRequest{Provider: "fake", Subject: "customer-1", Reason: "support case 42"}

// End to end: the stock auth and authz plugins with delegation enabled. Before
// the Authorizer interface was fixed every call here failed with
// FailedPrecondition because authz was never wired in.
func TestDelegation_EndToEnd_AuthzDecides(t *testing.T) {
	ts := startTestServer(t,
		prefab.WithPlugin(auth.Plugin(auth.WithDelegationEnabled(true))),
		prefab.WithPlugin(authz.Plugin(
			authz.WithPolicy(authz.Allow, roleSupport, authz.Action(auth.DelegationAction)),
			authz.WithPolicy(authz.Deny, "suspended", authz.ActionWildcard),
			authz.WithPolicy(authz.Allow, "user", authz.Action("documents.view")),
			authz.WithRoleDescriberFn(auth.DelegationResource, delegationDescriber),
		)),
	)
	client := auth.NewAuthServiceClient(ts.conn)
	adminToken := ts.login(t, "admin")

	t.Run("allowed admin succeeds and gets a delegated token", func(t *testing.T) {
		resp, err := client.AssumeIdentity(as(t.Context(), adminToken), assumeReq)
		require.NoError(t, err)
		require.NotEmpty(t, resp.Token)

		who, err := client.Identity(as(t.Context(), resp.Token), &auth.IdentityRequest{})
		require.NoError(t, err)
		assert.Equal(t, "customer-1", who.Subject)
		require.NotNil(t, who.Delegation)
		assert.Equal(t, "admin", who.Delegation.DelegatorSub)

		// The delegated token cannot be used to assume a further identity.
		_, err = client.AssumeIdentity(as(t.Context(), resp.Token), assumeReq)
		assert.Equal(t, codes.PermissionDenied, status.Code(err))
	})

	t.Run("non-admin is denied", func(t *testing.T) {
		resp, err := client.AssumeIdentity(as(t.Context(), ts.login(t, "mallory")), assumeReq)
		assert.Equal(t, codes.PermissionDenied, status.Code(err), "got %v", err)
		assert.Nil(t, resp)
	})

	t.Run("admin with a deny-all role is denied", func(t *testing.T) {
		resp, err := client.AssumeIdentity(as(t.Context(), ts.login(t, "suspended-admin")), assumeReq)
		assert.Equal(t, codes.PermissionDenied, status.Code(err), "got %v", err)
		assert.Nil(t, resp)
	})

	t.Run("unauthenticated caller is rejected", func(t *testing.T) {
		resp, err := client.AssumeIdentity(t.Context(), assumeReq)
		assert.Equal(t, codes.Unauthenticated, status.Code(err), "got %v", err)
		assert.Nil(t, resp)
	})

	t.Run("admin cannot delegate to an empty subject", func(t *testing.T) {
		resp, err := client.AssumeIdentity(as(t.Context(), adminToken),
			&auth.AssumeIdentityRequest{Provider: "fake", Subject: "", Reason: "x"})
		assert.Equal(t, codes.InvalidArgument, status.Code(err), "got %v", err)
		assert.Nil(t, resp)
	})
}

func TestDelegation_EndToEnd_NoAuthzNoChecker(t *testing.T) {
	ts := startTestServer(t,
		prefab.WithPlugin(auth.Plugin(auth.WithDelegationEnabled(true))),
	)
	resp, err := auth.NewAuthServiceClient(ts.conn).AssumeIdentity(as(t.Context(), ts.login(t, "admin")), assumeReq)
	assert.Equal(t, codes.FailedPrecondition, status.Code(err), "got %v", err)
	assert.Nil(t, resp)
}

// Misconfigured authz must never turn into an allow.
func TestDelegation_EndToEnd_AuthzMisconfiguredFailsClosed(t *testing.T) {
	for name, az := range map[string]*authz.AuthzPlugin{
		"no policies at all": authz.Plugin(
			authz.WithRoleDescriberFn(auth.DelegationResource, delegationDescriber),
		),
		"policy but no describer": authz.Plugin(
			authz.WithPolicy(authz.Allow, roleSupport, authz.Action(auth.DelegationAction)),
		),
		"policies for other actions only": authz.Plugin(
			authz.WithPolicy(authz.Allow, roleSupport, authz.Action("documents.view")),
			authz.WithRoleDescriberFn(auth.DelegationResource, delegationDescriber),
		),
		"describer fails": authz.Plugin(
			authz.WithPolicy(authz.Allow, roleSupport, authz.Action(auth.DelegationAction)),
			authz.WithRoleDescriberFn(auth.DelegationResource, func(context.Context, auth.Identity, any, authz.Scope) ([]authz.Role, error) {
				return []authz.Role{roleSupport}, errors.New("db down")
			}),
		),
	} {
		t.Run(name, func(t *testing.T) {
			ts := startTestServer(t,
				prefab.WithPlugin(auth.Plugin(auth.WithDelegationEnabled(true))),
				prefab.WithPlugin(az),
			)
			resp, err := auth.NewAuthServiceClient(ts.conn).AssumeIdentity(as(t.Context(), ts.login(t, "admin")), assumeReq)
			require.Error(t, err)
			assert.Nil(t, resp)
			assert.NotEqual(t, codes.OK, status.Code(err))
		})
	}
}

func TestAuthorizeAction(t *testing.T) {
	ctx := logging.With(t.Context(), logging.NewDevLogger())
	admin := auth.WithIdentityForTest(ctx, auth.Identity{Subject: "admin", Provider: "test", SessionID: "s"})
	user := auth.WithIdentityForTest(ctx, auth.Identity{Subject: "bob", Provider: "test", SessionID: "s"})
	anon := auth.WithIdentityForTest(ctx, auth.Identity{})

	params := auth.AuthorizeParams{
		ObjectKey: auth.DelegationResource,
		Action:    auth.DelegationAction,
		Info:      "AssumeIdentity",
	}

	t.Run("specific describer and policy", func(t *testing.T) {
		ap := authz.Plugin(
			authz.WithPolicy(authz.Allow, roleSupport, authz.Action(auth.DelegationAction)),
			authz.WithRoleDescriberFn(auth.DelegationResource, delegationDescriber),
		)
		require.NoError(t, ap.AuthorizeAction(admin, params))
		assert.Equal(t, codes.PermissionDenied, errors.Code(ap.AuthorizeAction(user, params)))
		assert.Equal(t, codes.Unauthenticated, errors.Code(ap.AuthorizeAction(anon, params)))
	})

	// Delegation needs an explicit grant: `Allow role "*"` and the "*" describer
	// answer "what may this caller do to that object", not "may this caller
	// impersonate anyone".
	t.Run("wildcard allow does not grant delegation", func(t *testing.T) {
		ap := authz.Plugin(
			authz.WithPolicy(authz.Allow, roleSupport, authz.ActionWildcard),
			authz.WithRoleDescriberFn(auth.DelegationResource, delegationDescriber),
		)
		// No policy names the action: a configuration error, not an allow.
		assert.Equal(t, codes.Internal, errors.Code(ap.AuthorizeAction(admin, params)))

		// Some other role is granted the action explicitly; the admin's wildcard
		// allow still does not count.
		ap = authz.Plugin(
			authz.WithPolicy(authz.Allow, roleSupport, authz.ActionWildcard),
			authz.WithPolicy(authz.Allow, "impersonator", authz.Action(auth.DelegationAction)),
			authz.WithRoleDescriberFn(auth.DelegationResource, delegationDescriber),
		)
		assert.Equal(t, codes.PermissionDenied, errors.Code(ap.AuthorizeAction(admin, params)))

		// Inherited wildcard allow does not count either.
		ap = authz.Plugin(
			authz.WithRoleHierarchy(roleSupport, "root"),
			authz.WithPolicy(authz.Allow, "root", authz.ActionWildcard),
			authz.WithPolicy(authz.Allow, "impersonator", authz.Action(auth.DelegationAction)),
			authz.WithRoleDescriberFn(auth.DelegationResource, delegationDescriber),
		)
		assert.Equal(t, codes.PermissionDenied, errors.Code(ap.AuthorizeAction(admin, params)))

		// The wildcard allow keeps working for every other action.
		other := params
		other.Action = "reports.export"
		require.NoError(t, ap.AuthorizeAction(admin, other))
	})

	t.Run("wildcard describer is not used for delegation", func(t *testing.T) {
		ap := authz.Plugin(
			authz.WithPolicy(authz.Allow, roleSupport, authz.Action(auth.DelegationAction)),
			authz.WithPolicy(authz.Allow, roleSupport, authz.Action("reports.export")),
			authz.WithRoleDescriberFn("*", delegationDescriber),
		)
		err := ap.AuthorizeAction(admin, params)
		assert.Equal(t, codes.Internal, errors.Code(err))
		require.ErrorContains(t, err, "no role describer registered for exactly 'auth:delegation'")

		// The "*" describer keeps working for every other action on the resource.
		other := params
		other.Action = "reports.export"
		require.NoError(t, ap.AuthorizeAction(admin, other))
	})

	t.Run("deny policies still apply to delegation", func(t *testing.T) {
		suspended := auth.WithIdentityForTest(ctx, auth.Identity{Subject: "suspended-admin", Provider: "test", SessionID: "s"})
		for name, deny := range map[string]authz.Action{
			"wildcard deny": authz.ActionWildcard,
			"exact deny":    authz.Action(auth.DelegationAction),
		} {
			ap := authz.Plugin(
				authz.WithPolicy(authz.Allow, roleSupport, authz.Action(auth.DelegationAction)),
				authz.WithPolicy(authz.Deny, "suspended", deny),
				authz.WithRoleDescriberFn(auth.DelegationResource, delegationDescriber),
			)
			require.NoError(t, ap.AuthorizeAction(admin, params), name)
			assert.Equal(t, codes.PermissionDenied, errors.Code(ap.AuthorizeAction(suspended, params)), name)
		}
	})

	t.Run("DetermineEffect ignores wildcard allow for delegation", func(t *testing.T) {
		ap := authz.Plugin(
			authz.WithPolicy(authz.Allow, roleSupport, authz.ActionWildcard),
			authz.WithPolicy(authz.Deny, "suspended", authz.ActionWildcard),
		)
		effect, evaluated := ap.DetermineEffect(authz.Action(auth.DelegationAction), []authz.Role{roleSupport}, authz.Deny)
		assert.Equal(t, authz.Deny, effect)
		assert.Empty(t, evaluated)
		effect, _ = ap.DetermineEffect("reports.export", []authz.Role{roleSupport}, authz.Deny)
		assert.Equal(t, authz.Allow, effect)
		effect, evaluated = ap.DetermineEffect(authz.Action(auth.DelegationAction), []authz.Role{"suspended"}, authz.Allow)
		assert.Equal(t, authz.Deny, effect)
		assert.Len(t, evaluated, 1)
	})

	t.Run("wildcard fetcher is not called for a nil object id", func(t *testing.T) {
		ap := authz.Plugin(
			authz.WithPolicy(authz.Allow, roleSupport, authz.Action(auth.DelegationAction)),
			authz.WithRoleDescriberFn(auth.DelegationResource, delegationDescriber),
			authz.WithObjectFetcherFn("*", func(context.Context, any) (any, error) {
				t.Error("wildcard fetcher must not be called")
				return nil, errors.New("unexpected")
			}),
		)
		require.NoError(t, ap.AuthorizeAction(admin, params))
	})

	t.Run("a fetcher registered for the resource is used", func(t *testing.T) {
		var got any
		ap := authz.Plugin(
			authz.WithPolicy(authz.Allow, roleSupport, authz.Action(auth.DelegationAction)),
			authz.WithObjectFetcherFn(auth.DelegationResource, func(context.Context, any) (any, error) {
				return "delegation-object", nil
			}),
			authz.WithRoleDescriberFn(auth.DelegationResource, func(ctx context.Context, id auth.Identity, object any, s authz.Scope) ([]authz.Role, error) {
				got = object
				return delegationDescriber(ctx, id, object, s)
			}),
		)
		require.NoError(t, ap.AuthorizeAction(admin, params))
		assert.Equal(t, "delegation-object", got)
	})

	t.Run("default effect allow is honoured only for exactly 1", func(t *testing.T) {
		ap := authz.Plugin(
			authz.WithPolicy(authz.Allow, "nobody", authz.Action("reports.export")),
			authz.WithPolicy(authz.Allow, "nobody", authz.Action(auth.DelegationAction)),
			authz.WithRoleDescriberFn(auth.DelegationResource, delegationDescriber),
		)
		other := params
		other.Action = "reports.export"
		for _, de := range []int{0, -1, 2, 255} {
			p := other
			p.DefaultEffect = de
			assert.Equal(t, codes.PermissionDenied, errors.Code(ap.AuthorizeAction(user, p)), "default effect %d", de)
		}
		p := other
		p.DefaultEffect = 1
		require.NoError(t, ap.AuthorizeAction(user, p))

		// Delegation never falls back to a default effect of allow.
		p = params
		p.DefaultEffect = 1
		assert.Equal(t, codes.PermissionDenied, errors.Code(ap.AuthorizeAction(user, p)))
	})

	t.Run("configuration errors are internal, never allow", func(t *testing.T) {
		assert.Equal(t, codes.Internal, errors.Code(authz.Plugin().AuthorizeAction(admin, params)))
		ap := authz.Plugin(authz.WithPolicy(authz.Allow, roleSupport, authz.Action(auth.DelegationAction)))
		assert.Equal(t, codes.Internal, errors.Code(ap.AuthorizeAction(admin, params)))
	})

	t.Run("non-nil object id uses the normal fetcher rules", func(t *testing.T) {
		ap := authz.Plugin(
			authz.WithPolicy(authz.Allow, roleSupport, authz.Action(auth.DelegationAction)),
			authz.WithRoleDescriberFn(auth.DelegationResource, delegationDescriber),
		)
		p := params
		p.ObjectID = "x"
		assert.Equal(t, codes.Internal, errors.Code(ap.AuthorizeAction(admin, p)), "no fetcher for a real object id")
	})
}

// An OAuth access token must never be exchangeable for a first-party identity
// token. Before the fix a token with an unrelated scope, issued to a
// third-party client for an admin, could call AssumeIdentity and receive an
// unrestricted identity JWT for any user. The same applies to a token obtained
// by sending a delegated identity through the OAuth authorize flow, which is
// an ordinary, non-delegated, renewable OAuth token for the assumed user.
func TestDelegation_EndToEnd_OAuthAccessTokenCannotAssumeIdentity(t *testing.T) {
	const scoped, unscoped = "opaque-access-token-0123456789", "opaque-access-token-abcdefghij"
	// A TokenStore holds digests, never the tokens themselves.
	store := oauth.NewMemoryTokenStore()
	for access, scope := range map[string]string{scoped: "calendar.read", unscoped: ""} {
		require.NoError(t, store.Create(context.Background(), oauth.TokenInfo{
			ClientID: "thirdparty", UserID: "admin", Scope: scope,
			Access: oauth.TokenDigest(access), AccessCreateAt: time.Now(), AccessExpiresIn: time.Hour,
		}))
	}
	op := oauth.NewBuilder().
		WithClient(oauth.Client{ID: "thirdparty", Secret: "s", RedirectURIs: []string{"http://localhost/cb"}, Scopes: []string{"calendar.read"}}).
		WithTokenStore(store).
		Build()

	ts := startTestServer(t,
		prefab.WithPlugin(auth.Plugin(auth.WithDelegationEnabled(true))),
		prefab.WithPlugin(authz.Plugin(
			authz.WithPolicy(authz.Allow, roleSupport, authz.Action(auth.DelegationAction)),
			authz.WithRoleDescriberFn(auth.DelegationResource, delegationDescriber),
		)),
		prefab.WithPlugin(op),
	)
	client := auth.NewAuthServiceClient(ts.conn)
	adminToken := ts.login(t, "admin")

	// Sanity: the same user can delegate with a first-party session, so the
	// denials below are about the credential, not the policy.
	_, err := client.AssumeIdentity(as(t.Context(), adminToken), assumeReq)
	require.NoError(t, err)

	for name, access := range map[string]string{"scoped token": scoped, "unscoped token": unscoped} {
		t.Run(name, func(t *testing.T) {
			oauthCtx := as(t.Context(), "Bearer "+access)

			// The token is valid and identifies the admin.
			who, err := client.Identity(oauthCtx, &auth.IdentityRequest{})
			require.NoError(t, err)
			require.Equal(t, "admin", who.Subject)
			require.Equal(t, "oauth:thirdparty", who.Provider)

			resp, err := client.AssumeIdentity(oauthCtx, assumeReq)
			assert.Nil(t, resp)
			assert.Equal(t, codes.PermissionDenied, status.Code(err), "got %v", err)
			// Denied by the guard the OAuth plugin registers (the built-in
			// first-party rule, covered in the auth package, is behind it).
			assert.Contains(t, status.Convert(err).Message(), "oauth: access tokens cannot be used to assume identities")
		})

		t.Run(name+" plus the admin's own session cookie", func(t *testing.T) {
			ctx := metadata.AppendToOutgoingContext(as(t.Context(), "Bearer "+access),
				"grpcgateway-cookie", auth.IdentityTokenCookieName+"="+adminToken)
			resp, err := client.AssumeIdentity(ctx, assumeReq)
			assert.Nil(t, resp)
			assert.Equal(t, codes.PermissionDenied, status.Code(err), "got %v", err)
		})
	}
}

// "Workspace admins may do anything in their workspace" must not mean "may
// impersonate anyone": neither `Allow role "*"` nor an object-relative "*"
// describer grants delegation.
func TestDelegation_EndToEnd_WildcardAllowDoesNotGrant(t *testing.T) {
	workspaceDescriber := func(_ context.Context, id auth.Identity, _ any, _ authz.Scope) ([]authz.Role, error) {
		if id.Subject == "acme-admin" { // admin of *some* workspace
			return []authz.Role{"workspace-admin"}, nil
		}
		return nil, nil
	}
	req := &auth.AssumeIdentityRequest{Provider: "fake", Subject: "ceo-of-other-tenant", Reason: "x"}

	for name, opts := range map[string][]authz.AuthzOption{
		"wildcard allow and wildcard describer": {
			authz.WithPolicy(authz.Allow, "workspace-admin", authz.ActionWildcard),
			authz.WithRoleDescriberFn("*", workspaceDescriber),
		},
		"wildcard allow and exact describer": {
			authz.WithPolicy(authz.Allow, "workspace-admin", authz.ActionWildcard),
			authz.WithRoleDescriberFn(auth.DelegationResource, workspaceDescriber),
		},
		"exact allow and wildcard describer": {
			authz.WithPolicy(authz.Allow, "workspace-admin", authz.Action(auth.DelegationAction)),
			authz.WithRoleDescriberFn("*", workspaceDescriber),
		},
		"wildcard allow, exact allow for another role, exact describer": {
			authz.WithPolicy(authz.Allow, "workspace-admin", authz.ActionWildcard),
			authz.WithPolicy(authz.Allow, roleSupport, authz.Action(auth.DelegationAction)),
			authz.WithRoleDescriberFn(auth.DelegationResource, workspaceDescriber),
		},
	} {
		t.Run(name, func(t *testing.T) {
			ts := startTestServer(t,
				prefab.WithPlugin(auth.Plugin(auth.WithDelegationEnabled(true))),
				prefab.WithPlugin(authz.Plugin(opts...)),
			)
			resp, err := auth.NewAuthServiceClient(ts.conn).AssumeIdentity(as(t.Context(), ts.login(t, "acme-admin")), req)
			require.Error(t, err)
			assert.Nil(t, resp)
		})
	}

	t.Run("exact allow and exact describer grants", func(t *testing.T) {
		ts := startTestServer(t,
			prefab.WithPlugin(auth.Plugin(auth.WithDelegationEnabled(true))),
			prefab.WithPlugin(authz.Plugin(
				authz.WithPolicy(authz.Allow, "workspace-admin", authz.Action(auth.DelegationAction)),
				authz.WithRoleDescriberFn(auth.DelegationResource, workspaceDescriber),
			)),
		)
		resp, err := auth.NewAuthServiceClient(ts.conn).AssumeIdentity(as(t.Context(), ts.login(t, "acme-admin")), req)
		require.NoError(t, err)
		assert.NotEmpty(t, resp.Token)
	})
}
