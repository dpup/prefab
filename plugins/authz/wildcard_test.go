package authz_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dpup/prefab/errors"
	"github.com/dpup/prefab/logging"
	"github.com/dpup/prefab/plugins/auth"
	"github.com/dpup/prefab/plugins/authz"
	"github.com/dpup/prefab/plugins/authz/authztest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
)

func TestDetermineEffect_Wildcard(t *testing.T) {
	const (
		admin     = authz.Role("admin")
		editor    = authz.Role("editor")
		viewer    = authz.Role("viewer")
		suspended = authz.Role("suspended")
		auditor   = authz.Role("auditor")
		owner     = authz.Role("owner")
		banned    = authz.Role("banned")
		intern    = authz.Role("intern")
	)
	ap := authz.Plugin(
		// owner is an admin; intern is a viewer; banned is suspended.
		authz.WithRoleHierarchy(owner, admin),
		authz.WithRoleHierarchy(intern, viewer),
		authz.WithRoleHierarchy(banned, suspended),

		authz.WithPolicy(authz.Allow, admin, authz.Action("*")),
		authz.WithPolicy(authz.Deny, suspended, authz.ActionWildcard),
		authz.WithPolicy(authz.Allow, viewer, authz.Action("documents.view")),
		authz.WithPolicy(authz.Allow, editor, authz.Action("documents.edit")),
		authz.WithPolicy(authz.Deny, auditor, authz.Action("documents.delete")),
		authz.WithPolicy(authz.Deny, intern, authz.Action("documents.view")),
	)

	tests := []struct {
		name          string
		action        authz.Action
		roles         []authz.Role
		defaultEffect authz.Effect
		want          authz.Effect
		wantEvaluated []authz.PolicyEvaluation
	}{
		{
			name:   "allow wildcard grants an action with no specific policy",
			action: "documents.publish", roles: []authz.Role{admin},
			want:          authz.Allow,
			wantEvaluated: []authz.PolicyEvaluation{{Role: admin, Effect: authz.Allow, Action: "*"}},
		},
		{
			name:   "allow wildcard grants an action that has policies for other roles",
			action: "documents.view", roles: []authz.Role{admin},
			want: authz.Allow,
		},
		{
			name:   "allow wildcard plus specific deny: deny wins",
			action: "documents.delete", roles: []authz.Role{admin, auditor},
			want: authz.Deny,
		},
		{
			name:   "allow wildcard plus specific deny: other actions still allowed",
			action: "documents.view", roles: []authz.Role{admin, auditor},
			want: authz.Allow,
		},
		{
			name:   "deny wildcard plus specific allow: deny wins",
			action: "documents.view", roles: []authz.Role{viewer, suspended},
			want: authz.Deny,
			wantEvaluated: []authz.PolicyEvaluation{
				{Role: viewer, Effect: authz.Allow, Action: "documents.view"},
				{Role: suspended, Effect: authz.Deny, Action: "*"},
			},
		},
		{
			name:   "deny wildcard plus specific allow: order of roles is irrelevant",
			action: "documents.view", roles: []authz.Role{suspended, viewer},
			want: authz.Deny,
		},
		{
			name:   "deny wildcard beats allow wildcard",
			action: "documents.publish", roles: []authz.Role{admin, suspended},
			want: authz.Deny,
		},
		{
			name:   "deny wildcard beats a default effect of allow",
			action: "documents.publish", roles: []authz.Role{suspended},
			defaultEffect: authz.Allow,
			want:          authz.Deny,
		},
		{
			name:   "deny wildcard applies to an action nobody defined a policy for",
			action: "never.defined", roles: []authz.Role{editor, suspended},
			defaultEffect: authz.Allow,
			want:          authz.Deny,
		},
		{
			name:   "no matching policy falls back to default deny",
			action: "documents.publish", roles: []authz.Role{viewer},
			want: authz.Deny,
		},
		{
			name:   "no matching policy falls back to default allow",
			action: "documents.publish", roles: []authz.Role{viewer},
			defaultEffect: authz.Allow,
			want:          authz.Allow,
		},
		{
			name:   "wildcard does not leak to roles without it",
			action: "documents.edit", roles: []authz.Role{viewer},
			want: authz.Deny,
		},
		{
			name:   "no roles never matches a wildcard",
			action: "documents.view", roles: nil,
			want: authz.Deny,
		},
		{
			name:   "hierarchy: inherited allow wildcard",
			action: "documents.publish", roles: []authz.Role{owner},
			want:          authz.Allow,
			wantEvaluated: []authz.PolicyEvaluation{{Role: admin, Effect: authz.Allow, Action: "*"}},
		},
		{
			name:   "hierarchy: inherited deny wildcard beats a direct specific allow",
			action: "documents.edit", roles: []authz.Role{editor, banned},
			want: authz.Deny,
		},
		{
			name:   "hierarchy: inherited deny wildcard beats an inherited allow wildcard",
			action: "documents.edit", roles: []authz.Role{owner, banned},
			want: authz.Deny,
		},
		{
			name:   "hierarchy: specific deny on the child beats the allow it inherits",
			action: "documents.view", roles: []authz.Role{intern},
			want: authz.Deny,
		},
		{
			name:   "hierarchy: specific deny on a child beats another role's allow wildcard",
			action: "documents.view", roles: []authz.Role{intern, owner},
			want: authz.Deny,
		},
		{
			name:   "hierarchy: wildcard is not inherited downwards",
			action: "documents.publish", roles: []authz.Role{suspended, admin, intern},
			want: authz.Deny,
		},
		{
			name:   "requesting the wildcard action evaluates wildcard policies once",
			action: "*", roles: []authz.Role{admin},
			want:          authz.Allow,
			wantEvaluated: []authz.PolicyEvaluation{{Role: admin, Effect: authz.Allow, Action: "*"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, evaluated := ap.DetermineEffect(tt.action, tt.roles, tt.defaultEffect)
			assert.Equal(t, tt.want, got)
			if tt.wantEvaluated != nil {
				assert.Equal(t, tt.wantEvaluated, evaluated)
			}
		})
	}
}

// A wildcard policy for a parent does not apply to a role that merely is the
// parent of the caller's role in the other direction (hierarchy is one-way).
func TestDetermineEffect_WildcardHierarchyDirection(t *testing.T) {
	ap := authz.Plugin(
		authz.WithRoleHierarchy("owner", "admin", "viewer"),
		authz.WithPolicy(authz.Allow, "admin", authz.ActionWildcard),
		authz.WithPolicy(authz.Deny, "owner", authz.ActionWildcard),
	)
	// viewer does not inherit admin's wildcard.
	got, _ := ap.DetermineEffect("x", []authz.Role{"viewer"}, authz.Deny)
	assert.Equal(t, authz.Deny, got)
	// admin is not affected by the deny on owner.
	got, _ = ap.DetermineEffect("x", []authz.Role{"admin"}, authz.Deny)
	assert.Equal(t, authz.Allow, got)
	// owner holds a deny directly and inherits the allow: deny wins.
	got, _ = ap.DetermineEffect("x", []authz.Role{"owner"}, authz.Allow)
	assert.Equal(t, authz.Deny, got)
}

func wildcardTestPlugin(roles map[string][]authz.Role, opts ...authz.AuthzOption) *authz.AuthzPlugin {
	base := []authz.AuthzOption{
		authz.WithObjectFetcherFn("*", func(ctx context.Context, key any) (any, error) { return key, nil }),
		authz.WithRoleDescriberFn("*", func(ctx context.Context, subject auth.Identity, object any, scope authz.Scope) ([]authz.Role, error) {
			return roles[subject.Subject], nil
		}),
	}
	return authz.Plugin(append(base, opts...)...)
}

func callGetDocument(t *testing.T, ap *authz.AuthzPlugin, subject string) (bool, error) {
	t.Helper()
	ctx := auth.WithIdentityForTest(t.Context(), auth.Identity{Subject: subject, Provider: "test"})
	called := false
	_, err := ap.Interceptor(ctx,
		&authztest.GetDocumentRequest{DocumentId: "1"},
		&grpc.UnaryServerInfo{FullMethod: authztest.AuthzTestService_GetDocument_FullMethodName},
		func(ctx context.Context, req any) (any, error) {
			called = true
			return &authztest.Response{}, nil
		})
	return called, err
}

func TestAuthorize_OnlyWildcardPolicies(t *testing.T) {
	roles := map[string][]authz.Role{
		"root":      {"admin"},
		"suspended": {"admin", "suspended"},
		"nobody":    {"other"},
	}

	t.Run("allow wildcard only", func(t *testing.T) {
		ap := wildcardTestPlugin(roles, authz.WithPolicy(authz.Allow, "admin", authz.Action("*")))

		called, err := callGetDocument(t, ap, "root")
		require.NoError(t, err, "only wildcard policies must not be an internal error")
		assert.True(t, called)

		called, err = callGetDocument(t, ap, "nobody")
		require.ErrorIs(t, err, authz.ErrPermissionDenied)
		assert.False(t, called)
	})

	t.Run("deny wildcard overrides allow wildcard", func(t *testing.T) {
		var decisions []authz.AuthzDecision
		ap := wildcardTestPlugin(roles,
			authz.WithPolicy(authz.Allow, "admin", authz.Action("*")),
			authz.WithPolicy(authz.Deny, "suspended", authz.Action("*")),
			authz.WithAuditLogger(func(_ context.Context, d authz.AuthzDecision) { decisions = append(decisions, d) }),
		)
		called, err := callGetDocument(t, ap, "suspended")
		require.ErrorIs(t, err, authz.ErrPermissionDenied)
		assert.Equal(t, codes.PermissionDenied, errors.Code(err))
		assert.False(t, called)
		var perr *errors.Error
		require.ErrorAs(t, err, &perr)
		assert.Contains(t, perr.UserPresentableMessage(), "suspended")

		require.Len(t, decisions, 1)
		assert.Equal(t, authz.Deny, decisions[0].Effect)
		assert.Contains(t, decisions[0].EvaluatedPolicies,
			authz.PolicyEvaluation{Role: "suspended", Effect: authz.Deny, Action: authz.ActionWildcard})
	})

	t.Run("deny wildcard overrides action-specific allow", func(t *testing.T) {
		ap := wildcardTestPlugin(roles,
			authz.WithPolicy(authz.Allow, "admin", authz.Action("documents.view")),
			authz.WithPolicy(authz.Deny, "suspended", authz.Action("*")),
		)
		called, err := callGetDocument(t, ap, "root")
		require.NoError(t, err)
		assert.True(t, called)

		called, err = callGetDocument(t, ap, "suspended")
		require.ErrorIs(t, err, authz.ErrPermissionDenied)
		assert.False(t, called)
	})

	t.Run("no policies at all is still a configuration error", func(t *testing.T) {
		ap := wildcardTestPlugin(roles)
		called, err := callGetDocument(t, ap, "root")
		require.Error(t, err)
		assert.Equal(t, codes.Internal, errors.Code(err))
		assert.False(t, called)
	})

	t.Run("policies only for unrelated actions is still a configuration error", func(t *testing.T) {
		ap := wildcardTestPlugin(roles, authz.WithPolicy(authz.Allow, "admin", authz.Action("unrelated")))
		called, err := callGetDocument(t, ap, "root")
		require.Error(t, err)
		assert.Equal(t, codes.Internal, errors.Code(err))
		assert.False(t, called)
	})
}

func TestDebugHandler_Wildcard(t *testing.T) {
	ap := authz.Plugin(
		authz.WithPolicy(authz.Allow, "viewer", authz.Action("documents.view")),
		authz.WithPolicy(authz.Allow, "admin", authz.Action("*")),
		authz.WithPolicy(authz.Deny, "suspended", authz.Action("*")),
	)
	rec := httptest.NewRecorder()
	ap.DebugHandler(rec, httptest.NewRequest(http.MethodGet, "/debug/authz", nil))
	body := rec.Body.String()

	wild := strings.Index(body, "(wildcard: applies to every action")
	require.NotEqual(t, -1, wild, "wildcard policies must be labelled:\n%s", body)
	specific := strings.Index(body, "documents.view")
	require.NotEqual(t, -1, specific)
	assert.Less(t, wild, specific, "wildcard policies are listed first")

	section := body[wild:specific]
	assert.Contains(t, section, "ALLOW admin")
	assert.Contains(t, section, "DENY suspended")
	assert.Contains(t, body[specific:], "ALLOW viewer")
}

// Only the exact action "*" is a wildcard. A glob-like action would be stored
// as a literal that never matches, so it is rejected when the policy is defined.
func TestDefinePolicy_RejectsUnsupportedPatterns(t *testing.T) {
	for _, action := range []authz.Action{"documents.*", "*.view", "**", "admin.*.delete", " *", ""} {
		t.Run(string(action), func(t *testing.T) {
			assert.Panics(t, func() {
				authz.Plugin(authz.WithPolicy(authz.Deny, "guest", action))
			})
			assert.Panics(t, func() {
				authz.NewBuilder().WithPolicy(authz.Deny, "guest", action)
			})
		})
	}
	assert.NotPanics(t, func() {
		authz.Plugin(
			authz.WithPolicy(authz.Deny, "guest", authz.ActionWildcard),
			authz.WithPolicy(authz.Deny, "guest", authz.Action("documents.view")),
		)
	})
}

// A wildcard Deny is a blocklist, not configuration for every action. On its
// own it must not switch off the "no policies configured" guard: otherwise a
// mistyped or forgotten action on a default_effect=allow method goes from a
// configuration error to an open endpoint.
func TestAuthorize_WildcardDenyDoesNotConfigureActions(t *testing.T) {
	roles := map[string][]authz.Role{
		"root":      {"admin"},
		"suspended": {"suspended"},
	}
	authorize := func(ap *authz.AuthzPlugin, subject string, action authz.Action, def authz.Effect) error {
		ctx := logging.With(t.Context(), logging.NewDevLogger())
		if subject != "" {
			ctx = auth.WithIdentityForTest(ctx, auth.Identity{Subject: subject, Provider: "test"})
		} else {
			ctx = auth.WithIdentityExtractorsForTest(ctx)
		}
		return ap.Authorize(ctx, authz.AuthorizeParams{
			ObjectKey: "doc", ObjectID: "1", Action: action, DefaultEffect: def, Info: "test",
		})
	}

	t.Run("wildcard deny only", func(t *testing.T) {
		ap := wildcardTestPlugin(roles,
			authz.WithPolicy(authz.Allow, "admin", "documents.view"),
			authz.WithPolicy(authz.Deny, "suspended", authz.ActionWildcard),
		)
		for _, subject := range []string{"", "root", "suspended", "stranger"} {
			for _, def := range []authz.Effect{authz.Allow, authz.Deny} {
				err := authorize(ap, subject, "documents.typo", def)
				require.Error(t, err, "subject=%q default=%v", subject, def)
				assert.Equal(t, codes.Internal, errors.Code(err), "subject=%q default=%v: %v", subject, def, err)
				assert.Contains(t, err.Error(), "no policies configured for 'documents.typo'")
			}
		}
		// The configured action is unaffected, and the wildcard deny still applies to it.
		require.NoError(t, authorize(ap, "root", "documents.view", authz.Deny))
		require.ErrorIs(t, authorize(ap, "suspended", "documents.view", authz.Allow), authz.ErrPermissionDenied)
	})

	t.Run("wildcard allow configures every action", func(t *testing.T) {
		ap := wildcardTestPlugin(roles,
			authz.WithPolicy(authz.Allow, "admin", authz.ActionWildcard),
			authz.WithPolicy(authz.Deny, "suspended", authz.ActionWildcard),
		)
		require.NoError(t, authorize(ap, "root", "documents.anything", authz.Deny))
		require.ErrorIs(t, authorize(ap, "suspended", "documents.anything", authz.Allow), authz.ErrPermissionDenied)
		require.ErrorIs(t, authorize(ap, "stranger", "documents.anything", authz.Deny), authz.ErrPermissionDenied)
	})
}
