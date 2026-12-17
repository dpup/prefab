package auth

import (
	"context"
	stderrors "errors"
	"testing"
	"time"

	"github.com/dpup/prefab"
	"github.com/dpup/prefab/errors"
	"github.com/dpup/prefab/logging"
	"github.com/dpup/prefab/serverutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
)

func TestIsDelegated(t *testing.T) {
	// Normal identity
	normalIdentity := Identity{
		Subject:  "user123",
		Provider: "google",
	}
	assert.False(t, IsDelegated(normalIdentity))

	// Delegated identity
	delegatedIdentity := Identity{
		Subject:  "user456",
		Provider: "google",
		Delegation: &DelegationInfo{
			DelegatorSub:       "admin123",
			DelegatorProvider:  "google",
			DelegatorSessionId: "session-abc",
			Reason:             "support-case-873",
		},
	}
	assert.True(t, IsDelegated(delegatedIdentity))
}

func TestGetDelegator(t *testing.T) {
	// Normal identity
	normalIdentity := Identity{
		Subject:  "user123",
		Provider: "google",
	}
	sub, provider, sessionID, ok := GetDelegator(normalIdentity)
	assert.False(t, ok)
	assert.Empty(t, sub)
	assert.Empty(t, provider)
	assert.Empty(t, sessionID)

	// Delegated identity
	delegatedIdentity := Identity{
		Subject:  "user456",
		Provider: "google",
		Delegation: &DelegationInfo{
			DelegatorSub:       "admin123",
			DelegatorProvider:  "google",
			DelegatorSessionId: "session-abc",
			Reason:             "support-case-873",
		},
	}
	sub, provider, sessionID, ok = GetDelegator(delegatedIdentity)
	assert.True(t, ok)
	assert.Equal(t, "admin123", sub)
	assert.Equal(t, "google", provider)
	assert.Equal(t, "session-abc", sessionID)
}

func TestDelegationTokenRoundtrip(t *testing.T) {
	ctx := context.Background()
	ctx = serverutil.WithAddress(ctx, "https://example.com")
	ctx = injectSigningKey([]byte("test-key-123"))(ctx)
	ctx = injectExpiration(time.Hour)(ctx)
	ctx = WithIdentityExtractorsForTest(ctx)

	// Create a delegated identity
	original := Identity{
		Subject:   "user456",
		Provider:  "github",
		SessionID: generateSessionID(),
		AuthTime:  timeFunc(),
		Delegation: &DelegationInfo{
			DelegatorSub:       "admin123",
			DelegatorProvider:  "google",
			DelegatorSessionId: "admin-session-xyz",
			Reason:             "support investigation",
			DelegatedAt:        timeFunc().Unix(),
		},
	}

	// Generate token
	token, err := IdentityToken(ctx, original)
	require.NoError(t, err)
	assert.NotEmpty(t, token)

	// Parse token
	parsed, err := ParseIdentityToken(ctx, token)
	require.NoError(t, err)

	// Verify identity fields
	assert.Equal(t, original.Subject, parsed.Subject)
	assert.Equal(t, original.Provider, parsed.Provider)
	assert.Equal(t, original.SessionID, parsed.SessionID)

	// Verify delegation info is preserved
	require.NotNil(t, parsed.Delegation)
	assert.Equal(t, "admin123", parsed.Delegation.DelegatorSub)
	assert.Equal(t, "google", parsed.Delegation.DelegatorProvider)
	assert.Equal(t, "admin-session-xyz", parsed.Delegation.DelegatorSessionId)
	assert.Equal(t, "support investigation", parsed.Delegation.Reason)
}

func TestDelegationTokenWithoutDelegation(t *testing.T) {
	ctx := context.Background()
	ctx = serverutil.WithAddress(ctx, "https://example.com")
	ctx = injectSigningKey([]byte("test-key-123"))(ctx)
	ctx = injectExpiration(time.Hour)(ctx)
	ctx = WithIdentityExtractorsForTest(ctx)

	// Create a normal (non-delegated) identity
	original := Identity{
		Subject:       "user123",
		Provider:      "google",
		SessionID:     "session-123",
		AuthTime:      timeFunc(),
		Email:         "user@example.com",
		EmailVerified: true,
		Name:          "Test User",
	}

	// Generate token
	token, err := IdentityToken(ctx, original)
	require.NoError(t, err)

	// Parse token
	parsed, err := ParseIdentityToken(ctx, token)
	require.NoError(t, err)

	// Verify no delegation info
	assert.Nil(t, parsed.Delegation)
	assert.Equal(t, original.Email, parsed.Email)
	assert.Equal(t, original.Name, parsed.Name)
}

func TestClaimsValidationWithDelegation(t *testing.T) {
	tests := []struct {
		name        string
		claims      Claims
		expectError bool
		errorMsg    string
	}{
		{
			name: "valid delegation claims",
			claims: Claims{
				Provider:           "google",
				DelegatorSub:       "admin123",
				DelegatorProvider:  "google",
				DelegatorSessionID: "session-abc",
				DelegationReason:   "support case",
				DelegatedAt:        timeFunc().Unix(),
			},
			expectError: false,
		},
		{
			name: "missing delegator_sub",
			claims: Claims{
				Provider:           "google",
				DelegatorProvider:  "google",
				DelegatorSessionID: "session-abc",
				DelegationReason:   "support case",
			},
			expectError: true,
			errorMsg:    "missing delegator_sub",
		},
		{
			name: "missing delegator_provider",
			claims: Claims{
				Provider:           "google",
				DelegatorSub:       "admin123",
				DelegatorSessionID: "session-abc",
				DelegationReason:   "support case",
			},
			expectError: true,
			errorMsg:    "missing delegator_provider",
		},
		{
			name: "missing delegator_session_id",
			claims: Claims{
				Provider:          "google",
				DelegatorSub:      "admin123",
				DelegatorProvider: "google",
				DelegationReason:  "support case",
			},
			expectError: true,
			errorMsg:    "missing delegator_session_id",
		},
		{
			name: "missing delegation_reason",
			claims: Claims{
				Provider:           "google",
				DelegatorSub:       "admin123",
				DelegatorProvider:  "google",
				DelegatorSessionID: "session-abc",
			},
			expectError: true,
			errorMsg:    "missing delegation_reason",
		},
		{
			name: "missing delegated_at",
			claims: Claims{
				Provider:           "google",
				DelegatorSub:       "admin123",
				DelegatorProvider:  "google",
				DelegatorSessionID: "session-abc",
				DelegationReason:   "support case",
				DelegatedAt:        0, // Invalid timestamp
			},
			expectError: true,
			errorMsg:    "missing or invalid delegated_at",
		},
		{
			name: "no delegation fields - valid",
			claims: Claims{
				Provider: "google",
			},
			expectError: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.claims.Validate()
			if tt.expectError {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.errorMsg)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestGenerateSessionID(t *testing.T) {
	// Generate multiple session IDs
	ids := make(map[string]bool)
	for i := range 100 {
		id := generateSessionID()
		assert.NotEmpty(t, id)
		assert.Contains(t, id, "delegated-")
		// Ensure uniqueness
		assert.False(t, ids[id], "duplicate session ID generated: iteration %d", i)
		ids[id] = true
	}
}

func TestAuthServiceDelegationConfig(t *testing.T) {
	// Test that delegation config is properly set on authService
	service := &impl{
		delegationEnabled: true,
		requireReason:     false,
		adminChecker: func(ctx context.Context, identity Identity) (bool, error) {
			return true, nil
		},
	}

	assert.True(t, service.delegationEnabled)
	assert.False(t, service.requireReason)
	assert.NotNil(t, service.adminChecker)

	// Test that adminChecker works
	isAdmin, err := service.adminChecker(context.Background(), Identity{})
	require.NoError(t, err)
	assert.True(t, isAdmin)
}

func TestAdminCheckerWrapsAuthorizer(t *testing.T) {
	mockAuthorizer := &mockAuthorizerImpl{}
	adminChecker := authorizerAdminChecker(mockAuthorizer)

	// Authorized.
	isAdmin, err := adminChecker(context.Background(), Identity{})
	require.NoError(t, err)
	assert.True(t, isAdmin)
	assert.Equal(t, AuthorizeParams{
		ObjectKey:     DelegationResource,
		Action:        DelegationAction,
		DefaultEffect: 0,
		Info:          "AssumeIdentity",
	}, mockAuthorizer.got, "delegation is checked as auth.assume_identity on auth:delegation, default deny")

	// Permission denied is a clean "no".
	mockAuthorizer.err = errors.NewC("permission denied", codes.PermissionDenied)
	isAdmin, err = adminChecker(context.Background(), Identity{})
	require.NoError(t, err)
	assert.False(t, isAdmin)

	// Every other error is an error, never an allow.
	for _, code := range []codes.Code{codes.Unauthenticated, codes.Internal, codes.Unknown, codes.NotFound, codes.OK} {
		mockAuthorizer.err = errors.NewC("boom", code)
		isAdmin, err = adminChecker(context.Background(), Identity{})
		require.Error(t, err, "code %s", code)
		assert.False(t, isAdmin, "code %s", code)
	}
}

// mockAuthorizerImpl is a test implementation of Authorizer
type mockAuthorizerImpl struct {
	err error
	got AuthorizeParams
}

func (m *mockAuthorizerImpl) AuthorizeAction(_ context.Context, params AuthorizeParams) error {
	m.got = params
	return m.err
}

// namedPlugin registers under an arbitrary name.
type namedPlugin struct{ name string }

func (p namedPlugin) Name() string { return p.name }

// authorizerPlugin is a plugin called "authz" that implements Authorizer.
type authorizerPlugin struct{ mockAuthorizerImpl }

func (p *authorizerPlugin) Name() string { return "authz" }

func TestInitDelegation(t *testing.T) {
	ctx := logging.With(context.Background(), logging.NewDevLogger())

	t.Run("disabled: nothing is wired", func(t *testing.T) {
		ap := Plugin(WithDelegationEnabled(false))
		r := &prefab.Registry{}
		r.Register(&authorizerPlugin{})
		require.NoError(t, ap.Init(ctx, r))
		assert.Nil(t, ap.authService.adminChecker)
		assert.False(t, ap.authService.delegationEnabled)
	})

	t.Run("no authz plugin and no admin checker: nil checker", func(t *testing.T) {
		ap := Plugin(WithDelegationEnabled(true))
		require.NoError(t, ap.Init(ctx, &prefab.Registry{}))
		assert.Nil(t, ap.authService.adminChecker)

		_, err := ap.authService.AssumeIdentity(
			WithIdentityForTest(setupTestContext(t), Identity{Subject: "a", Provider: "p", SessionID: "s"}),
			&AssumeIdentityRequest{Provider: "p", Subject: "b", Reason: "r"})
		assert.Equal(t, codes.FailedPrecondition, errors.Code(err))
	})

	t.Run("authz plugin implementing Authorizer is wired", func(t *testing.T) {
		az := &authorizerPlugin{}
		ap := Plugin(WithDelegationEnabled(true))
		r := &prefab.Registry{}
		r.Register(az)
		require.NoError(t, ap.Init(ctx, r))
		require.NotNil(t, ap.authService.adminChecker)

		ok, err := ap.authService.adminChecker(ctx, Identity{})
		require.NoError(t, err)
		assert.True(t, ok)
		assert.Equal(t, DelegationAction, az.got.Action)

		az.err = errors.NewC("no", codes.PermissionDenied)
		ok, err = ap.authService.adminChecker(ctx, Identity{})
		require.NoError(t, err)
		assert.False(t, ok)
	})

	t.Run("custom admin checker takes precedence over authz", func(t *testing.T) {
		az := &authorizerPlugin{}
		called := false
		ap := Plugin(WithDelegationEnabled(true), WithAdminChecker(func(context.Context, Identity) (bool, error) {
			called = true
			return false, nil
		}))
		r := &prefab.Registry{}
		r.Register(az)
		require.NoError(t, ap.Init(ctx, r))

		ok, err := ap.authService.adminChecker(ctx, Identity{})
		require.NoError(t, err)
		assert.False(t, ok)
		assert.True(t, called)
		assert.Empty(t, az.got.Action, "authz must not be consulted")
	})

	t.Run("authz plugin that cannot authorize is a startup error", func(t *testing.T) {
		ap := Plugin(WithDelegationEnabled(true))
		r := &prefab.Registry{}
		r.Register(namedPlugin{name: "authz"})
		err := ap.Init(ctx, r)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "auth.Authorizer")
		assert.Contains(t, err.Error(), "WithAdminChecker")
	})

	t.Run("authz plugin that cannot authorize is fine with a custom checker", func(t *testing.T) {
		ap := Plugin(WithDelegationEnabled(true), WithAdminChecker(func(context.Context, Identity) (bool, error) {
			return true, nil
		}))
		r := &prefab.Registry{}
		r.Register(namedPlugin{name: "authz"})
		require.NoError(t, ap.Init(ctx, r))
	})
}

// An identity that cannot be recorded as the delegator must not be able to
// delegate, even when the admin checker says yes: with no delegator claims the
// resulting token would not be recognisable as delegated.
func TestAssumeIdentityDelegatorMustBeIdentifiable(t *testing.T) {
	for name, admin := range map[string]Identity{
		"no subject (machine identity)": {Provider: "oauth:cli", SessionID: "s"},
		"no session":                    {Subject: "admin", Provider: "google"},
		"email only":                    {Email: "admin@example.com", Provider: "x", SessionID: "s"},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := WithIdentityForTest(setupTestContext(t), admin)
			service := &impl{
				delegationEnabled: true,
				requireReason:     false,
				adminChecker:      func(context.Context, Identity) (bool, error) { return true, nil },
			}
			resp, err := service.AssumeIdentity(ctx, &AssumeIdentityRequest{Provider: "github", Subject: "user456"})
			require.Error(t, err)
			assert.Nil(t, resp)
			assert.Equal(t, codes.PermissionDenied, errors.Code(err))
		})
	}
}

// A token issued without a reason (reasons optional) must still be a valid,
// recognisably delegated token, and must not be able to delegate further.
func TestAssumeIdentityOptionalReasonTokenIsUsableAndDelegated(t *testing.T) {
	ctx := setupTestContext(t)
	service := &impl{
		delegationEnabled: true,
		requireReason:     false,
		adminChecker:      func(context.Context, Identity) (bool, error) { return true, nil },
	}
	adminCtx := WithIdentityForTest(ctx, Identity{Subject: "admin123", Provider: "google", SessionID: "admin-session", AuthTime: timeFunc()})

	resp, err := service.AssumeIdentity(adminCtx, &AssumeIdentityRequest{Provider: "github", Subject: "user456"})
	require.NoError(t, err)

	parsed, err := ParseIdentityToken(ctx, resp.Token)
	require.NoError(t, err, "token issued without a reason must validate")
	require.True(t, IsDelegated(parsed))
	assert.Equal(t, DelegationReasonUnspecified, parsed.Delegation.Reason)
	assert.Equal(t, "admin123", parsed.Delegation.DelegatorSub)

	// Use the delegated token to try to assume a third identity.
	delegatedCtx := metadata.NewIncomingContext(ctx, metadata.Pairs("authorization", resp.Token))
	_, err = service.AssumeIdentity(delegatedCtx, &AssumeIdentityRequest{Provider: "github", Subject: "user789"})
	require.Error(t, err)
	assert.Equal(t, codes.PermissionDenied, errors.Code(err))
	assert.Contains(t, err.Error(), "delegation chaining not allowed")
}

func TestAssumeIdentityRejectsBlankTarget(t *testing.T) {
	ctx := WithIdentityForTest(setupTestContext(t), Identity{Subject: "admin123", Provider: "google", SessionID: "s"})
	service := &impl{
		delegationEnabled: true,
		adminChecker:      func(context.Context, Identity) (bool, error) { return true, nil },
	}
	for _, req := range []*AssumeIdentityRequest{
		{Provider: "github", Subject: "", Reason: "r"},
		{Provider: "github", Subject: "   ", Reason: "r"},
		{Provider: "", Subject: "user", Reason: "r"},
		{Provider: "\t", Subject: "user", Reason: "r"},
	} {
		resp, err := service.AssumeIdentity(ctx, req)
		require.Error(t, err)
		assert.Nil(t, resp)
		assert.Equal(t, codes.InvalidArgument, errors.Code(err))
	}
}

// setupTestContext creates a test context with all required components
func setupTestContext(t *testing.T) context.Context {
	t.Helper()
	ctx := context.Background()
	ctx = serverutil.WithAddress(ctx, "https://example.com")
	ctx = injectSigningKey([]byte("test-key-123"))(ctx)
	ctx = injectExpiration(time.Hour)(ctx)
	ctx = WithIdentityExtractorsForTest(ctx)
	// Use NewDevLogger for tests - it's lightweight and won't actually log
	ctx = logging.With(ctx, logging.NewDevLogger())
	return ctx
}

// TestAssumeIdentitySuccess tests successful delegation
func TestAssumeIdentitySuccess(t *testing.T) {
	ctx := setupTestContext(t)

	// Create admin identity
	adminIdentity := Identity{
		Subject:   "admin123",
		Provider:  "google",
		SessionID: "admin-session-xyz",
		AuthTime:  timeFunc(),
	}
	ctx = WithIdentityForTest(ctx, adminIdentity)

	// Create service with delegation enabled
	service := &impl{
		delegationEnabled: true,
		requireReason:     true,
		adminChecker: func(ctx context.Context, identity Identity) (bool, error) {
			return true, nil // Admin is authorized
		},
	}

	// Test successful delegation
	req := &AssumeIdentityRequest{
		Provider: "github",
		Subject:  "user456",
		Reason:   "support-case-123",
	}

	resp, err := service.AssumeIdentity(ctx, req)
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.NotEmpty(t, resp.Token)

	// Verify token contains correct identity
	parsed, err := ParseIdentityToken(ctx, resp.Token)
	require.NoError(t, err)
	assert.Equal(t, "github", parsed.Provider)
	assert.Equal(t, "user456", parsed.Subject)

	// Verify delegation info
	require.NotNil(t, parsed.Delegation)
	assert.Equal(t, "admin123", parsed.Delegation.DelegatorSub)
	assert.Equal(t, "google", parsed.Delegation.DelegatorProvider)
	assert.Equal(t, "admin-session-xyz", parsed.Delegation.DelegatorSessionId)
	assert.Equal(t, "support-case-123", parsed.Delegation.Reason)
	assert.Positive(t, parsed.Delegation.DelegatedAt)
}

// TestAssumeIdentityDelegationDisabled tests error when delegation is disabled
func TestAssumeIdentityDelegationDisabled(t *testing.T) {
	ctx := context.Background()

	service := &impl{
		delegationEnabled: false,
	}

	req := &AssumeIdentityRequest{
		Provider: "google",
		Subject:  "user123",
		Reason:   "test",
	}

	_, err := service.AssumeIdentity(ctx, req)
	require.Error(t, err)
	assert.Equal(t, codes.FailedPrecondition, errors.Code(err))
	assert.Contains(t, err.Error(), "delegation not enabled")
}

// TestAssumeIdentityUnauthenticated tests error when no identity in context
func TestAssumeIdentityUnauthenticated(t *testing.T) {
	ctx := context.Background()

	service := &impl{
		delegationEnabled: true,
	}

	req := &AssumeIdentityRequest{
		Provider: "google",
		Subject:  "user123",
		Reason:   "test",
	}

	_, err := service.AssumeIdentity(ctx, req)
	require.Error(t, err)
	assert.Equal(t, codes.Unauthenticated, errors.Code(err))
	assert.Contains(t, err.Error(), "authentication required")
}

// TestAssumeIdentityDelegationChaining tests prevention of delegation chaining
func TestAssumeIdentityDelegationChaining(t *testing.T) {
	ctx := context.Background()

	// Create a delegated identity (already assumed)
	delegatedIdentity := Identity{
		Subject:   "user456",
		Provider:  "github",
		SessionID: "delegated-session",
		Delegation: &DelegationInfo{
			DelegatorSub:       "admin123",
			DelegatorProvider:  "google",
			DelegatorSessionId: "session-xyz",
			Reason:             "original-reason",
			DelegatedAt:        timeFunc().Unix(),
		},
	}
	ctx = WithIdentityForTest(ctx, delegatedIdentity)

	service := &impl{
		delegationEnabled: true,
		adminChecker: func(ctx context.Context, identity Identity) (bool, error) {
			return true, nil
		},
	}

	req := &AssumeIdentityRequest{
		Provider: "google",
		Subject:  "user789",
		Reason:   "chaining-attempt",
	}

	_, err := service.AssumeIdentity(ctx, req)
	require.Error(t, err)
	assert.Equal(t, codes.PermissionDenied, errors.Code(err))
	assert.Contains(t, err.Error(), "delegation chaining not allowed")
}

// TestAssumeIdentityNoAdminChecker tests error when no admin checker configured
func TestAssumeIdentityNoAdminChecker(t *testing.T) {
	ctx := context.Background()

	adminIdentity := Identity{
		Subject:   "admin123",
		Provider:  "google",
		SessionID: "admin-session",
	}
	ctx = WithIdentityForTest(ctx, adminIdentity)

	service := &impl{
		delegationEnabled: true,
		adminChecker:      nil, // No checker configured
	}

	req := &AssumeIdentityRequest{
		Provider: "google",
		Subject:  "user123",
		Reason:   "test",
	}

	_, err := service.AssumeIdentity(ctx, req)
	require.Error(t, err)
	assert.Equal(t, codes.FailedPrecondition, errors.Code(err))
	assert.Contains(t, err.Error(), "requires authz plugin or custom admin checker")
}

// TestAssumeIdentityUnauthorized tests error when admin check fails
func TestAssumeIdentityUnauthorized(t *testing.T) {
	ctx := context.Background()

	adminIdentity := Identity{
		Subject:   "user123",
		Provider:  "google",
		SessionID: "user-session",
	}
	ctx = WithIdentityForTest(ctx, adminIdentity)

	service := &impl{
		delegationEnabled: true,
		adminChecker: func(ctx context.Context, identity Identity) (bool, error) {
			return false, nil // Not an admin
		},
	}

	req := &AssumeIdentityRequest{
		Provider: "google",
		Subject:  "user456",
		Reason:   "test",
	}

	_, err := service.AssumeIdentity(ctx, req)
	require.Error(t, err)
	assert.Equal(t, codes.PermissionDenied, errors.Code(err))
	assert.Contains(t, err.Error(), "insufficient permissions")
}

// TestAssumeIdentityAdminCheckerError tests error propagation from admin checker
func TestAssumeIdentityAdminCheckerError(t *testing.T) {
	ctx := context.Background()

	adminIdentity := Identity{
		Subject:   "admin123",
		Provider:  "google",
		SessionID: "admin-session",
	}
	ctx = WithIdentityForTest(ctx, adminIdentity)

	service := &impl{
		delegationEnabled: true,
		adminChecker: func(ctx context.Context, identity Identity) (bool, error) {
			return false, errors.NewC("database error", codes.Internal)
		},
	}

	req := &AssumeIdentityRequest{
		Provider: "google",
		Subject:  "user123",
		Reason:   "test",
	}

	_, err := service.AssumeIdentity(ctx, req)
	require.Error(t, err)
	assert.Equal(t, codes.Internal, errors.Code(err))
	assert.Contains(t, err.Error(), "authorization check failed")
}

// TestAssumeIdentityMissingProvider tests validation of provider field
func TestAssumeIdentityMissingProvider(t *testing.T) {
	ctx := context.Background()

	adminIdentity := Identity{
		Subject:   "admin123",
		Provider:  "google",
		SessionID: "admin-session",
	}
	ctx = WithIdentityForTest(ctx, adminIdentity)

	service := &impl{
		delegationEnabled: true,
		adminChecker: func(ctx context.Context, identity Identity) (bool, error) {
			return true, nil
		},
	}

	req := &AssumeIdentityRequest{
		Provider: "", // Missing provider
		Subject:  "user123",
		Reason:   "test",
	}

	_, err := service.AssumeIdentity(ctx, req)
	require.Error(t, err)
	assert.Equal(t, codes.InvalidArgument, errors.Code(err))
	assert.Contains(t, err.Error(), "subject and provider required")
}

// TestAssumeIdentityMissingSubject tests validation of subject field
func TestAssumeIdentityMissingSubject(t *testing.T) {
	ctx := context.Background()

	adminIdentity := Identity{
		Subject:   "admin123",
		Provider:  "google",
		SessionID: "admin-session",
	}
	ctx = WithIdentityForTest(ctx, adminIdentity)

	service := &impl{
		delegationEnabled: true,
		adminChecker: func(ctx context.Context, identity Identity) (bool, error) {
			return true, nil
		},
	}

	req := &AssumeIdentityRequest{
		Provider: "google",
		Subject:  "", // Missing subject
		Reason:   "test",
	}

	_, err := service.AssumeIdentity(ctx, req)
	require.Error(t, err)
	assert.Equal(t, codes.InvalidArgument, errors.Code(err))
	assert.Contains(t, err.Error(), "subject and provider required")
}

// TestAssumeIdentityMissingReason tests validation when reason is required
func TestAssumeIdentityMissingReason(t *testing.T) {
	ctx := context.Background()

	adminIdentity := Identity{
		Subject:   "admin123",
		Provider:  "google",
		SessionID: "admin-session",
	}
	ctx = WithIdentityForTest(ctx, adminIdentity)

	service := &impl{
		delegationEnabled: true,
		requireReason:     true, // Reason required
		adminChecker: func(ctx context.Context, identity Identity) (bool, error) {
			return true, nil
		},
	}

	req := &AssumeIdentityRequest{
		Provider: "google",
		Subject:  "user123",
		Reason:   "", // Missing reason
	}

	_, err := service.AssumeIdentity(ctx, req)
	require.Error(t, err)
	assert.Equal(t, codes.InvalidArgument, errors.Code(err))
	assert.Contains(t, err.Error(), "reason required")
}

// TestAssumeIdentityReasonOptional tests delegation without reason when not required
func TestAssumeIdentityReasonOptional(t *testing.T) {
	ctx := setupTestContext(t)

	adminIdentity := Identity{
		Subject:   "admin123",
		Provider:  "google",
		SessionID: "admin-session",
		AuthTime:  timeFunc(),
	}
	ctx = WithIdentityForTest(ctx, adminIdentity)

	service := &impl{
		delegationEnabled: true,
		requireReason:     false, // Reason NOT required
		adminChecker: func(ctx context.Context, identity Identity) (bool, error) {
			return true, nil
		},
	}

	req := &AssumeIdentityRequest{
		Provider: "github",
		Subject:  "user456",
		Reason:   "", // Empty reason is OK
	}

	resp, err := service.AssumeIdentity(ctx, req)
	require.NoError(t, err)
	assert.NotEmpty(t, resp.Token)
}

// TestAssumeIdentityWithValidator tests identity validator hook
func TestAssumeIdentityWithValidator(t *testing.T) {
	ctx := setupTestContext(t)

	adminIdentity := Identity{
		Subject:   "admin123",
		Provider:  "google",
		SessionID: "admin-session",
		AuthTime:  timeFunc(),
	}
	ctx = WithIdentityForTest(ctx, adminIdentity)

	t.Run("validator succeeds", func(t *testing.T) {
		service := &impl{
			delegationEnabled: true,
			requireReason:     false,
			adminChecker: func(ctx context.Context, identity Identity) (bool, error) {
				return true, nil
			},
			identityValidator: func(ctx context.Context, provider, subject string) error {
				// Validate that user exists
				if provider == "github" && subject == "user456" {
					return nil // Valid user
				}
				return errors.NewC("user not found", codes.NotFound)
			},
		}

		req := &AssumeIdentityRequest{
			Provider: "github",
			Subject:  "user456",
			Reason:   "test",
		}

		resp, err := service.AssumeIdentity(ctx, req)
		require.NoError(t, err)
		assert.NotEmpty(t, resp.Token)
	})

	t.Run("validator fails", func(t *testing.T) {
		service := &impl{
			delegationEnabled: true,
			requireReason:     false,
			adminChecker: func(ctx context.Context, identity Identity) (bool, error) {
				return true, nil
			},
			identityValidator: func(ctx context.Context, provider, subject string) error {
				return errors.NewC("user suspended", codes.FailedPrecondition)
			},
		}

		req := &AssumeIdentityRequest{
			Provider: "github",
			Subject:  "suspended-user",
			Reason:   "test",
		}

		_, err := service.AssumeIdentity(ctx, req)
		require.Error(t, err)
		assert.Equal(t, codes.InvalidArgument, errors.Code(err))
		assert.Contains(t, err.Error(), "target identity validation failed")
	})
}

// TestAssumeIdentityWithCustomExpiration tests delegation-specific token expiration
func TestAssumeIdentityWithCustomExpiration(t *testing.T) {
	ctx := setupTestContext(t)
	// Override default expiration to 24 hours for this test
	ctx = injectExpiration(24 * time.Hour)(ctx)

	adminIdentity := Identity{
		Subject:   "admin123",
		Provider:  "google",
		SessionID: "admin-session",
		AuthTime:  timeFunc(),
	}
	ctx = WithIdentityForTest(ctx, adminIdentity)

	service := &impl{
		delegationEnabled:    true,
		delegationExpiration: 1 * time.Hour, // Custom shorter expiration
		adminChecker: func(ctx context.Context, identity Identity) (bool, error) {
			return true, nil
		},
	}

	req := &AssumeIdentityRequest{
		Provider: "github",
		Subject:  "user456",
		Reason:   "short-session",
	}

	resp, err := service.AssumeIdentity(ctx, req)
	require.NoError(t, err)
	assert.NotEmpty(t, resp.Token)

	// Parse and verify expiration
	parsed, err := ParseIdentityToken(ctx, resp.Token)
	require.NoError(t, err)

	// Token should expire in about 1 hour (with some tolerance)
	expiresIn := time.Until(parsed.AuthTime.Add(1 * time.Hour))
	assert.Greater(t, expiresIn, 55*time.Minute)
	assert.Less(t, expiresIn, 65*time.Minute)
}

// newDelegationService returns a service on which every identity is an admin,
// so the tests below isolate the checks that run before the admin checker.
func newDelegationService(guards ...DelegationGuard) *impl {
	return &impl{
		delegationEnabled:    true,
		requireReason:        true,
		delegationExpiration: time.Hour,
		adminChecker:         func(context.Context, Identity) (bool, error) { return true, nil },
		delegationGuards:     func() []DelegationGuard { return guards },
	}
}

var delegationTestRequest = &AssumeIdentityRequest{Provider: "google", Subject: "user456", Reason: "support case"}

// AssumeIdentity only accepts a caller whose identity came from a first-party
// identity token. An identity from any other extractor (OAuth access token,
// API key, ...) is refused even when the admin checker approves it: such
// credentials are narrower than a session, and the minted token is not.
func TestAssumeIdentityRequiresFirstPartyIdentity(t *testing.T) {
	admin := Identity{Subject: "admin123", Provider: "google", SessionID: "admin-session", AuthTime: timeFunc()}
	other := func(id Identity) IdentityExtractor {
		return func(context.Context) (Identity, error) { return id, nil }
	}
	notFound := func(context.Context) (Identity, error) { return Identity{}, errors.Mark(ErrNotFound, 0) }
	svc := newDelegationService()

	token := func(t *testing.T, id Identity) string {
		t.Helper()
		tok, err := IdentityToken(setupTestContext(t), id)
		require.NoError(t, err)
		return tok
	}
	withCookie := func(ctx context.Context, tok string) context.Context {
		return metadata.NewIncomingContext(ctx, metadata.Pairs("grpcgateway-cookie", IdentityCookieName(ctx)+"="+tok))
	}
	withBearer := func(ctx context.Context, tok string) context.Context {
		return metadata.NewIncomingContext(ctx, metadata.Pairs("authorization", "Bearer "+tok))
	}
	base := func(t *testing.T, extractors ...IdentityExtractor) context.Context {
		return WithIdentityExtractors(setupTestContext(t), extractors...)
	}

	t.Run("bearer identity token is accepted", func(t *testing.T) {
		ctx := withBearer(base(t, identityFromAuthHeader, identityFromCookie), token(t, admin))
		resp, err := svc.AssumeIdentity(ctx, delegationTestRequest)
		require.NoError(t, err)
		assert.NotEmpty(t, resp.Token)
	})

	t.Run("identity cookie is accepted", func(t *testing.T) {
		ctx := withCookie(base(t, identityFromAuthHeader, identityFromCookie), token(t, admin))
		resp, err := svc.AssumeIdentity(ctx, delegationTestRequest)
		require.NoError(t, err)
		assert.NotEmpty(t, resp.Token)
	})

	t.Run("accepted when another extractor is registered but does not match", func(t *testing.T) {
		ctx := withBearer(base(t, notFound, identityFromAuthHeader, identityFromCookie, notFound), token(t, admin))
		_, err := svc.AssumeIdentity(ctx, delegationTestRequest)
		require.NoError(t, err)
	})

	denied := func(t *testing.T, ctx context.Context) {
		t.Helper()
		resp, err := svc.AssumeIdentity(ctx, delegationTestRequest)
		require.Error(t, err)
		assert.Nil(t, resp)
		assert.Equal(t, codes.PermissionDenied, errors.Code(err), "got %v", err)
		assert.Contains(t, err.Error(), "first-party session")
	}

	t.Run("identity from an appended extractor is denied", func(t *testing.T) {
		// e.g. an API key: no first-party token on the request at all.
		ctx := metadata.NewIncomingContext(
			base(t, identityFromAuthHeader, identityFromCookie, other(admin)),
			metadata.Pairs("authorization", "Bearer opaque-api-key"))
		denied(t, ctx)
	})

	t.Run("identity from a prepended extractor is denied", func(t *testing.T) {
		// e.g. an OAuth access token.
		ctx := metadata.NewIncomingContext(
			base(t, other(admin), identityFromAuthHeader, identityFromCookie),
			metadata.Pairs("authorization", "Bearer opaque-access-token"))
		denied(t, ctx)
	})

	t.Run("other credential plus a first-party cookie for someone else is denied", func(t *testing.T) {
		// The server sees the prepended extractor's identity; a cookie for a
		// different session must not vouch for it.
		cookieUser := Identity{Subject: "someone-else", Provider: "google", SessionID: "other-session", AuthTime: timeFunc()}
		ctx := withCookie(base(t, other(admin), identityFromAuthHeader, identityFromCookie), token(t, cookieUser))
		denied(t, ctx)
	})

	t.Run("other credential plus the same user's cookie is denied", func(t *testing.T) {
		// Same subject and provider, but a different session: still not the
		// identity the first-party token carries.
		viaOther := admin
		viaOther.SessionID = "opaque-token-prefix"
		ctx := withCookie(base(t, other(viaOther), identityFromAuthHeader, identityFromCookie), token(t, admin))
		denied(t, ctx)
	})

	t.Run("invalid first-party token is denied", func(t *testing.T) {
		ctx := metadata.NewIncomingContext(
			base(t, other(admin), identityFromAuthHeader, identityFromCookie),
			metadata.Pairs("authorization", "Bearer not.a.jwt"))
		denied(t, ctx)
	})
}

func TestAssumeIdentityDelegationGuards(t *testing.T) {
	admin := Identity{Subject: "admin123", Provider: "google", SessionID: "admin-session", AuthTime: timeFunc()}
	ctxFor := func(t *testing.T) context.Context { return WithIdentityForTest(setupTestContext(t), admin) }
	pass := func(context.Context) error { return nil }

	t.Run("all guards pass", func(t *testing.T) {
		calls := 0
		count := func(context.Context) error { calls++; return nil }
		resp, err := newDelegationService(count, count).AssumeIdentity(ctxFor(t), delegationTestRequest)
		require.NoError(t, err)
		assert.NotEmpty(t, resp.Token)
		assert.Equal(t, 2, calls)
	})

	t.Run("any failing guard denies, whatever its position", func(t *testing.T) {
		fail := func(context.Context) error { return stderrors.New("nope") }
		for _, guards := range [][]DelegationGuard{{fail}, {fail, pass}, {pass, fail}} {
			resp, err := newDelegationService(guards...).AssumeIdentity(ctxFor(t), delegationTestRequest)
			require.Error(t, err)
			assert.Nil(t, resp)
			assert.Equal(t, codes.PermissionDenied, errors.Code(err), "got %v", err)
		}
	})

	t.Run("an uncoded prefab error is PermissionDenied", func(t *testing.T) {
		fail := func(context.Context) error { return errors.New("nope") }
		_, err := newDelegationService(fail).AssumeIdentity(ctxFor(t), delegationTestRequest)
		require.Error(t, err)
		assert.NotEqual(t, codes.OK, errors.Code(err))
	})

	t.Run("a guard's own code is kept", func(t *testing.T) {
		fail := func(context.Context) error { return errors.NewC("mfa required", codes.FailedPrecondition) }
		_, err := newDelegationService(fail).AssumeIdentity(ctxFor(t), delegationTestRequest)
		assert.Equal(t, codes.FailedPrecondition, errors.Code(err))
	})

	t.Run("guards are consulted before the admin checker", func(t *testing.T) {
		svc := newDelegationService(func(context.Context) error { return errors.NewC("no", codes.PermissionDenied) })
		svc.adminChecker = func(context.Context, Identity) (bool, error) {
			t.Error("admin checker must not run when a guard denies")
			return true, nil
		}
		_, err := svc.AssumeIdentity(ctxFor(t), delegationTestRequest)
		assert.Equal(t, codes.PermissionDenied, errors.Code(err))
	})

	t.Run("guards registered by option and after Init both apply", func(t *testing.T) {
		ctx := logging.With(context.Background(), logging.NewDevLogger())
		var seen []string
		ap := Plugin(
			WithDelegationEnabled(true),
			WithAdminChecker(func(context.Context, Identity) (bool, error) { return true, nil }),
			WithDelegationGuard(func(context.Context) error { seen = append(seen, "option"); return nil }),
		)
		require.NoError(t, ap.Init(ctx, &prefab.Registry{}))
		// A dependent plugin's Init runs after auth's.
		deny := false
		ap.AddDelegationGuard(func(context.Context) error {
			seen = append(seen, "late")
			if deny {
				return errors.NewC("late guard says no", codes.PermissionDenied)
			}
			return nil
		})
		ap.AddDelegationGuard(nil) // ignored

		_, err := ap.authService.AssumeIdentity(ctxFor(t), delegationTestRequest)
		require.NoError(t, err)
		assert.Equal(t, []string{"option", "late"}, seen)

		deny = true
		_, err = ap.authService.AssumeIdentity(ctxFor(t), delegationTestRequest)
		assert.Equal(t, codes.PermissionDenied, errors.Code(err))
	})
}
