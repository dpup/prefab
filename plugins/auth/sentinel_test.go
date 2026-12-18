package auth

import (
	"context"
	"testing"

	"github.com/dpup/prefab/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

// The delegation checks decorate errors they are handed (ErrNotFound from the
// context, whatever the application's admin checker or identity validator
// returns). None of that may reach the error value itself, which is usually a
// package-level sentinel shared by every request.
func TestDelegationErrorsDoNotMutateSentinels(t *testing.T) {
	appSentinel := errors.NewC("user store unavailable", codes.Unavailable)
	s := &impl{
		delegationEnabled: true,
		adminChecker:      func(context.Context, Identity) (bool, error) { return false, appSentinel },
		identityValidator: func(context.Context, string, string) error { return appSentinel },
	}
	req := &AssumeIdentityRequest{Provider: "google", Subject: "victim", Reason: "x"}

	// No extractor finds an identity, as for an unauthenticated request.
	ctx := context.WithValue(t.Context(), identityExtractorsKey{}, []IdentityExtractor{
		func(context.Context) (Identity, error) { return Identity{}, ErrNotFound },
	})

	var messages []string
	for range 50 {
		_, err := s.validateDelegationRequest(ctx, req)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrNotFound, "still identifiable as ErrNotFound")
		assert.Equal(t, codes.Unauthenticated, errors.Code(err))
		messages = append(messages, err.Error())

		err = s.checkAdminAuthorization(t.Context(), Identity{})
		require.Error(t, err)
		require.ErrorIs(t, err, appSentinel)
		assert.Equal(t, codes.Internal, errors.Code(err))
		messages = append(messages, err.Error())

		_, err = s.createDelegatedIdentity(t.Context(), Identity{}, req)
		require.Error(t, err)
		require.ErrorIs(t, err, appSentinel)
		assert.Equal(t, codes.InvalidArgument, errors.Code(err))
		messages = append(messages, err.Error())
	}

	assert.Equal(t, "identity not found", ErrNotFound.Error())
	assert.Equal(t, codes.Unauthenticated, ErrNotFound.Code())
	assert.Equal(t, "user store unavailable", appSentinel.Error())
	assert.Equal(t, codes.Unavailable, appSentinel.Code(), "the application's sentinel keeps its own code")
	for i := 3; i < len(messages); i++ {
		assert.Equal(t, messages[i-3], messages[i], "messages must not grow from one call to the next")
	}
}
