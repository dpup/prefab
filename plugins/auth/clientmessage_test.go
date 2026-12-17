package auth

import (
	"context"
	stderrors "errors"
	"testing"

	"github.com/dpup/prefab/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

// The identity validator is application code. When it fails with an error
// that was not written for clients, re-coding it as InvalidArgument must not
// send its text (here a driver error) to the caller.
func TestIdentityValidatorErrorIsNotSentToClients(t *testing.T) {
	driver := stderrors.New(`pq: relation "users" does not exist`)
	req := &AssumeIdentityRequest{Provider: "google", Subject: "victim", Reason: "x"}

	tests := []struct {
		name      string
		validator error
		want      string
	}{
		{"uncoded prefab error", errors.Errorf("user lookup failed: %v", driver), "target identity validation failed"},
		{"internal prefab error", errors.NewC("user lookup failed: "+driver.Error(), codes.Internal), "target identity validation failed"},
		{"plain error", driver, "target identity validation failed"},
		{"wrapped plain error", errors.Wrap(driver, 0), "target identity validation failed"},
		// A validator can still explain itself, by writing the error for clients.
		{"client-facing error", errors.NewC("user is suspended", codes.FailedPrecondition), "target identity validation failed: user is suspended"},
		{"presentable message", errors.Wrap(driver, 0).WithUserPresentableMessage("No such user"), "No such user"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &impl{identityValidator: func(context.Context, string, string) error { return tt.validator }}
			_, err := s.createDelegatedIdentity(t.Context(), Identity{}, req)
			require.Error(t, err)

			st := errors.ClientStatus(err)
			assert.Equal(t, codes.InvalidArgument, st.Code())
			assert.Equal(t, tt.want, st.Message())
			assert.NotContains(t, st.String(), "pq:")
			assert.NotContains(t, st.String(), "user lookup failed")

			// The log still has everything.
			assert.Contains(t, err.Error(), "target identity validation failed")
			assert.Contains(t, err.Error(), tt.validator.Error())
			require.ErrorIs(t, err, tt.validator)
		})
	}
}
