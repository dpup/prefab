package pwdauth

import (
	"context"
	"time"

	"github.com/dpup/prefab/plugins/auth"
	"github.com/google/uuid"
)

type AccountFinder interface {
	// FindAccount looks up a user by their email.
	FindAccount(ctx context.Context, email string) (*Account, error)
}

// PasswordUpdater is an optional interface an AccountFinder can implement to
// let the plugin replace a stored password hash. When it is implemented and the
// configured Hasher reports (via Rehasher) that a hash is outdated, the plugin
// rehashes the password after a successful login and stores the new hash, so
// accounts migrate to the current algorithm and parameters as users sign in.
type PasswordUpdater interface {
	// UpdatePasswordHash replaces the password hash of the account with the
	// given ID, if and only if the stored hash still equals oldHash.
	//
	// The condition is essential. The login that triggered the rehash verified
	// the password against oldHash; if the user has changed their password
	// since, writing newHash would silently restore the previous password.
	// Implement it as a conditional update, for example:
	//
	//	UPDATE accounts SET password_hash = $new WHERE id = $id AND password_hash = $old
	//
	// It is not an error for the condition to fail; return nil.
	UpdatePasswordHash(ctx context.Context, accountID string, oldHash, newHash []byte) error
}

// Account contains minimal information needed by the pwdauth plugin to
// authenticate a user. The application should map it's own user model to this
// via the AccountFinder interface.
type Account struct {
	ID             string
	Email          string
	Name           string
	EmailVerified  bool
	HashedPassword []byte
}

func identityFromAccount(a *Account) auth.Identity {
	return auth.Identity{
		Provider:      ProviderName,
		SessionID:     uuid.NewString(),
		AuthTime:      time.Now(),
		Subject:       a.ID,
		Email:         a.Email,
		EmailVerified: a.EmailVerified,
		Name:          a.Name,
	}
}
