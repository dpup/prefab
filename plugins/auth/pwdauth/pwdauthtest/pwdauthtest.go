// Package pwdauthtest provides helpers for testing code that uses the pwdauth
// plugin. Nothing in this package is safe to use in production.
package pwdauthtest

import (
	"crypto/subtle"
	"errors"
)

// ErrMismatch is returned by PlaintextHasher when a password does not match.
var ErrMismatch = errors.New("pwdauthtest: password does not match")

// PlaintextHasher is a pwdauth.Hasher that stores passwords unhashed. It exists
// so tests and examples can use readable fixtures and skip the cost of a real
// password hash. Never use it with real credentials.
type PlaintextHasher struct{}

// Generate returns the password unchanged.
func (PlaintextHasher) Generate(password []byte) ([]byte, error) {
	return password, nil
}

// Compare reports whether the stored value equals the password.
func (PlaintextHasher) Compare(hashedPassword, password []byte) error {
	if subtle.ConstantTimeCompare(hashedPassword, password) != 1 {
		return ErrMismatch
	}
	return nil
}
