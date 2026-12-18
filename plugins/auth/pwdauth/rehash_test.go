package pwdauth

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/dpup/prefab/logging"
	"github.com/dpup/prefab/plugins/auth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// updatingStore is an AccountFinder that also implements PasswordUpdater.
type updatingStore struct {
	account   *Account
	updateErr error
	updates   int
	// beforeUpdate, if set, runs at the start of UpdatePasswordHash. Tests use
	// it to simulate another writer changing the account in the meantime.
	beforeUpdate func()
}

func (s *updatingStore) FindAccount(_ context.Context, email string) (*Account, error) {
	if s.account == nil || s.account.Email != email {
		return nil, status.Error(codes.NotFound, "account not found")
	}
	a := *s.account
	return &a, nil
}

// UpdatePasswordHash is a conditional update, as the interface requires.
func (s *updatingStore) UpdatePasswordHash(_ context.Context, accountID string, oldHash, newHash []byte) error {
	if s.beforeUpdate != nil {
		s.beforeUpdate()
	}
	s.updates++
	if s.updateErr != nil {
		return s.updateErr
	}
	if accountID != s.account.ID {
		return errors.New("unexpected account id")
	}
	if string(s.account.HashedPassword) == string(oldHash) {
		s.account.HashedPassword = newHash
	}
	return nil
}

// findOnlyStore hides the PasswordUpdater method.
type findOnlyStore struct{ inner *updatingStore }

func (s findOnlyStore) FindAccount(ctx context.Context, email string) (*Account, error) {
	return s.inner.FindAccount(ctx, email)
}

// testCtx returns a context with a logger, as request contexts have in a
// running server.
func testCtx(t *testing.T) context.Context {
	t.Helper()
	return auth.WithSigningKeyForTest(logging.With(t.Context(), logging.NewDevLogger()))
}

func loginRequest(email, password string) *auth.LoginRequest {
	return &auth.LoginRequest{
		Provider:   ProviderName,
		Creds:      map[string]string{"email": email, "password": password},
		IssueToken: true,
	}
}

func bcryptAccount(t *testing.T, password string) *Account {
	t.Helper()
	hashed, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	require.NoError(t, err)
	return &Account{ID: "user123", Email: "test@example.com", HashedPassword: hashed}
}

func TestLogin_upgradesBcryptHashToArgon2id(t *testing.T) {
	store := &updatingStore{account: bcryptAccount(t, "correct-password")}
	p := Plugin(WithAccountFinder(store))

	// A wrong password never triggers a rehash.
	_, err := p.handleLogin(testCtx(t), loginRequest("test@example.com", "wrong-password"))
	require.Error(t, err)
	assert.Equal(t, 0, store.updates)

	// First successful login upgrades the stored hash.
	_, err = p.handleLogin(testCtx(t), loginRequest("test@example.com", "correct-password"))
	require.NoError(t, err)
	assert.Equal(t, 1, store.updates)
	assert.True(t, strings.HasPrefix(string(store.account.HashedPassword), argon2idPrefix))

	// The upgraded hash verifies the same password, rejects others, and is
	// not rehashed again.
	_, err = p.handleLogin(testCtx(t), loginRequest("test@example.com", "correct-password"))
	require.NoError(t, err)
	assert.Equal(t, 1, store.updates)

	_, err = p.handleLogin(testCtx(t), loginRequest("test@example.com", "wrong-password"))
	require.Error(t, err)
}

func TestLogin_withoutPasswordUpdaterLeavesHashAlone(t *testing.T) {
	inner := &updatingStore{account: bcryptAccount(t, "correct-password")}
	original := inner.account.HashedPassword
	p := Plugin(WithAccountFinder(findOnlyStore{inner}))

	_, err := p.handleLogin(testCtx(t), loginRequest("test@example.com", "correct-password"))
	require.NoError(t, err)
	assert.Equal(t, 0, inner.updates)
	assert.Equal(t, original, inner.account.HashedPassword)
}

func TestLogin_rehashFailureDoesNotFailLogin(t *testing.T) {
	store := &updatingStore{
		account:   bcryptAccount(t, "correct-password"),
		updateErr: errors.New("database unavailable"),
	}
	original := store.account.HashedPassword
	p := Plugin(WithAccountFinder(store))

	resp, err := p.handleLogin(testCtx(t), loginRequest("test@example.com", "correct-password"))
	require.NoError(t, err)
	assert.NotEmpty(t, resp.Token)
	assert.Equal(t, 1, store.updates)
	assert.Equal(t, original, store.account.HashedPassword)
}

func TestLogin_hasherWithoutRehasherNeverUpdates(t *testing.T) {
	store := &updatingStore{account: &Account{ID: "user123", Email: "test@example.com", HashedPassword: []byte("pw")}}
	p := Plugin(WithAccountFinder(store), WithHasher(&countingHasher{}))

	_, err := p.handleLogin(testCtx(t), loginRequest("test@example.com", "pw"))
	require.NoError(t, err)
	assert.Equal(t, 0, store.updates)
}

// countingHasher is a plaintext hasher that records how often it is used. It
// deliberately does not implement Rehasher.
type countingHasher struct {
	compares  int
	generates int
}

func (h *countingHasher) Generate(password []byte) ([]byte, error) {
	h.generates++
	return append([]byte("hash:"), password...), nil
}

func (h *countingHasher) Compare(hashed, password []byte) error {
	h.compares++
	if string(hashed) != string(password) {
		return ErrMismatchedHashAndPassword
	}
	return nil
}

// An unknown email must cost one password comparison, the same as a wrong
// password for a known email. Otherwise response time reveals which emails
// have accounts.
func TestLogin_unknownEmailStillComparesPassword(t *testing.T) {
	store := &updatingStore{account: &Account{ID: "user123", Email: "test@example.com", HashedPassword: []byte("pw")}}

	known := &countingHasher{}
	_, err := Plugin(WithAccountFinder(store), WithHasher(known)).
		handleLogin(testCtx(t), loginRequest("test@example.com", "wrong"))
	require.Error(t, err)
	wrongPasswordErr := err

	unknown := &countingHasher{}
	p := Plugin(WithAccountFinder(store), WithHasher(unknown))
	_, err = p.handleLogin(testCtx(t), loginRequest("nobody@example.com", "wrong"))
	require.Error(t, err)

	assert.Equal(t, 1, known.compares)
	assert.Equal(t, known.compares, unknown.compares, "unknown email must do the same number of comparisons")

	// The two failures are indistinguishable to the caller.
	assert.Equal(t, status.Code(wrongPasswordErr), status.Code(err))
	assert.Equal(t, wrongPasswordErr.Error(), err.Error())

	// The throwaway hash is generated once, not per request.
	_, err = p.handleLogin(testCtx(t), loginRequest("nobody@example.com", "wrong"))
	require.Error(t, err)
	assert.Equal(t, 1, unknown.generates)
	assert.Equal(t, 2, unknown.compares)
}

// No password can match the throwaway hash.
func TestLogin_unknownEmailNeverAuthenticates(t *testing.T) {
	store := &updatingStore{}
	p := Plugin(WithAccountFinder(store))

	for _, password := range []string{"x", "password", strings.Repeat("a", 100)} {
		_, err := p.handleLogin(testCtx(t), loginRequest("nobody@example.com", password))
		require.Error(t, err)
		assert.Equal(t, codes.Unauthenticated, status.Code(err))
	}
}

// The rehash must not undo a password change that lands between verifying the
// old password and storing the upgraded hash. The plugin passes the hash it
// verified against so the store can make the update conditional.
func TestLogin_rehashDoesNotRevertConcurrentPasswordChange(t *testing.T) {
	store := &updatingStore{account: bcryptAccount(t, "old-password")}
	verifiedAgainst := store.account.HashedPassword

	newHash, err := DefaultHasher.Generate([]byte("new-password"))
	require.NoError(t, err)
	store.beforeUpdate = func() {
		// The user changes their password while the login is in flight.
		store.account.HashedPassword = newHash
	}

	p := Plugin(WithAccountFinder(store))
	_, err = p.handleLogin(testCtx(t), loginRequest("test@example.com", "old-password"))
	require.NoError(t, err)
	require.Equal(t, 1, store.updates)
	store.beforeUpdate = nil

	assert.NotEqual(t, verifiedAgainst, store.account.HashedPassword)
	assert.Equal(t, newHash, store.account.HashedPassword, "the concurrent change must win")

	_, err = p.handleLogin(testCtx(t), loginRequest("test@example.com", "new-password"))
	require.NoError(t, err)
	_, err = p.handleLogin(testCtx(t), loginRequest("test@example.com", "old-password"))
	require.Error(t, err)
}

// bcrypt accepts "pw\x00pw" for the hash of "pw" (it repeats short keys with a
// NUL terminator). Rehashing on such a login would replace the user's real
// password with the variant, so the hash must be left alone.
func TestLogin_doesNotRehashAmbiguousBcryptMatch(t *testing.T) {
	store := &updatingStore{account: bcryptAccount(t, "hunter2")}
	original := store.account.HashedPassword
	p := Plugin(WithAccountFinder(store))

	_, err := p.handleLogin(testCtx(t), loginRequest("test@example.com", "hunter2\x00hunter2"))
	if err != nil {
		t.Skip("this bcrypt implementation rejects the NUL-cycled variant; nothing to guard")
	}
	assert.Equal(t, 0, store.updates)
	assert.Equal(t, original, store.account.HashedPassword)

	// The real password still works, and does trigger the upgrade.
	_, err = p.handleLogin(testCtx(t), loginRequest("test@example.com", "hunter2"))
	require.NoError(t, err)
	assert.Equal(t, 1, store.updates)
}

func TestBcryptAmbiguous(t *testing.T) {
	bcryptHash := []byte("$2a$10$abcdefghijklmnopqrstuuJ6eW0mB1bGg1Rk7cQJYQyN0y0y0y0y0")
	argonHash := []byte("$argon2id$v=19$m=64,t=1,p=1$c2FsdHNhbHQ$a2V5a2V5a2V5a2V5a2V5a2V5")

	assert.False(t, bcryptAmbiguous(bcryptHash, []byte("normal password")))
	assert.False(t, bcryptAmbiguous(bcryptHash, []byte(strings.Repeat("a", 72))))
	assert.True(t, bcryptAmbiguous(bcryptHash, []byte(strings.Repeat("a", 73))))
	assert.True(t, bcryptAmbiguous(bcryptHash, []byte("pw\x00pw")))
	// Argon2id has neither limitation.
	assert.False(t, bcryptAmbiguous(argonHash, []byte(strings.Repeat("a", 500))))
	assert.False(t, bcryptAmbiguous(argonHash, []byte("pw\x00pw")))
}
