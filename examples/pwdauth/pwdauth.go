// An example using password auth.
//
// $ go run examples/pwdauth/pwdauth.go
package main

import (
	"context"
	"fmt"

	"github.com/dpup/prefab"
	"github.com/dpup/prefab/errors"
	"github.com/dpup/prefab/plugins/auth"
	"github.com/dpup/prefab/plugins/auth/pwdauth"
	"github.com/dpup/prefab/plugins/auth/pwdauth/pwdauthtest"
	"google.golang.org/grpc/codes"
)

func main() {
	s := prefab.New(
		// Example only: sign with random keys that last as long as this process.
		// A real server sets auth.signingKey (PF__AUTH__SIGNING_KEY) and the
		// other signing keys instead, and refuses to start without them.
		prefab.WithEphemeralSigningKeys(),
		prefab.WithPlugin(auth.Plugin()),
		prefab.WithPlugin(pwdauth.Plugin(
			pwdauth.WithAccountFinder(accountStore{}),
			pwdauth.WithHasher(pwdauthtest.PlaintextHasher{}), // Example only: doesn't hash passwords.
		)),
		prefab.WithStaticFiles("/", "./examples/pwdauth/static/"),
	)

	fmt.Println("")
	fmt.Println("Visit http://localhost:8000/ in your browser")
	fmt.Println("")
	fmt.Println("Then try logging in with one of these email addresses:")
	for _, acc := range testAccounts {
		fmt.Println("  ", acc.Email)
	}
	fmt.Println("")
	fmt.Println("All accounts have the password 'password'.")
	fmt.Println("")

	// Start the server.
	if err := s.Start(); err != nil {
		fmt.Println(err)
	}
}

type accountStore struct{}

func (a accountStore) FindAccount(ctx context.Context, email string) (*pwdauth.Account, error) {
	for _, acc := range testAccounts {
		if acc.Email == email {
			return acc, nil
		}
	}
	return nil, errors.Codef(codes.NotFound, "account not found")
}

var testAccounts = []*pwdauth.Account{
	{
		ID:             "1",
		Email:          "logan@example.com",
		Name:           "Logan",
		EmailVerified:  true,
		HashedPassword: []byte("password"),
	},
	{
		ID:             "2",
		Email:          "scott@example.com",
		Name:           "Scott Summers",
		EmailVerified:  true,
		HashedPassword: []byte("password"),
	},
	{
		ID:             "3",
		Email:          "jean@example.com",
		Name:           "Jean Grey",
		EmailVerified:  true,
		HashedPassword: []byte("password"),
	},
	{
		ID:             "4",
		Email:          "ororo@example.com",
		Name:           "Ororo Munroe",
		EmailVerified:  true,
		HashedPassword: []byte("password"),
	},
	{
		ID:             "5",
		Email:          "kurt@example.com",
		Name:           "Kurt Wagner",
		EmailVerified:  true,
		HashedPassword: []byte("password"),
	},
}
