// An example using email based magic-link auth.
//
// Edit config.yaml or set EMAIL_FROM, EMAIL_SMTP_USERNAME, and
// EMAIL_SMTP_PASSWORD in your environment
//
// $ go run examples/magiclinkauth/magiclinkauth.go
package main

import (
	"fmt"

	"github.com/dpup/prefab"
	"github.com/dpup/prefab/plugins/auth"
	"github.com/dpup/prefab/plugins/auth/magiclink"
	"github.com/dpup/prefab/plugins/email"
	"github.com/dpup/prefab/plugins/templates"
)

func main() {
	// Initialize the server with the auth, email, and magiclink plugins, this
	// should be enough to request a magic link and authenticate a client as that
	// email account. There is no application logic or persistance.
	s := prefab.New(
		// Example only: sign with random keys that last as long as this process.
		// A real server sets auth.signingKey (PF__AUTH__SIGNING_KEY) and the
		// other signing keys instead, and refuses to start without them.
		prefab.WithEphemeralSigningKeys(),
		prefab.WithPlugin(auth.Plugin()),
		prefab.WithPlugin(email.Plugin()),
		prefab.WithPlugin(templates.Plugin()),
		prefab.WithPlugin(magiclink.Plugin()),
		prefab.WithStaticFiles("/", "./examples/magiclinkauth/static/"),
	)

	fmt.Println("")
	fmt.Println("Request a magic link using:")
	fmt.Println(`curl -X POST -d '{"provider":"magiclink", "creds":{"email": "me@me.com"}}' 'http://localhost:8000/api/auth/login'`)
	fmt.Println("")
	fmt.Println("Or visit http://localhost:8000/ in your browser")
	fmt.Println("")

	// Start the server.
	if err := s.Start(); err != nil {
		fmt.Println(err)
	}
}
