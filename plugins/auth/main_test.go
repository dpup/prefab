package auth

import (
	"testing"

	"github.com/dpup/prefab"
)

// TestMain opts this package's tests in to ephemeral signing keys, the way an
// application's own test setup would: the repository's sample prefab.yaml sets
// no signing keys and does not carry the opt-in. Tests about key handling turn
// it off again for themselves (see bareConfig).
func TestMain(m *testing.M) {
	if err := prefab.Config.Set("server.ephemeralSigningKeys", true); err != nil {
		panic(err)
	}
	m.Run()
}
