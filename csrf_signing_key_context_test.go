package prefab

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Plugins derive their own keys from the server's effective CSRF key at Init;
// it must reflect the option, not only the config value.
type csrfKeyProbe struct{ got []byte }

func (p *csrfKeyProbe) Name() string { return "csrf-key-probe" }
func (p *csrfKeyProbe) Init(ctx context.Context, _ *Registry) error {
	p.got = CSRFSigningKeyFromContext(ctx)
	return nil
}

func TestCSRFSigningKeyFromContext(t *testing.T) {
	assert.Nil(t, CSRFSigningKeyFromContext(context.Background()), "no server in the context")

	probe := &csrfKeyProbe{}
	s := New(WithCSRFSigningKey("a-key-set-through-the-option-0123456789"), WithPlugin(probe))
	require.NoError(t, s.plugins.Init(context.WithValue(s.baseContext, ctxKey{}, s)))
	assert.Equal(t, []byte("a-key-set-through-the-option-0123456789"), probe.got)

	// The caller gets a copy.
	probe.got[0] = 'X'
	assert.Equal(t, byte('a'), s.csrfSigningKeys[0][0])
}
