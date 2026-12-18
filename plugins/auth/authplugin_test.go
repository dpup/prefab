package auth

import (
	"bytes"
	"context"
	"log"
	"strings"
	"testing"
	"time"

	"github.com/dpup/prefab"
	"github.com/dpup/prefab/logging"
	"github.com/dpup/prefab/plugins/storage"
	"github.com/dpup/prefab/plugins/storage/memstore"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPlugin(t *testing.T) {
	p := Plugin(
		WithSigningKey("test-signing-key"),
		WithExpiration(24*time.Hour),
	)
	require.NotNil(t, p)
	assert.Equal(t, PluginName, p.Name())
	assert.Equal(t, [][]byte{[]byte("test-signing-key")}, p.jwtSigningKeys)
	assert.Equal(t, 24*time.Hour, p.jwtExpiration)
	assert.Len(t, p.identityExtractors, 2) // default extractors
}

func TestWithSigningKey(t *testing.T) {
	p := Plugin(
		WithSigningKey("custom-key"),
		WithExpiration(24*time.Hour),
	)
	assert.Equal(t, [][]byte{[]byte("custom-key")}, p.jwtSigningKeys)
	assert.True(t, p.jwtSigningKeySet)
}

func TestWithExpiration(t *testing.T) {
	p := Plugin(
		WithExpiration(48 * time.Hour),
	)
	assert.Equal(t, 48*time.Hour, p.jwtExpiration)
}

func TestWithBlocklist(t *testing.T) {
	bl := NewBlocklist(memstore.New())
	p := Plugin(
		WithBlocklist(bl),
		WithExpiration(24*time.Hour),
	)
	assert.Equal(t, bl, p.blocklist)
}

func TestAuthPluginName(t *testing.T) {
	p := Plugin(WithExpiration(24 * time.Hour))
	assert.Equal(t, "auth", p.Name())
}

func TestAuthPluginOptDeps(t *testing.T) {
	p := Plugin(WithExpiration(24 * time.Hour))
	deps := p.OptDeps()
	assert.Contains(t, deps, storage.PluginName)
}

func TestAuthPluginInit(t *testing.T) {
	t.Run("WithoutStorage", func(t *testing.T) {
		p := Plugin(WithExpiration(24 * time.Hour))
		registry := &prefab.Registry{}

		err := p.Init(t.Context(), registry)
		require.NoError(t, err)
		// Without storage the built-in in-memory blocklist is used.
		assert.IsType(t, &memoryBlocklist{}, p.blocklist)
		assert.Equal(t, p.blocklist, p.activeBlocklist)
	})

	t.Run("WithStorage", func(t *testing.T) {
		p := Plugin(WithExpiration(24 * time.Hour))
		registry := &prefab.Registry{}

		// Register storage plugin
		store := memstore.New()
		storagePlugin := storage.Plugin(store)
		registry.Register(storagePlugin)

		// Need logger in context for Init
		ctx := logging.With(t.Context(), logging.NewDevLogger())
		err := p.Init(ctx, registry)
		require.NoError(t, err)
		assert.IsType(t, &basicBlocklist{}, p.blocklist) // Blocklist should be auto-created
	})

	t.Run("WithExistingBlocklist", func(t *testing.T) {
		bl := NewBlocklist(memstore.New())
		p := Plugin(
			WithBlocklist(bl),
			WithExpiration(24*time.Hour),
		)
		registry := &prefab.Registry{}

		// Even with storage, existing blocklist should be preserved
		store := memstore.New()
		storagePlugin := storage.Plugin(store)
		registry.Register(storagePlugin)

		ctx := logging.With(t.Context(), logging.NewDevLogger())
		err := p.Init(ctx, registry)
		require.NoError(t, err)
		assert.Equal(t, bl, p.blocklist) // Should keep existing blocklist
	})
}

func TestAuthPluginServerOptions(t *testing.T) {
	p := Plugin(
		WithSigningKey("test-key"),
		WithExpiration(24*time.Hour),
	)
	opts := p.ServerOptions()

	// Should return multiple server options
	assert.NotEmpty(t, opts)
	// Verify we have gRPC service, gateway, and config injectors
	assert.GreaterOrEqual(t, len(opts), 5)
}

func TestAddLoginHandler(t *testing.T) {
	p := Plugin(WithExpiration(24 * time.Hour))

	handler := func(ctx context.Context, req *LoginRequest) (*LoginResponse, error) {
		return &LoginResponse{}, nil
	}

	p.AddLoginHandler("test-provider", handler)
	assert.NotNil(t, p.authService.handlers)
	assert.Contains(t, p.authService.handlers, "test-provider")
}

func TestAddIdentityExtractor(t *testing.T) {
	p := Plugin(WithExpiration(24 * time.Hour))
	initialCount := len(p.identityExtractors)

	extractor := func(ctx context.Context) (Identity, error) {
		return Identity{}, ErrNotFound
	}

	p.AddIdentityExtractor(extractor)
	assert.Len(t, p.identityExtractors, initialCount+1)
}

func TestInjectBlocklist(t *testing.T) {
	t.Run("WithBlocklist", func(t *testing.T) {
		bl := NewBlocklist(memstore.New())
		p := Plugin(
			WithBlocklist(bl),
			WithExpiration(24*time.Hour),
		)

		require.NoError(t, p.Init(logging.With(t.Context(), logging.NewDevLogger()), &prefab.Registry{}))
		ctx := p.injectBlocklist(t.Context())

		// Verify blocklist is in context
		extracted, ok := ctx.Value(blocklistKey{}).(Blocklist)
		require.True(t, ok)
		_, err := extracted.Block(ctx, "k", time.Now().Add(time.Hour))
		require.NoError(t, err)
		blocked, err := bl.IsBlocked(ctx, "k")
		require.NoError(t, err)
		assert.True(t, blocked, "the injected blocklist writes to the configured one")
	})

	t.Run("WithoutBlocklist", func(t *testing.T) {
		// Before Init there is no blocklist (and no signing key either).
		p := Plugin(WithExpiration(24 * time.Hour))
		ctx := p.injectBlocklist(t.Context())
		_, ok := ctx.Value(blocklistKey{}).(Blocklist)
		assert.False(t, ok)

		// After Init there always is one.
		require.NoError(t, p.Init(logging.With(t.Context(), logging.NewDevLogger()), &prefab.Registry{}))
		ctx = p.injectBlocklist(t.Context())
		_, ok = ctx.Value(blocklistKey{}).(Blocklist)
		assert.True(t, ok)
	})
}

func TestInjectIdentityExtractors(t *testing.T) {
	p := Plugin(WithExpiration(24 * time.Hour))
	ctx := p.injectIdentityExtractors(t.Context())

	// Verify extractors are in context
	extractors, ok := ctx.Value(identityExtractorsKey{}).([]IdentityExtractor)
	require.True(t, ok)
	assert.Len(t, extractors, 2) // default extractors
}

// captureLog redirects the standard logger for the duration of fn and returns
// what was written.
func captureLog(t *testing.T, fn func()) string {
	t.Helper()
	var buf bytes.Buffer
	orig := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(orig)
	fn()
	return buf.String()
}

// The plugin says, once at startup, when revocation is per-process.
func TestAuthPluginInit_blocklistWarning(t *testing.T) {
	const warning = "built-in in-memory token blocklist"

	tests := []struct {
		name     string
		opts     []AuthOption
		storage  bool
		wantWarn bool
	}{
		{name: "no blocklist, long expiration", opts: []AuthOption{WithExpiration(24 * time.Hour)}, wantWarn: true},
		{name: "no blocklist, short expiration", opts: []AuthOption{WithExpiration(time.Minute)}, wantWarn: true},
		{name: "storage plugin", opts: []AuthOption{WithExpiration(24 * time.Hour)}, storage: true},
		{name: "custom blocklist", opts: []AuthOption{WithExpiration(24 * time.Hour), WithBlocklist(NewBlocklist(memstore.New()))}},
		{name: "explicit memory blocklist", opts: []AuthOption{WithExpiration(24 * time.Hour), WithBlocklist(NewMemoryBlocklist())}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := Plugin(append([]AuthOption{WithSigningKey(testStrongKey)}, tt.opts...)...)
			registry := &prefab.Registry{}
			if tt.storage {
				registry.Register(storage.Plugin(memstore.New()))
			}
			out := captureLog(t, func() {
				require.NoError(t, p.Init(logging.With(t.Context(), logging.NewDevLogger()), registry))
			})
			if tt.wantWarn {
				assert.Contains(t, out, warning)
				assert.Contains(t, out, "lost when it restarts")
				assert.Contains(t, out, "more than one instance")
				assert.Equal(t, 1, strings.Count(out, warning), "logged once")
			} else {
				assert.NotContains(t, out, warning)
			}
			assert.NotNil(t, p.activeBlocklist, "there is always a blocklist")
		})
	}
}
