package auth

import (
	"database/sql"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/dpup/prefab/plugins/storage"
	"github.com/dpup/prefab/plugins/storage/postgres"
	"github.com/dpup/prefab/plugins/storage/sqlite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The statements the v0.7.0 upgrade notes give for deleting blocklist records
// written by 0.6.x. Those records have no expiry, so PurgeExpired keeps them
// for ever. They are safe to delete once every token that was valid at the
// time of the upgrade has expired: the statements keep the last two days,
// which covers the default 24 hour lifetime. Keep these in step with
// docs/security.md.
const (
	legacyCleanupSQLite = `DELETE FROM prefab_blocked_tokens
WHERE json_extract(CAST(value AS TEXT), '$.ExpiresAt') IS NULL
  AND created_at < datetime('now', '-2 days')`

	legacyCleanupPostgres = `DELETE FROM prefab_blocked_tokens
WHERE value->'ExpiresAt' IS NULL
  AND created_at < NOW() - INTERVAL '2 days'`
)

// The documented cleanup removes old records without an expiry, and nothing
// else: not recent ones, and not records written by this version.
func TestBlocklist_legacyCleanupStatements(t *testing.T) {
	type backend struct {
		open    func(t *testing.T) (storage.Store, *sql.DB)
		insert  string
		cleanup string
	}
	backends := map[string]backend{
		"sqlite": {
			open: func(t *testing.T) (storage.Store, *sql.DB) {
				path := filepath.Join(t.TempDir(), "legacy.db")
				store := sqlite.New(path)
				db, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)")
				require.NoError(t, err)
				return store, db
			},
			insert:  `INSERT INTO prefab_blocked_tokens (id, value, created_at) VALUES (?, ?, datetime('now', ?))`,
			cleanup: legacyCleanupSQLite,
		},
	}
	if dsn := os.Getenv("PG_TEST_DSN"); dsn != "" {
		backends["postgres"] = backend{
			open: func(t *testing.T) (storage.Store, *sql.DB) {
				db, err := sql.Open("postgres", dsn)
				require.NoError(t, err)
				_, err = db.ExecContext(t.Context(), `DROP TABLE IF EXISTS prefab_blocked_tokens`)
				require.NoError(t, err)
				store, err := postgres.SafeNew(dsn)
				require.NoError(t, err)
				return store, db
			},
			insert:  `INSERT INTO prefab_blocked_tokens (id, value, created_at) VALUES ($1, $2::jsonb, NOW() + $3::interval)`,
			cleanup: legacyCleanupPostgres,
		}
	}

	for name, b := range backends {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			store, db := b.open(t)
			t.Cleanup(func() { db.Close() })
			// What the auth plugin does at Init when it adopts the storage plugin.
			require.NoError(t, storage.Plugin(store).(*storage.StoragePlugin).InitModel(&BlockedToken{}))
			bl := NewBlocklist(store)

			// Records as 0.6.x wrote them: the key and nothing else.
			for id, days := range map[string]int{"legacy-old": 30, "legacy-recent": 1} {
				_, err := db.ExecContext(ctx, b.insert, id, `{"Key":"`+id+`"}`, "-"+strconv.Itoa(days)+" days")
				require.NoError(t, err)
			}
			// Records written by this version, one of them long ago and long
			// lived, one for a session revoked without a known expiry.
			_, err := bl.Block(ctx, "current", time.Now().Add(time.Hour))
			require.NoError(t, err)
			_, err = bl.Block(ctx, "current-no-expiry", time.Time{})
			require.NoError(t, err)
			_, err = db.ExecContext(ctx, b.insert, "current-old",
				`{"Key":"current-old","ExpiresAt":"2099-01-01T00:00:00Z"}`, "-30 days")
			require.NoError(t, err)

			// The legacy records are honoured, and no purge removes them.
			for _, key := range []string{"legacy-old", "legacy-recent"} {
				blocked, err := bl.IsBlocked(ctx, key)
				require.NoError(t, err)
				require.True(t, blocked, key)
			}
			n, err := bl.(BlocklistPurger).PurgeExpired(ctx)
			require.NoError(t, err)
			require.Zero(t, n)

			res, err := db.ExecContext(ctx, b.cleanup)
			require.NoError(t, err)
			deleted, err := res.RowsAffected()
			require.NoError(t, err)
			assert.Equal(t, int64(1), deleted)

			for key, want := range map[string]bool{
				"legacy-old":        false,
				"legacy-recent":     true,
				"current":           true,
				"current-no-expiry": true,
				"current-old":       true,
			} {
				blocked, err := bl.IsBlocked(ctx, key)
				require.NoError(t, err)
				assert.Equal(t, want, blocked, key)
			}
		})
	}
}
