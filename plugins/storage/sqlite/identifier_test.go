package sqlite

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/dpup/prefab/plugins/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// hostileNames are values that must never reach SQL text as an identifier.
var hostileNames = []string{
	`x"; DROP TABLE prefab_default; --`,
	"x; DROP TABLE prefab_default",
	"x'; DROP TABLE prefab_default; --",
	"x (id TEXT); DROP TABLE prefab_default; --",
	"main.sqlite_master",
	"a b",
	"a-b",
	"a\x00b",
	"caf\u00e9",
	strings.Repeat("a", 64),
}

// named is a model whose storage name is whatever modelName currently holds.
// (The name can not live in the struct: stores filter on every non-zero field.)
type named struct {
	ID    string
	Value string
}

var modelName = "nameds"

func (n named) PK() string { return n.ID }
func (named) Name() string { return modelName }

// useName sets the storage name of named for the rest of the test.
func useName(t *testing.T, name string) {
	t.Helper()
	old := modelName
	modelName = name
	t.Cleanup(func() { modelName = old })
}

// tableCount returns how many tables exist, to show that a rejected identifier
// executed no DDL.
func tableCount(t *testing.T, db *sql.DB) int {
	t.Helper()
	var n int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table'`).Scan(&n))
	return n
}

func TestSafeNew_rejectsHostilePrefix(t *testing.T) {
	for _, prefix := range append([]string{"1starts_with_digit", "2x_", "a$", "main.", `"Quoted"`}, hostileNames...) {
		s, err := SafeNew(":memory:", WithPrefix(prefix))
		require.Error(t, err, "prefix %q", prefix)
		require.ErrorIs(t, err, storage.ErrInvalidIdentifier)
		assert.Contains(t, err.Error(), "WithPrefix", "the error should name the option to fix")
		assert.Nil(t, s)
	}
}

func TestNew_panicsOnHostilePrefix(t *testing.T) {
	defer func() {
		r := recover()
		require.NotNil(t, r, "New must not continue with a hostile prefix")
		msg, ok := r.(string)
		require.True(t, ok, "panic value should be a message, got %T", r)
		assert.Contains(t, msg, "WithPrefix")
		assert.Contains(t, msg, "invalid identifier")
	}()
	New(":memory:", WithPrefix(`x"; DROP TABLE users; --`))
}

func TestSafeNew_acceptsOrdinaryPrefixes(t *testing.T) {
	for _, prefix := range []string{"", "prefab_", "MyApp_", "_x", "a1_"} {
		s, err := SafeNew(":memory:", WithPrefix(prefix))
		require.NoError(t, err, "prefix %q", prefix)
		useName(t, "things")
		require.NoError(t, s.Create(t.Context(), named{ID: "1"}))
		ok, err := s.Exists(t.Context(), "1", named{})
		require.NoError(t, err)
		assert.True(t, ok)
	}
}

func TestInitModel_rejectsHostileModelName(t *testing.T) {
	for _, name := range append([]string{"", "default", "DEFAULT", "Default", "prefab_default", "PREFAB_DEFAULT", "a$b", "tok-ens"}, hostileNames...) {
		s := New(":memory:").(*store)
		before := tableCount(t, s.db)

		useName(t, name)
		err := s.InitModel(named{})
		require.Error(t, err, "model name %q", name)
		require.ErrorIs(t, err, storage.ErrInvalidIdentifier)
		assert.Contains(t, err.Error(), "model name")

		assert.Equal(t, before, tableCount(t, s.db), "no table may be created for %q", name)
		assert.Empty(t, s.tables, "a rejected model must not be registered")
	}
}

// Without InitModel a model lives in the shared table and its name is only
// ever a query parameter, so any name is safe and keeps working.
func TestSharedTable_hostileModelNameIsOnlyData(t *testing.T) {
	ctx := t.Context()
	for _, name := range hostileNames {
		s := New(":memory:").(*store)
		useName(t, name)
		m := named{ID: "1", Value: "v"}
		require.NoError(t, s.Create(ctx, m), "model name %q", name)

		got := named{}
		require.NoError(t, s.Read(ctx, "1", &got))
		assert.Equal(t, "v", got.Value)

		var list []named
		require.NoError(t, s.List(ctx, &list, named{}))
		assert.Len(t, list, 1)

		require.NoError(t, s.Update(ctx, named{ID: "1", Value: "w"}))
		require.NoError(t, s.Delete(ctx, m))
		assert.Equal(t, 1, tableCount(t, s.db), "only the shared table should exist")
	}
}

func TestQuoteIdent(t *testing.T) {
	assert.Equal(t, `"prefab_default"`, quoteIdent("prefab_default"))
	assert.Equal(t, `"MyApp_users"`, quoteIdent("MyApp_users"))
	assert.Equal(t, `"a""; DROP TABLE b; --"`, quoteIdent(`a"; DROP TABLE b; --`))
	// SQLite stops reading a statement at a NUL, silently naming another table.
	assert.PanicsWithValue(t, "sqlite: NUL byte in an SQL identifier", func() { quoteIdent("prefab_users\x00_archive") })
}

// A model registered under the shared table's name was given the shared table
// as its own. Dedicated tables are not filtered by entity type, so it could
// read and delete the rows of every model stored there.
func TestInitModel_sharedTableNameIsReserved(t *testing.T) {
	ctx := t.Context()
	for _, prefix := range []string{"prefab_", "", "App_"} {
		s := New(":memory:", WithPrefix(prefix)).(*store)
		s.db.SetMaxOpenConns(1) // One in-memory database for the whole test.
		require.NoError(t, s.Create(ctx, otherModel{ID: "k1", Value: "another model's row"}))

		for _, name := range []string{"default", "DEFAULT", "Default", prefix + "default", strings.ToUpper(prefix) + "DEFAULT"} {
			useName(t, name)
			err := s.InitModel(named{})
			require.ErrorIs(t, err, storage.ErrInvalidIdentifier, "prefix %q name %q", prefix, name)
			assert.Contains(t, err.Error(), "is reserved")
			assert.Empty(t, s.tables)

			// Not registered, so it is an ordinary tenant of the shared table,
			// filtered by its own entity type.
			got := named{}
			require.ErrorIs(t, s.Read(ctx, "k1", &got), storage.ErrNotFound, "prefix %q name %q read another model's row", prefix, name)
			require.ErrorIs(t, s.Delete(ctx, named{ID: "k1"}), storage.ErrNotFound, "prefix %q name %q deleted another model's row", prefix, name)
			var all []named
			require.NoError(t, s.List(ctx, &all, named{}))
			assert.Empty(t, all)
		}
		ok, err := s.Exists(ctx, "k1", otherModel{})
		require.NoError(t, err)
		assert.True(t, ok, "the other model's row must still be there")
		assert.Equal(t, 1, tableCount(t, s.db))
	}
}

type otherModel struct {
	ID    string
	Value string
}

func (o otherModel) PK() string { return o.ID }

// The start-character rule and the length limit apply to the table name as a
// whole: "2fa_codes" worked behind a prefix in v0.6.2 and still does.
func TestInitModel_validatesPrefixAndNameTogether(t *testing.T) {
	ctx := t.Context()
	s := New(":memory:").(*store)
	s.db.SetMaxOpenConns(1)
	useName(t, "2fa_codes")
	require.NoError(t, s.InitModel(named{}))
	require.NoError(t, s.Create(ctx, named{ID: "1", Value: "v"}))
	var n int
	require.NoError(t, s.db.QueryRow(`SELECT COUNT(*) FROM prefab_2fa_codes`).Scan(&n))
	assert.Equal(t, 1, n)

	bare := New(":memory:", WithPrefix("")).(*store)
	err := bare.InitModel(named{})
	require.ErrorIs(t, err, storage.ErrInvalidIdentifier)
	assert.Contains(t, err.Error(), "starts with a digit")

	useName(t, strings.Repeat("m", storage.MaxIdentifierLength-len("prefab_")))
	require.NoError(t, s.InitModel(named{}))
	useName(t, strings.Repeat("m", storage.MaxIdentifierLength-len("prefab_")+1))
	err = s.InitModel(named{})
	require.ErrorIs(t, err, storage.ErrInvalidIdentifier)
	assert.Contains(t, err.Error(), "64 bytes long")
}

// A model is registered as having its own table only once the table exists.
// Registered first, a failed CREATE TABLE left every later operation on the
// model pointing at a table that was not there.
func TestInitModel_registersOnlyAfterDDLSucceeds(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "x.db")
	s := New(path).(*store)
	useName(t, "widgets")
	require.NoError(t, s.Create(ctx, named{ID: "1", Value: "in the shared table"}))

	// Make the DDL fail.
	require.NoError(t, s.db.Close())
	require.Error(t, s.InitModel(named{}))
	assert.Empty(t, s.tables, "a model whose table could not be created must not be registered")
	table, isDefault := s.tableName(named{})
	assert.True(t, isDefault)
	assert.Equal(t, `"prefab_default"`, table)

	// With the database back, the model still works from the shared table,
	// and registering it then succeeds.
	s2 := New(path).(*store)
	s2.tables = s.tables
	got := named{}
	require.NoError(t, s2.Read(ctx, "1", &got))
	assert.Equal(t, "in the shared table", got.Value)
	require.NoError(t, s2.InitModel(named{}))
	assert.True(t, s2.tables["widgets"])
}

// The driver's own messages are passed on. They can name the file and option
// values from the connection string, which holds no credentials.
func TestSafeNew_openErrors(t *testing.T) {
	_, err := SafeNew(filepath.Join(t.TempDir(), "no-such-dir", "app.db"))
	require.Error(t, err)
	_, err = SafeNew("file:" + filepath.Join(t.TempDir(), "x.db") + "?_txlock=bogus")
	require.ErrorContains(t, err, `unknown _txlock "bogus"`)
}

// Defence in depth: even if validation were bypassed, a hostile identifier is
// confined to a quoted name and can not start a second statement.
func TestQuoting_containsUnvalidatedIdentifiers(t *testing.T) {
	ctx := t.Context()
	const hostile = `x" (id TEXT); DROP TABLE "prefab_default"; --`

	s := New(":memory:").(*store)
	useName(t, "shared")
	require.NoError(t, s.Create(ctx, named{ID: "keep"}))

	// Bypass InitModel's validation.
	s.tables[hostile] = true
	require.NoError(t, s.ensureTable(hostile))
	useName(t, hostile)

	m := named{ID: "1", Value: "v"}
	require.NoError(t, s.Create(ctx, m))
	got := named{}
	require.NoError(t, s.Read(ctx, "1", &got))
	assert.Equal(t, "v", got.Value)

	// The shared table and its row survived.
	useName(t, "shared")
	ok, err := s.Exists(ctx, "keep", named{})
	require.NoError(t, err)
	assert.True(t, ok)
	var name string
	require.NoError(t, s.db.QueryRow(`SELECT name FROM sqlite_master WHERE name LIKE '%DROP%'`).Scan(&name))
	assert.Equal(t, "prefab_"+hostile, name, "the hostile text is one table's (odd) name, nothing more")
}

type legacyUser struct {
	ID    string
	Email string
}

func (u legacyUser) PK() string { return u.ID }

// Tables created by v0.6.x, which did not quote identifiers, must be found by
// the quoting code, including when the prefix has upper-case letters.
func TestLegacyUnquotedTablesStillResolve(t *testing.T) {
	ctx := t.Context()
	// (An empty prefix is not covered: v0.6.x could not create its shared
	// table, because the unquoted name "default" is a syntax error.)
	for _, prefix := range []string{"prefab_", "MyApp_", "UPPER_"} {
		path := filepath.Join(t.TempDir(), "legacy.db")
		db, err := sql.Open("sqlite", path)
		require.NoError(t, err)

		// Exactly the statements v0.6.2 generated.
		_, err = db.Exec(`CREATE TABLE IF NOT EXISTS ` + prefix + `default (
			id TEXT,
			entity_type TEXT,
			value BLOB,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			PRIMARY KEY (id, entity_type)
		);`)
		require.NoError(t, err, "prefix %q", prefix)
		_, err = db.Exec(`CREATE TABLE IF NOT EXISTS ` + prefix + `legacy_users (
			id TEXT,
			value BLOB,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			PRIMARY KEY (id)
		);`)
		require.NoError(t, err)
		_, err = db.Exec(`INSERT INTO `+prefix+`default (id, entity_type, value) VALUES (?, ?, ?)`,
			"1", "things", `{"ID":"1","Value":"shared"}`)
		require.NoError(t, err)
		_, err = db.Exec(`INSERT INTO `+prefix+`legacy_users (id, value) VALUES (?, ?)`,
			"u1", `{"ID":"u1","Email":"a@example.com"}`)
		require.NoError(t, err)
		require.NoError(t, db.Close())

		s, err := SafeNew(path, WithPrefix(prefix))
		require.NoError(t, err)
		require.NoError(t, s.(*store).InitModel(legacyUser{}))
		assert.Equal(t, 2, tableCount(t, s.(*store).db), "existing tables must be reused, not duplicated")

		useName(t, "things")
		shared := named{}
		require.NoError(t, s.Read(ctx, "1", &shared))
		assert.Equal(t, "shared", shared.Value)

		var user legacyUser
		require.NoError(t, s.Read(ctx, "u1", &user))
		assert.Equal(t, "a@example.com", user.Email)

		var users []legacyUser
		require.NoError(t, s.List(ctx, &users, legacyUser{Email: "a@example.com"}))
		assert.Len(t, users, 1)

		require.NoError(t, s.Update(ctx, legacyUser{ID: "u1", Email: "b@example.com"}))
		require.NoError(t, s.Create(ctx, legacyUser{ID: "u2", Email: "c@example.com"}))
		require.NoError(t, s.(*store).db.Close())
	}
}

// Reserved words were a syntax error as unquoted table names; with quoting
// they are ordinary names.
func TestReservedWordTableNames(t *testing.T) {
	ctx := t.Context()
	s := New(":memory:", WithPrefix("")).(*store)
	for _, name := range []string{"order", "select", "table", "group", "index"} {
		useName(t, name)
		m := named{ID: "1", Value: name}
		require.NoError(t, s.InitModel(m), name)
		require.NoError(t, s.Create(ctx, m), name)
		got := named{}
		require.NoError(t, s.Read(ctx, "1", &got))
		assert.Equal(t, name, got.Value)
	}
}

// concModel is stored under a name derived from its value, giving the test
// many distinct models without shared mutable state.
type concModel struct {
	ID string
	N  int
}

func (c concModel) PK() string   { return c.ID }
func (c concModel) Name() string { return fmt.Sprintf("conc_%d", c.N) }

// InitModel may run while requests are being served (plugins register models
// when they are first needed). The set of dedicated tables was an unguarded
// map: a fatal "concurrent map writes" or "concurrent map read and map write".
func TestConcurrentInitModelAndUse(t *testing.T) {
	s := New(":memory:").(*store)
	defer s.db.Close()
	s.db.SetMaxOpenConns(1) // One connection, so that every goroutine sees the same in-memory database.

	const (
		writers = 4
		readers = 4
		models  = 300
	)
	done := make(chan struct{})
	var readersWG, writersWG sync.WaitGroup
	for range readers {
		readersWG.Go(func() {
			for n := 0; ; n++ {
				select {
				case <-done:
					return
				default:
					_, _ = s.tableName(concModel{N: n % (writers * models)})
				}
			}
		})
	}
	for w := range writers {
		writersWG.Go(func() {
			for i := range models {
				m := concModel{ID: fmt.Sprintf("%d-%d", w, i), N: w*models + i}
				if err := s.InitModel(m); err != nil {
					t.Errorf("InitModel: %v", err)
					return
				}
				if i%50 != 0 {
					continue
				}
				if err := s.Upsert(context.Background(), m); err != nil {
					t.Errorf("Upsert: %v", err)
					return
				}
				if ok, err := s.Exists(context.Background(), m.ID, m); err != nil || !ok {
					t.Errorf("Exists = %v, %v", ok, err)
					return
				}
			}
		})
	}
	writersWG.Wait()
	close(done)
	readersWG.Wait()
	assert.Len(t, s.tables, writers*models)
}

type filterModel struct {
	ID   string
	Name string
}

func (f filterModel) PK() string { return f.ID }

func TestBuildListQuery_fieldNamesAreLiterals(t *testing.T) {
	s := New(":memory:").(*store)
	query, params := s.buildListQuery(filterModel{Name: "x' OR '1'='1"})
	// The field name is a fixed literal and the value is a parameter.
	assert.Equal(t, `SELECT value FROM "prefab_default" WHERE entity_type = ? AND json_extract(value, '$.Name') = ?`, query)
	assert.Equal(t, []any{"filter_models", "x' OR '1'='1"}, params)
}
