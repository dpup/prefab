package postgres

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"fmt"
	"net"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/dpup/prefab/errors"
	"github.com/dpup/prefab/plugins/storage"
	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// hostileNames are values that must never reach SQL text as an identifier.
var hostileNames = []string{
	`x"; DROP SCHEMA public CASCADE; --`,
	"x; DROP SCHEMA public CASCADE",
	"x'; DROP SCHEMA public CASCADE; --",
	"x (id TEXT); DROP TABLE users; --",
	"pg_catalog.pg_authid",
	"public.users",
	"a b",
	"a-b",
	"a$b",
	"a\x00b",
	"caf\u00e9",
	strings.Repeat("a", 64),
}

// unreachableDSN is syntactically valid. Tests that expect validation to fail
// rely on SafeNew rejecting the options before it tries to connect.
const unreachableDSN = "postgres://user:pass@127.0.0.1:1/db?sslmode=disable&connect_timeout=1"

// named is a model whose storage name is whatever modelName currently holds.
type named struct {
	ID    string
	Value string
}

var modelName = "nameds"

func (n named) PK() string { return n.ID }
func (named) Name() string { return modelName }

func useName(t *testing.T, name string) {
	t.Helper()
	old := modelName
	modelName = name
	t.Cleanup(func() { modelName = old })
}

func TestSafeNew_rejectsHostileSchema(t *testing.T) {
	for _, schema := range append([]string{"", "1starts_with_digit", `"CaseSchema"`}, hostileNames...) {
		s, err := SafeNew(unreachableDSN, WithSchema(schema))
		require.Error(t, err, "schema %q", schema)
		require.ErrorIs(t, err, storage.ErrInvalidIdentifier, "schema %q", schema)
		assert.Contains(t, err.Error(), "postgres.WithSchema", "the error should name the option to fix")
		assert.Nil(t, s)
	}
}

func TestSafeNew_rejectsHostilePrefix(t *testing.T) {
	for _, prefix := range append([]string{"1starts_with_digit", "2x_"}, hostileNames...) {
		s, err := SafeNew(unreachableDSN, WithPrefix(prefix))
		require.Error(t, err, "prefix %q", prefix)
		require.ErrorIs(t, err, storage.ErrInvalidIdentifier, "prefix %q", prefix)
		assert.Contains(t, err.Error(), "WithPrefix", "the error should name the option to fix")
		assert.Nil(t, s)
	}
}

func TestSafeNew_rejectsPrefixTooLongForSharedTable(t *testing.T) {
	// 57 + len("default") = 64 bytes, one more than PostgreSQL keeps.
	_, err := SafeNew(unreachableDSN, WithPrefix(strings.Repeat("p", 57)))
	require.ErrorIs(t, err, storage.ErrInvalidIdentifier)
	assert.Contains(t, err.Error(), "64 bytes")
}

func TestNew_panicsOnHostileOptions(t *testing.T) {
	defer func() {
		r := recover()
		require.NotNil(t, r, "New must not continue with a hostile schema")
		msg, ok := r.(string)
		require.True(t, ok, "panic value should be a message, got %T", r)
		assert.Contains(t, msg, "postgres.WithSchema")
		assert.NotContains(t, msg, "user:pass")
	}()
	New(unreachableDSN, WithSchema(`x"; DROP SCHEMA public CASCADE; --`))
}

func TestValidateConfig_acceptsOrdinaryValues(t *testing.T) {
	for _, tc := range []struct{ schema, prefix string }{
		{"public", "prefab_"},
		{"myapp", ""},
		{"MyApp", "MyApp_"},
		{"_private", "_"},
		{"s1", "t1_"},
		{strings.Repeat("s", 63), strings.Repeat("p", 56)},
	} {
		s := &store{schema: tc.schema, prefix: tc.prefix}
		assert.NoError(t, s.validateConfig(), "%+v", tc)
	}
}

func TestInitModel_rejectsHostileModelName(t *testing.T) {
	for _, name := range append([]string{"", "default", "DEFAULT", "Default", "test_default", "TEST_DEFAULT"}, hostileNames...) {
		s, mock := newMockStore(t) // Prefix "test_".
		s.autoCreateTables = true
		useName(t, name)

		err := s.InitModel(named{})
		require.Error(t, err, "model name %q", name)
		require.ErrorIs(t, err, storage.ErrInvalidIdentifier, "model name %q", name)
		assert.Empty(t, s.tables, "a rejected model must not be registered")
		// sqlmock fails any statement that was not expected, and none were.
		require.NoError(t, mock.ExpectationsWereMet())
		s.db.Close()
	}
}

func TestInitModel_rejectsNameTooLongWithPrefix(t *testing.T) {
	s, mock := newMockStore(t) // Prefix "test_" is 5 bytes.
	defer s.db.Close()
	s.autoCreateTables = true

	useName(t, strings.Repeat("m", 59)) // 64 with the prefix.
	err := s.InitModel(named{})
	require.ErrorIs(t, err, storage.ErrInvalidIdentifier)
	assert.Contains(t, err.Error(), "64 bytes")
	assert.Empty(t, s.tables)
	require.NoError(t, mock.ExpectationsWereMet())

	// Registration without auto-creation is checked too.
	s.autoCreateTables = false
	require.ErrorIs(t, s.InitModel(named{}), storage.ErrInvalidIdentifier)

	useName(t, strings.Repeat("m", 58)) // Exactly 63.
	require.NoError(t, s.InitModel(named{}))
}

func TestQuoteIdent(t *testing.T) {
	assert.Equal(t, `"public"`, quoteIdent("public"))
	assert.Equal(t, `"prefab_default"`, quoteIdent("prefab_default"))
	// Lower-cased, as PostgreSQL folds an unquoted identifier.
	assert.Equal(t, `"myapp_users"`, quoteIdent("MyApp_Users"))
	// Quotes doubled: the result is always a single identifier.
	assert.Equal(t, `"a""; drop table b; --"`, quoteIdent(`a"; DROP TABLE b; --`))
	// The driver would cut the name at a NUL, silently naming another table.
	assert.PanicsWithValue(t, "postgres: NUL byte in an SQL identifier", func() { quoteIdent("prefab_users\x00_archive") })
}

// The start-character rule and the length limit apply to the table name as a
// whole, so names that only work behind a prefix (as they did in v0.6.2) are
// still accepted, and are refused without one.
func TestInitModel_validatesPrefixAndNameTogether(t *testing.T) {
	s, _ := newMockStore(t) // Prefix "test_", no auto-creation.
	defer s.db.Close()
	useName(t, "2fa_codes")
	require.NoError(t, s.InitModel(named{}))
	table, isDefault := s.tableName(named{})
	assert.False(t, isDefault)
	assert.Equal(t, `"public"."test_2fa_codes"`, table)

	s.prefix = ""
	s.tables = map[string]bool{}
	err := s.InitModel(named{})
	require.ErrorIs(t, err, storage.ErrInvalidIdentifier)
	assert.Contains(t, err.Error(), "starts with a digit")
	assert.Empty(t, s.tables)
}

// A model is registered as having its own table only once the table exists.
// Registered first, a failed CREATE TABLE left every later operation on the
// model pointing at a table that was not there.
func TestInitModel_registersOnlyAfterDDLSucceeds(t *testing.T) {
	s, mock := newMockStore(t)
	defer s.db.Close()
	s.autoCreateTables = true
	useName(t, "widgets")

	mock.ExpectExec("CREATE SCHEMA").WillReturnError(fmt.Errorf("permission denied"))
	require.Error(t, s.InitModel(named{}))
	assert.Empty(t, s.tables, "a model whose table could not be created must not be registered")
	table, isDefault := s.tableName(named{})
	assert.True(t, isDefault)
	assert.Equal(t, `"public"."test_default"`, table)

	// Fails at a later statement: still not registered.
	mock.ExpectExec("CREATE SCHEMA").WillReturnResult(sqlmock.NewResult(0, 0))
	mock.ExpectExec("CREATE TABLE").WillReturnError(fmt.Errorf("disk full"))
	require.Error(t, s.InitModel(named{}))
	assert.Empty(t, s.tables)

	for range 5 {
		mock.ExpectExec(".*").WillReturnResult(sqlmock.NewResult(0, 0))
	}
	require.NoError(t, s.InitModel(named{}))
	assert.True(t, s.tables["widgets"])
	require.NoError(t, mock.ExpectationsWereMet())
}

// Existing deployments have tables created from unquoted, and therefore
// lower-cased, identifiers. The names the store now generates must be the
// names PostgreSQL derived from the v0.6.x statements.
func TestGeneratedNamesMatchUnquotedFolding(t *testing.T) {
	for _, tc := range []struct {
		schema, prefix, model string
		wantTable             string
		wantIndex             string
		wantTrigger           string
	}{
		{"public", "prefab_", "blocked_tokens",
			`"public"."prefab_blocked_tokens"`, `"idx_prefab_blocked_tokens_value"`, `"update_prefab_blocked_tokens_timestamp"`},
		{"MyApp", "MyApp_", "Cars",
			`"myapp"."myapp_cars"`, `"idx_myapp_cars_value"`, `"update_myapp_cars_timestamp"`},
		{"custom_schema", "", "users",
			`"custom_schema"."users"`, `"idx_users_value"`, `"update_users_timestamp"`},
	} {
		s := &store{schema: tc.schema, prefix: tc.prefix, tables: map[string]bool{tc.model: true}}
		useName(t, tc.model)

		table, isDefault := s.tableName(named{})
		assert.False(t, isDefault)
		assert.Equal(t, tc.wantTable, table)
		assert.Equal(t, tc.wantIndex, s.derived("idx_", tc.model, "_value"))
		assert.Equal(t, tc.wantTrigger, s.derived("update_", tc.model, "_timestamp"))

		// What v0.6.x wrote, folded the way PostgreSQL folds it, is the same
		// name with the quotes removed.
		legacy := strings.ToLower(tc.schema + "." + tc.prefix + tc.model)
		assert.Equal(t, legacy, strings.ReplaceAll(table, `"`, ""))
	}
}

// recordingStore returns a store whose statements are all accepted and
// recorded, for inspecting generated SQL without a database.
func recordingStore(t *testing.T) (*store, sqlmock.Sqlmock, *[]string) {
	t.Helper()
	var mu sync.Mutex
	var statements []string
	db, mock, err := sqlmock.New(sqlmock.QueryMatcherOption(sqlmock.QueryMatcherFunc(
		func(_, actual string) error {
			mu.Lock()
			defer mu.Unlock()
			statements = append(statements, actual)
			return nil
		})))
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	mock.MatchExpectationsInOrder(false)
	return &store{db: db, schema: "public", prefix: "prefab_", tables: map[string]bool{}}, mock, &statements
}

var quotedIdentifier = regexp.MustCompile(`"(?:[^"]|"")*"`)

// Defence in depth: a store whose identifiers bypassed validation still only
// ever emits them inside quoted identifiers, in every statement it generates.
func TestQuoting_containsUnvalidatedIdentifiers(t *testing.T) {
	const payload = `DROP SCHEMA public CASCADE`
	hostile := `x"; ` + payload + `; --`

	s, mock, statements := recordingStore(t)
	s.schema = hostile
	s.prefix = hostile
	s.tables[hostile] = true
	useName(t, hostile)

	for range 11 { // Six statements for the shared table, five for a dedicated one.
		mock.ExpectExec("ddl").WillReturnResult(sqlmock.NewResult(0, 0))
	}
	require.NoError(t, s.ensureDefaultTable())
	require.NoError(t, s.ensureTable(hostile))

	ctx := t.Context()
	m := named{ID: "1", Value: "v"}
	for _, upsert := range []bool{false, true} {
		mock.ExpectBegin()
		mock.ExpectPrepare("dml").ExpectExec().WillReturnResult(sqlmock.NewResult(0, 1))
		mock.ExpectCommit()
		require.NoError(t, s.insert(ctx, upsert, m))
	}
	mock.ExpectBegin()
	mock.ExpectPrepare("dml").ExpectExec().WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectCommit()
	require.NoError(t, s.Update(ctx, m))
	mock.ExpectQuery("dml").WillReturnRows(sqlmock.NewRows([]string{"value"}).AddRow(`{"ID":"1"}`))
	require.NoError(t, s.Read(ctx, "1", &named{}))
	mock.ExpectQuery("dml").WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(1))
	_, err := s.Exists(ctx, "1", m)
	require.NoError(t, err)
	mock.ExpectQuery("dml").WillReturnRows(sqlmock.NewRows([]string{"value"}))
	var list []named
	require.NoError(t, s.List(ctx, &list, named{Value: "v"}))
	mock.ExpectPrepare("dml").ExpectExec().WillReturnResult(sqlmock.NewResult(0, 1))
	require.NoError(t, s.Delete(ctx, m))

	// The same again for the shared table.
	delete(s.tables, hostile)
	for _, upsert := range []bool{false, true} {
		mock.ExpectBegin()
		mock.ExpectPrepare("dml").ExpectExec().WillReturnResult(sqlmock.NewResult(0, 1))
		mock.ExpectCommit()
		require.NoError(t, s.insert(ctx, upsert, m))
	}
	mock.ExpectQuery("dml").WillReturnRows(sqlmock.NewRows([]string{"value"}))
	require.NoError(t, s.List(ctx, &list, named{Value: "v"}))

	require.NoError(t, mock.ExpectationsWereMet())
	require.GreaterOrEqual(t, len(*statements), 20)
	for _, stmt := range *statements {
		require.Contains(t, stmt, "drop schema public cascade", "expected the (lower-cased) identifier in: %s", stmt)
		outside := quotedIdentifier.ReplaceAllString(stmt, `"…"`)
		assert.NotContains(t, strings.ToLower(outside), "drop schema",
			"identifier escaped its quotes in: %s", stmt)
		assert.NotContains(t, outside, "--", "identifier escaped its quotes in: %s", stmt)
	}
}

// Every statement the store generates refers to its tables, indexes, triggers
// and schema by quoted lower-case name, and never by a bare one.
func TestGeneratedSQLQuotesEveryIdentifier(t *testing.T) {
	s, mock, statements := recordingStore(t)
	s.schema = "MySchema"
	s.prefix = "My_"
	for range 11 { // Six statements for the shared table, five for a dedicated one.
		mock.ExpectExec("ddl").WillReturnResult(sqlmock.NewResult(0, 0))
	}
	require.NoError(t, s.ensureDefaultTable())
	require.NoError(t, s.ensureTable("Things"))
	require.NoError(t, mock.ExpectationsWereMet())

	all := strings.Join(*statements, "\n")
	for _, want := range []string{
		`CREATE SCHEMA IF NOT EXISTS "myschema";`,
		`CREATE TABLE IF NOT EXISTS "myschema"."my_default" (`,
		`CREATE TABLE IF NOT EXISTS "myschema"."my_things" (`,
		`CREATE INDEX IF NOT EXISTS "idx_my_default_entity_type"`,
		`CREATE INDEX IF NOT EXISTS "idx_my_default_value"`,
		`CREATE INDEX IF NOT EXISTS "idx_my_things_value"`,
		`CREATE OR REPLACE FUNCTION "myschema".update_timestamp()`,
		`DROP TRIGGER IF EXISTS "update_my_default_timestamp"`,
		`CREATE TRIGGER "update_my_things_timestamp"`,
		`BEFORE UPDATE ON "myschema"."my_things"`,
		`EXECUTE FUNCTION "myschema".update_timestamp();`,
	} {
		assert.Contains(t, all, want)
	}
	bare := quotedIdentifier.ReplaceAllString(all, "")
	for _, ident := range []string{"myschema", "MySchema", "my_", "My_", "things", "Things"} {
		assert.NotContains(t, bare, ident, "identifier used outside quotes")
	}
}

type filterValueModel struct {
	ID   string
	Name string
}

func (f filterValueModel) PK() string { return f.ID }

func TestBuildListQuery_fieldNamesAreLiteralsAndValuesAreParameters(t *testing.T) {
	s := &store{schema: "public", prefix: "prefab_", tables: map[string]bool{}}
	query, args := s.buildListQuery(filterValueModel{Name: "x' OR '1'='1"})
	assert.Equal(t, `SELECT value FROM "public"."prefab_default" WHERE entity_type = $1 AND value->>'Name' = $2`, query)
	assert.Equal(t, []any{"filter_value_models", "x' OR '1'='1"}, args)
}

// The set of dedicated tables is read by every operation and written by
// InitModel; unguarded, that is a fatal concurrent map access.
func TestConcurrentInitModelAndTableName(t *testing.T) {
	s := &store{schema: "public", prefix: "prefab_", tables: map[string]bool{}}
	const (
		writers = 4
		readers = 4
		models  = 2000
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
				// autoCreateTables is off, so InitModel only registers.
				if err := s.InitModel(concModel{N: w*models + i}); err != nil {
					t.Errorf("InitModel: %v", err)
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

type concModel struct {
	ID string
	N  int
}

func (c concModel) PK() string   { return c.ID }
func (c concModel) Name() string { return fmt.Sprintf("conc_%d", c.N) }

// secretDSNs are connection strings that fail in different ways. Each embeds
// the marker "S3cr3t" in its password. Some do not parse (net/url quotes the
// whole URL, lib/pq quotes the token it choked on). Others are malformed but
// parse: an unescaped '@', '?', '#' or space in the password makes the rest of
// the password a host name, a database name or an option name, which the
// resolver, the server or the driver then quotes in its error.
var secretDSNs = []string{
	"postgres://bob:S3cr3tPW@localhost:notaport/db",
	"postgres://bob:S3cr3t%zzPW@localhost/db",
	"postgres://bob:S3cr3tPW@local host/db",
	"postgres://bob:S3cr3tPW@[::1/db",
	"postgres://bob:S3cr3tPW@localhost:1/db?sslmode=bogus",
	"postgres://bob:S3cr3tPW@localhost:1/db?connect_timeout=S3cr3tPW",
	"postgres://bob:S3cr3tPW@127.0.0.1:1/db?sslmode=disable&connect_timeout=1",
	"postgres://bob:S3cr3t%40PW@127.0.0.1:1/db?sslmode=disable&connect_timeout=1",
	"host=127.0.0.1 port=1 user=bob password=S3cr3tPW dbname=x sslmode=disable connect_timeout=1",
	"host=localhost port=1 user=bob password='S3cr3t PW dbname=x",
	"host=localhost port=abc user=bob password=S3cr3tPW",
	"host=localhost user=bob password=S3cr3tPW bogus",
	"host=localhost user=bob password=pass S3cr3tPW", // Unquoted space splits the password.
	"host=localhost user=bob password=S3cr3tPW sslmode=S3cr3tPW",
	"user=bob password=S3cr3tPW port=S3cr3tPW",
	"S3cr3tPW",
	// Malformed but parseable: the tail of the password becomes the host.
	"postgres://bob:hunter2@S3cr3tTail.invalid/moreS3cr3t@db.internal.invalid/app?connect_timeout=3",
	"postgres://bob:hunter2@S3cr3tTail.invalid?x@db.internal.invalid/app?connect_timeout=3",
	"postgres://bob:hunter2@S3cr3tTail.invalid#9@db.internal.invalid/app",
	// ... an option name, or the database name.
	"host=127.0.0.1 port=1 user=bob dbname=x sslmode=disable connect_timeout=1 password=pw S3cr3t=Tail",
	"host=127.0.0.1 port=1 user=bob sslmode=disable connect_timeout=1 password=pw dbname=S3cr3tTail",
	"postgres://bob:pw@127.0.0.1:1/x?sslmode=disable&connect_timeout=1&options=-c%20S3cr3t.x%3D1",
	"postgres://bob:pw@127.0.0.1:1/x?sslmode=require&connect_timeout=1&sslpassword=S3cr3tKey&sslkey=/nonexistent/k&sslcert=/nonexistent/c",
	"postgres://bob@127.0.0.1:1/x?sslmode=disable&connect_timeout=1&passfile=/nonexistent/S3cr3tDir/pgpass",
}

// fixedConnectMessage matches the whole of a ConnectError's message: a stage,
// a category from the fixed list, and the note. Nothing else can appear.
var fixedConnectMessage = regexp.MustCompile(`^(failed to connect to PostgreSQL|failed to initialize PostgreSQL storage \(connected, but could not create the schema and shared table\)): ` +
	`(invalid connection string|could not resolve host|connection refused|timed out|network error|authentication failed|database does not exist|permission denied|TLS error|other) ` +
	`\(driver detail withheld because it can contain credentials; see postgres\.ConnectError\.Unredacted\)$`)

// requireSealed asserts that err is a ConnectError whose every rendering is
// the fixed message, and returns it.
func requireSealed(t *testing.T, err error, context string) *ConnectError {
	t.Helper()
	require.Error(t, err, context)
	var ce *ConnectError
	require.ErrorAs(t, err, &ce, context)
	for _, text := range []string{
		err.Error(),
		fmt.Sprintf("%v", err),
		fmt.Sprintf("%+v", err),
		fmt.Sprintf("%s", err),
		strings.Trim(fmt.Sprintf("%q", err), `"`),
	} {
		require.Regexp(t, fixedConnectMessage, text, context)
	}
	// %#v and reflection-based printers do not reach the cause either.
	for _, text := range []string{fmt.Sprintf("%#v", err), fmt.Sprintf("%#v", *ce), fmt.Sprintf("%+v", *ce)} {
		assert.NotContains(t, text, "S3cr3t", context)
		assert.NotContains(t, text, "hunter2", context)
	}
	require.NoError(t, errors.Unwrap(err), "the driver error must not be reachable by unwrapping (%s)", context)
	assert.Regexp(t, fixedConnectMessage, "failed to connect to PostgreSQL: "+ce.Category()+
		" (driver detail withheld because it can contain credentials; see postgres.ConnectError.Unredacted)")
	return ce
}

func TestSafeNew_errorsContainNoDriverTextAndNoDSN(t *testing.T) {
	t.Setenv("PGPASSWORD", "")
	for _, dsn := range secretDSNs {
		s, err := SafeNew(dsn)
		assert.Nil(t, s)
		ce := requireSealed(t, err, dsn)
		// The detail is still there for a developer who asks for it.
		require.Error(t, ce.Unredacted(), "dsn %q", dsn)
		assert.NotRegexp(t, fixedConnectMessage, ce.Unredacted().Error())
	}
}

func TestNew_panicContainsNoDriverTextAndNoDSN(t *testing.T) {
	t.Setenv("PGPASSWORD", "")
	for _, dsn := range secretDSNs {
		func() {
			defer func() {
				r := recover()
				require.NotNil(t, r, "dsn %q", dsn)
				msg, ok := r.(string)
				require.True(t, ok, "panic value should be a message, got %T", r)
				assert.Regexp(t, fixedConnectMessage, msg, "dsn %q", dsn)
			}()
			New(dsn)
		}()
	}
}

// The category is all a caller gets, so it has to be right for the failures
// that can be told apart without reading the driver's text.
func TestSafeNew_errorCategories(t *testing.T) {
	t.Setenv("PGPASSWORD", "")
	for dsn, want := range map[string]string{
		"postgres://bob:S3cr3tPW@localhost:notaport/db":                               categoryInvalidConnString,
		"host=localhost port=abc user=bob password=S3cr3tPW":                          categoryInvalidConnString,
		"postgres://bob:S3cr3tPW@localhost:1/db?sslmode=bogus":                        categoryInvalidConnString,
		"postgres://bob:S3cr3tPW@127.0.0.1:1/db?sslmode=disable&connect_timeout=1":    categoryRefused,
		"postgres://bob:hunter2@S3cr3tTail.invalid#9@db.internal.invalid/app":         categoryResolve,
		"postgres://bob:pw@no-such-host.invalid/db?sslmode=disable&connect_timeout=3": categoryResolve,
	} {
		_, err := SafeNew(dsn)
		ce := requireSealed(t, err, dsn)
		assert.Equal(t, want, ce.Category(), "dsn %q (driver said: %v)", dsn, ce.Unredacted())
	}
}

func TestClassify(t *testing.T) {
	for name, tc := range map[string]struct {
		err  error
		want string
	}{
		"wrong password":    {&pq.Error{Code: "28P01", Message: `password authentication failed for user "S3cr3t"`}, categoryAuth},
		"no pg_hba entry":   {&pq.Error{Code: "28000", Message: `no pg_hba.conf entry for host`}, categoryAuth},
		"missing database":  {&pq.Error{Code: "3D000", Message: `database "S3cr3t" does not exist`}, categoryNoDatabase},
		"permission":        {fmt.Errorf("failed to create schema: %w", &pq.Error{Code: "42501", Message: "permission denied for database S3cr3t"}), categoryPermission},
		"unknown parameter": {&pq.Error{Code: "42704", Message: `unrecognized configuration parameter "S3cr3t"`}, categoryOther},
		"dns":               {&net.OpError{Op: "dial", Err: &net.DNSError{Err: "no such host", Name: "S3cr3t.invalid", IsNotFound: true}}, categoryResolve},
		"refused":           {&net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}, categoryRefused},
		"deadline":          {fmt.Errorf("dial: %w", context.DeadlineExceeded), categoryTimeout},
		"io timeout":        {&net.OpError{Op: "read", Err: os.ErrDeadlineExceeded}, categoryTimeout},
		"reset":             {&net.OpError{Op: "read", Err: os.NewSyscallError("read", syscall.ECONNRESET)}, categoryNetwork},
		"ssl off on server": {pq.ErrSSLNotSupported, categoryTLS},
		"unknown authority": {fmt.Errorf("tls: %w", x509.UnknownAuthorityError{}), categoryTLS},
		"hostname mismatch": {x509.HostnameError{Host: "S3cr3t.invalid"}, categoryTLS},
		"expired":           {x509.CertificateInvalidError{Reason: x509.Expired}, categoryTLS},
		"verification":      {&tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}}, categoryTLS},
		"not tls":           {tls.RecordHeaderError{Msg: "first record does not look like a TLS handshake"}, categoryTLS},
		"something else":    {fmt.Errorf("S3cr3t"), categoryOther},
		"missing key file":  {&os.PathError{Op: "open", Path: "/S3cr3t/key.pem", Err: syscall.ENOENT}, categoryOther},
	} {
		t.Run(name, func(t *testing.T) {
			ce := newConnectError(stageSchema, tc.err)
			assert.Equal(t, tc.want, ce.Category())
			requireSealed(t, ce, name)
			assert.Equal(t, tc.err, ce.Unredacted())
		})
	}
}

// With a live database: the failures that need a server to produce, and the
// reviewer's connection strings whose leak depended on reaching one.
func TestPostgresStore_connectErrors(t *testing.T) {
	dsn := os.Getenv("PG_TEST_DSN")
	if dsn == "" {
		t.Skip("PostgreSQL tests skipped. Set PG_TEST_DSN env var to enable.")
	}
	t.Setenv("PGPASSWORD", "")
	u, err := url.Parse(dsn)
	require.NoError(t, err)
	password, _ := u.User.Password()
	hostPort := "host=" + u.Hostname() + " port=" + u.Port() + " user=" + u.User.Username() + " sslmode=disable"
	with := func(mutate func(*url.URL)) string {
		c := *u
		mutate(&c)
		return c.String()
	}

	for name, tc := range map[string]struct{ dsn, want string }{
		"wrong password":                   {with(func(c *url.URL) { c.User = url.UserPassword(u.User.Username(), "S3cr3t-wrong") }), categoryAuth},
		"password with special characters": {with(func(c *url.URL) { c.User = url.UserPassword(u.User.Username(), "S3cr3t@/:? x") }), categoryAuth},
		"one-character password":           {with(func(c *url.URL) { c.User = url.UserPassword(u.User.Username(), "a") }), categoryAuth},
		"missing database":                 {with(func(c *url.URL) { c.Path = "/S3cr3t_no_such_db" }), categoryNoDatabase},
		"password tail parsed as dbname":   {hostPort + " password=" + password + " dbname=S3cr3tTail", categoryNoDatabase},
		"password tail parsed as option":   {hostPort + " dbname=" + strings.TrimPrefix(u.Path, "/") + " password=" + password + " S3cr3t=Tail", categoryOther},
		"server has no TLS":                {with(func(c *url.URL) { q := c.Query(); q.Set("sslmode", "require"); c.RawQuery = q.Encode() }), categoryTLS},
	} {
		t.Run(name, func(t *testing.T) {
			s, err := SafeNew(tc.dsn)
			assert.Nil(t, s)
			ce := requireSealed(t, err, name)
			assert.Equal(t, tc.want, ce.Category(), "driver said: %v", ce.Unredacted())
		})
	}

	t.Run("schema creation failure is sealed too", func(t *testing.T) {
		db, err := sql.Open("postgres", dsn)
		require.NoError(t, err)
		defer db.Close()
		_, err = db.Exec(`DROP ROLE IF EXISTS s3cr3t_limited; CREATE ROLE s3cr3t_limited LOGIN PASSWORD 'S3cr3tPW'`)
		require.NoError(t, err)
		t.Cleanup(func() { db.Exec(`DROP ROLE IF EXISTS s3cr3t_limited`) })

		limited := with(func(c *url.URL) { c.User = url.UserPassword("s3cr3t_limited", "S3cr3tPW") })
		s, err := SafeNew(limited, WithSchema("s3cr3t_schema"))
		assert.Nil(t, s)
		ce := requireSealed(t, err, "limited role")
		assert.Equal(t, categoryPermission, ce.Category(), "driver said: %v", ce.Unredacted())
		assert.Contains(t, err.Error(), "could not create the schema and shared table")
	})
}

// With a live database: a model named after the shared table is refused, in
// any case, and can not reach another model's rows.
func TestPostgresStore_sharedTableNameIsReserved(t *testing.T) {
	dsn := os.Getenv("PG_TEST_DSN")
	if dsn == "" {
		t.Skip("PostgreSQL tests skipped. Set PG_TEST_DSN env var to enable.")
	}
	ctx := t.Context()
	db, err := sql.Open("postgres", dsn)
	require.NoError(t, err)
	defer db.Close()
	_, err = db.Exec(`DROP SCHEMA IF EXISTS reserved_test CASCADE`)
	require.NoError(t, err)
	t.Cleanup(func() { db.Exec(`DROP SCHEMA IF EXISTS reserved_test CASCADE`) })

	for _, prefix := range []string{"prefab_", "", "App_"} {
		s, err := SafeNew(dsn, WithSchema("reserved_test"), WithPrefix(prefix))
		require.NoError(t, err)
		st := s.(*store)
		require.NoError(t, s.Upsert(ctx, otherModel{ID: "k1", Value: "another model's row"}))

		for _, name := range []string{"default", "DEFAULT", "Default", prefix + "default", strings.ToUpper(prefix) + "DEFAULT"} {
			useName(t, name)
			err := st.InitModel(named{})
			require.ErrorIs(t, err, storage.ErrInvalidIdentifier, "prefix %q name %q", prefix, name)
			assert.Contains(t, err.Error(), "is reserved")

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
		st.db.Close()
	}
}

type otherModel struct {
	ID    string
	Value string
}

func (o otherModel) PK() string { return o.ID }

// With a live database, show that tables created by the exact statements
// v0.6.x generated (unquoted, so folded to lower case by PostgreSQL) are the
// tables the quoting code reads and writes, including for mixed-case options.
func TestPostgresStore_legacyUnquotedTables(t *testing.T) {
	dsn := os.Getenv("PG_TEST_DSN")
	if dsn == "" {
		t.Skip("PostgreSQL tests skipped. Set PG_TEST_DSN env var to enable.")
	}
	ctx := t.Context()
	db, err := sql.Open("postgres", dsn)
	require.NoError(t, err)
	defer db.Close()

	for _, tc := range []struct{ schema, prefix, model string }{
		{"legacy_schema", "legacy_", "legacy_users"},
		{"LegacyMixed", "MyApp_", "LegacyUsers"},
		{"LEGACY_UPPER", "", "USERS"},
	} {
		t.Run(tc.schema, func(t *testing.T) {
			lower := strings.ToLower(tc.schema)
			_, err := db.Exec(`DROP SCHEMA IF EXISTS ` + lower + ` CASCADE`)
			require.NoError(t, err)
			t.Cleanup(func() { db.Exec(`DROP SCHEMA IF EXISTS ` + lower + ` CASCADE`) })

			// The v0.6.2 DDL, identifiers concatenated without quotes.
			for _, stmt := range []string{
				`CREATE SCHEMA IF NOT EXISTS ` + tc.schema + `;`,
				`CREATE TABLE IF NOT EXISTS ` + tc.schema + `.` + tc.prefix + `default (
					id TEXT NOT NULL,
					entity_type TEXT NOT NULL,
					value JSONB NOT NULL,
					created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
					updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
					PRIMARY KEY (id, entity_type)
				);`,
				`CREATE INDEX IF NOT EXISTS idx_` + tc.prefix + `default_entity_type
					ON ` + tc.schema + `.` + tc.prefix + `default(entity_type);`,
				`CREATE INDEX IF NOT EXISTS idx_` + tc.prefix + `default_value
					ON ` + tc.schema + `.` + tc.prefix + `default USING GIN (value jsonb_path_ops);`,
				`CREATE OR REPLACE FUNCTION ` + tc.schema + `.update_timestamp()
					RETURNS TRIGGER AS $$ BEGIN NEW.updated_at = NOW(); RETURN NEW; END; $$ LANGUAGE plpgsql;`,
				`CREATE TRIGGER update_` + tc.prefix + `default_timestamp
					BEFORE UPDATE ON ` + tc.schema + `.` + tc.prefix + `default
					FOR EACH ROW EXECUTE FUNCTION ` + tc.schema + `.update_timestamp();`,
				`CREATE TABLE IF NOT EXISTS ` + tc.schema + `.` + tc.prefix + tc.model + ` (
					id TEXT NOT NULL PRIMARY KEY,
					value JSONB NOT NULL,
					created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
					updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
				);`,
				`CREATE INDEX IF NOT EXISTS idx_` + tc.prefix + tc.model + `_value
					ON ` + tc.schema + `.` + tc.prefix + tc.model + ` USING GIN (value jsonb_path_ops);`,
				`CREATE TRIGGER update_` + tc.prefix + tc.model + `_timestamp
					BEFORE UPDATE ON ` + tc.schema + `.` + tc.prefix + tc.model + `
					FOR EACH ROW EXECUTE FUNCTION ` + tc.schema + `.update_timestamp();`,
				`INSERT INTO ` + tc.schema + `.` + tc.prefix + `default (id, entity_type, value)
					VALUES ('1', 'shared_things', '{"ID":"1","Value":"shared"}')`,
				`INSERT INTO ` + tc.schema + `.` + tc.prefix + tc.model + ` (id, value)
					VALUES ('u1', '{"ID":"u1","Value":"dedicated"}')`,
			} {
				_, err := db.Exec(stmt)
				require.NoError(t, err, stmt)
			}

			objects := func() (n int) {
				require.NoError(t, db.QueryRow(`
					SELECT (SELECT COUNT(*) FROM pg_tables WHERE schemaname = $1)
					     + (SELECT COUNT(*) FROM pg_indexes WHERE schemaname = $1)
					     + (SELECT COUNT(*) FROM information_schema.triggers WHERE trigger_schema = $1)
					     + (SELECT COUNT(*) FROM information_schema.schemata WHERE lower(schema_name) = $1)`,
					lower).Scan(&n))
				return n
			}
			before := objects()

			s, err := SafeNew(dsn, WithSchema(tc.schema), WithPrefix(tc.prefix))
			require.NoError(t, err)
			st := s.(*store)
			defer st.db.Close()

			useName(t, tc.model)
			require.NoError(t, st.InitModel(named{}))
			assert.Equal(t, before, objects(),
				"auto-creation must find the existing schema, tables, indexes and triggers, not add case-variant copies")

			dedicated := named{}
			require.NoError(t, s.Read(ctx, "u1", &dedicated))
			assert.Equal(t, "dedicated", dedicated.Value)
			var list []named
			require.NoError(t, s.List(ctx, &list, named{Value: "dedicated"}))
			assert.Len(t, list, 1)
			require.NoError(t, s.Update(ctx, named{ID: "u1", Value: "changed"}))
			require.NoError(t, s.Create(ctx, named{ID: "u2", Value: "new"}))
			require.NoError(t, s.Delete(ctx, named{ID: "u2"}))

			useName(t, "shared_things")
			shared := named{}
			require.NoError(t, s.Read(ctx, "1", &shared))
			assert.Equal(t, "shared", shared.Value)
			require.NoError(t, s.Upsert(ctx, named{ID: "1", Value: "changed"}))

			// And the rows landed in the legacy tables, seen through unquoted SQL.
			var v string
			require.NoError(t, db.QueryRow(
				`SELECT value->>'Value' FROM `+tc.schema+`.`+tc.prefix+tc.model+` WHERE id = 'u1'`).Scan(&v))
			assert.Equal(t, "changed", v)
			require.NoError(t, db.QueryRow(
				`SELECT value->>'Value' FROM `+tc.schema+`.`+tc.prefix+`default WHERE id = '1'`).Scan(&v))
			assert.Equal(t, "changed", v)
		})
	}
}

// With a live database, hostile identifiers are refused before any statement
// runs, and a model that is not registered is stored as data.
func TestPostgresStore_hostileNames(t *testing.T) {
	dsn := os.Getenv("PG_TEST_DSN")
	if dsn == "" {
		t.Skip("PostgreSQL tests skipped. Set PG_TEST_DSN env var to enable.")
	}
	ctx := t.Context()
	db, err := sql.Open("postgres", dsn)
	require.NoError(t, err)
	defer db.Close()
	_, err = db.Exec(`DROP SCHEMA IF EXISTS hostile_test CASCADE; CREATE SCHEMA hostile_test; CREATE TABLE hostile_test.canary (id TEXT)`)
	require.NoError(t, err)
	t.Cleanup(func() { db.Exec(`DROP SCHEMA IF EXISTS hostile_test CASCADE`) })

	s, err := SafeNew(dsn, WithSchema("hostile_test"), WithPrefix("t_"))
	require.NoError(t, err)
	st := s.(*store)
	defer st.db.Close()

	for _, name := range []string{
		`x"; DROP TABLE hostile_test.canary; --`,
		`x; DROP TABLE hostile_test.canary`,
		`canary; DROP TABLE hostile_test.canary; --`,
	} {
		useName(t, name)
		require.ErrorIs(t, st.InitModel(named{}), storage.ErrInvalidIdentifier)

		// Unregistered, the name is only ever a parameter.
		require.NoError(t, s.Upsert(ctx, named{ID: "1", Value: "v"}))
		got := named{}
		require.NoError(t, s.Read(ctx, "1", &got))
		assert.Equal(t, "v", got.Value)
	}

	var n int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM pg_tables WHERE schemaname = 'hostile_test'`).Scan(&n))
	assert.Equal(t, 2, n, "expected the canary and the shared table, nothing else")
}
