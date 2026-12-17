// Package postgres provides a PostgreSQL implementation of storage.Store
// interface. It stores model data in PostgreSQL tables using JSONB columns for
// efficient storage and querying.
//
// This implementation is compatible with all the operations defined in the
// storage.Store interface and passes all the standard tests in the storagetests
// package.
//
// Connections should use sslmode=verify-full, which encrypts the connection and
// verifies the server certificate and hostname. Point sslrootcert at the CA
// bundle that issued the server certificate; without it the driver uses
// ~/.postgresql/root.crt if that file exists and the system trust store
// otherwise. Only use sslmode=disable for a local development database.
//
// # Identifiers
//
// The schema (WithSchema), the table prefix (WithPrefix) and the names of
// models registered with InitModel become part of the SQL text, since
// identifiers can not be query parameters. The schema must match
// ^[A-Za-z_][A-Za-z0-9_]*$. The prefix (which may be empty) and model names
// may contain only A-Z, a-z, 0-9 and _, and the table name they form together
// must start with a letter or underscore and fit in PostgreSQL's 63 bytes; so
// a model named "2fa_codes" is fine behind the prefix "prefab_". A model can
// not be named "default" (in any case): that is the shared table. Anything
// else is rejected when the store is created or the model is registered.
//
// Identifiers are also double-quoted in generated SQL, after being lower-cased.
// PostgreSQL folds unquoted identifiers to lower case, which is how releases
// before v0.7.0 created their tables, so the quoted lower-case names refer to
// exactly the same tables. Tables and schemas created by hand must use
// lower-case names: a schema created as "CaseSchema" (quoted) can not be
// selected, rename it with ALTER SCHEMA "CaseSchema" RENAME TO caseschema.
//
// # Connection errors
//
// When the store can not be opened, SafeNew returns a *ConnectError (and New
// panics with its message). The message is fixed text and a coarse category
// such as "authentication failed"; it never contains text from the driver or
// any part of the connection string. See ConnectError.Unredacted for the
// detail.
//
// Examples:
//
//	store, err := postgres.SafeNew(
//		"postgres://user:password@db.example.com/dbname?sslmode=verify-full&sslrootcert=/path/to/ca.pem",
//		postgres.WithPrefix("prefab_"),
//	)
//	if err != nil {
//		return err
//	}
//
//	// Use with the storage plugin
//	server := prefab.New(
//		prefab.WithPlugin(storage.Plugin(store)),
//		// Other plugins...
//	)
package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"sync"

	"github.com/dpup/prefab/errors"
	"github.com/dpup/prefab/plugins/storage"
	"github.com/lib/pq"
)

// Option is a functional option for configuring the store.
type Option func(*store)

// WithPrefix overrides the default prefix for table names. The prefix must be
// empty or match ^[A-Za-z_][A-Za-z0-9_]*$; New and SafeNew fail otherwise. It
// is lower-cased when used, as PostgreSQL does for unquoted identifiers.
func WithPrefix(prefix string) Option {
	return func(s *store) {
		s.prefix = prefix
	}
}

// WithSchema sets the PostgreSQL schema to use for tables.
// By default, tables are created in the public schema. The schema must match
// ^[A-Za-z_][A-Za-z0-9_]*$; New and SafeNew fail otherwise. It is lower-cased
// when used, as PostgreSQL does for unquoted identifiers.
func WithSchema(schema string) Option {
	return func(s *store) {
		s.schema = schema
	}
}

// WithAutoCreateTables controls whether tables, indexes, and triggers are
// automatically created. Set to false in production environments where
// database migrations are managed separately.
func WithAutoCreateTables(autoCreate bool) Option {
	return func(s *store) {
		s.autoCreateTables = autoCreate
	}
}

// New returns a store that provides PostgreSQL backed storage, the table will be
// created optimistically on initialization. Any errors are considered
// non-recoverable and will panic.
//
// Prefer SafeNew, which returns the error so that the application can decide
// how to report it and shut down. The panic value is the message of the error
// SafeNew returns, which for a connection failure is the fixed text of a
// ConnectError: it never contains driver output or any part of the connection
// string. To see the driver's error, call SafeNew and use
// ConnectError.Unredacted.
func New(connString string, opts ...Option) storage.Store {
	store, err := SafeNew(connString, opts...)
	if err != nil {
		panic(err.Error())
	}
	return store
}

// SafeNew is like New but returns errors instead of panicking. It is the
// preferred constructor.
//
// An invalid schema or prefix option is reported before connecting, with an
// error wrapping storage.ErrInvalidIdentifier that quotes the option value.
// Every other failure (a connection string that does not parse, a failed
// connection or login, a failure creating the schema and shared table) is
// returned as a *ConnectError, whose message has no driver text and no part
// of the connection string.
func SafeNew(connString string, opts ...Option) (storage.Store, error) {
	s := &store{
		prefix:           "prefab_",
		schema:           "public",
		tables:           map[string]bool{},
		autoCreateTables: true, // Default to automatically creating tables
	}
	for _, opt := range opts {
		opt(s)
	}
	// Check the options before touching the database: the schema and prefix
	// are built into every statement.
	if err := s.validateConfig(); err != nil {
		return nil, err
	}

	connector, err := pq.NewConnector(connString)
	if err != nil {
		return nil, newConnStringError(err)
	}
	db := sql.OpenDB(connector)

	// Test the connection
	if err := db.PingContext(context.Background()); err != nil {
		db.Close()
		return nil, newConnectError(stageConnect, err)
	}

	s.db = db
	if s.autoCreateTables {
		if err := s.ensureDefaultTable(); err != nil {
			db.Close()
			return nil, newConnectError(stageSchema, err)
		}
	}
	return s, nil
}

type store struct {
	db               *sql.DB
	prefix           string
	schema           string
	autoCreateTables bool

	mu     sync.RWMutex    // Guards tables.
	tables map[string]bool // Models with a dedicated table, by storage.Name.
}

// validateConfig checks the identifiers that come from options.
func (s *store) validateConfig() error {
	if err := storage.ValidateIdentifier("PostgreSQL schema (postgres.WithSchema)", s.schema); err != nil {
		return err
	}
	return storage.ValidateTablePrefix(s.prefix)
}

// quoteIdent returns name as a double-quoted PostgreSQL identifier.
//
// The name is lower-cased first. PostgreSQL folds unquoted identifiers to lower
// case and earlier releases did not quote, so existing tables have lower-case
// names; quoting without folding would make WithPrefix("MyApp_") look for
// "MyApp_default" and miss the existing myapp_default. For the ASCII names
// that pass validation, strings.ToLower is exactly PostgreSQL's folding.
//
// Quoting is defence in depth: identifiers are validated before they get here,
// but a quoted identifier with doubled quotes can not break out of its position
// in the statement even if validation were bypassed.
//
// pq.QuoteIdentifier cuts a name off at a NUL byte, which would silently
// turn one name into another. Validation rejects NUL, so one here means that
// validation was bypassed: quoteIdent panics rather than address the wrong
// table.
func quoteIdent(name string) string {
	if strings.IndexByte(name, 0) >= 0 {
		panic("postgres: NUL byte in an SQL identifier")
	}
	return pq.QuoteIdentifier(strings.ToLower(name))
}

// qualified returns the quoted, schema-qualified name of the table for name.
func (s *store) qualified(name string) string {
	return quoteIdent(s.schema) + "." + quoteIdent(s.prefix+name)
}

// derived returns the quoted name of an index or trigger belonging to the
// table for name, e.g. derived("idx_", "users", "_value").
func (s *store) derived(before, name, after string) string {
	return quoteIdent(before + s.prefix + name + after)
}

// From ModelInitializer interface. Sets up dedicated table for the model.
func (s *store) InitModel(model storage.Model) error {
	name := storage.Name(model)
	// The name becomes part of a table name, so it is checked here, before the
	// model is registered or any SQL is built.
	if err := storage.ValidateModelTableName(s.prefix, name); err != nil {
		return err
	}

	// Only create the table if auto-creation is enabled
	if s.autoCreateTables {
		if err := s.ensureTable(name); err != nil {
			return err
		}
	}

	// Registered only once its table exists: until then, and if creating the
	// table failed, the model stays in the shared table rather than being
	// pointed at a table that is not there.
	s.mu.Lock()
	s.tables[name] = true
	s.mu.Unlock()
	return nil
}

func (s *store) Create(ctx context.Context, models ...storage.Model) error {
	return s.insert(ctx, false, models...)
}

func (s *store) Read(ctx context.Context, id string, model storage.Model) error {
	if err := storage.ValidateReceiver(model); err != nil {
		return err
	}

	var query string
	var args []interface{}

	if tableName, isDefault := s.tableName(model); isDefault {
		query = "SELECT value FROM " + tableName + " WHERE id = $1 AND entity_type = $2"
		args = []interface{}{id, storage.Name(model)}
	} else {
		query = "SELECT value FROM " + tableName + " WHERE id = $1"
		args = []interface{}{id}
	}

	row := s.db.QueryRowContext(ctx, query, args...)

	var value []byte
	err := row.Scan(&value)
	if err != nil {
		return translateError(err)
	}

	return errors.MaybeWrap(json.Unmarshal(value, model), 0)
}

func (s *store) Update(ctx context.Context, models ...storage.Model) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}

	for _, model := range models {
		id := model.PK()
		entityType := storage.Name(model)
		value, err := json.Marshal(model)
		if err != nil {
			tx.Rollback()
			return errors.Mark(storage.ErrInvalidModel, 0).Append(err.Error())
		}

		var res sql.Result
		if tableName, isDefault := s.tableName(model); isDefault {
			res, err = prepareAndExec(ctx, tx,
				"UPDATE "+tableName+" SET value = $1, updated_at = NOW() WHERE id = $2 AND entity_type = $3",
				value, id, entityType)
		} else {
			res, err = prepareAndExec(ctx, tx,
				"UPDATE "+tableName+" SET value = $1, updated_at = NOW() WHERE id = $2",
				value, id)
		}
		if err != nil {
			tx.Rollback()
			return translateError(err)
		}
		if i, err := res.RowsAffected(); i == 0 || err != nil {
			tx.Rollback()
			return errors.Wrap(storage.ErrNotFound, 0)
		}
	}

	if err := tx.Commit(); err != nil {
		tx.Rollback()
		return translateError(err)
	}

	return nil
}

func (s *store) Upsert(ctx context.Context, models ...storage.Model) error {
	return s.insert(ctx, true, models...)
}

func (s *store) Delete(ctx context.Context, model storage.Model) error {
	var query string
	var args []interface{}

	if tableName, isDefault := s.tableName(model); isDefault {
		query = "DELETE FROM " + tableName + " WHERE id = $1 AND entity_type = $2"
		args = []interface{}{model.PK(), storage.Name(model)}
	} else {
		query = "DELETE FROM " + tableName + " WHERE id = $1"
		args = []interface{}{model.PK()}
	}

	stmt, err := s.db.PrepareContext(ctx, query)
	if err != nil {
		return translateError(err)
	}
	defer stmt.Close()

	res, err := stmt.ExecContext(ctx, args...)
	if err != nil {
		return translateError(err)
	}

	if i, errAff := res.RowsAffected(); i == 0 || errAff != nil {
		return errors.Wrap(storage.ErrNotFound, 0)
	}

	return nil
}

func (s *store) List(ctx context.Context, models any, filter storage.Model) error {
	modelsVal := reflect.ValueOf(models)
	if modelsVal.Kind() != reflect.Ptr || modelsVal.Elem().Kind() != reflect.Slice {
		return storage.ErrSliceRequired
	}
	sliceVal := modelsVal.Elem()
	elemType := sliceVal.Type().Elem()
	if elemType != reflect.TypeOf(filter) {
		return storage.ErrTypeMismatch
	}

	query, args := s.buildListQuery(filter)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return translateError(err)
	}
	defer rows.Close()

	for rows.Next() {
		var value string
		if err := rows.Scan(&value); err != nil {
			return translateError(err)
		}

		newElemPtr := reflect.New(elemType)
		newElem := newElemPtr.Elem()
		err := json.Unmarshal([]byte(value), newElem.Addr().Interface())
		if err != nil {
			return errors.Mark(storage.ErrInvalidModel, 0).
				Append(err.Error()).
				Append(fmt.Sprintf("<%v>", value))
		}

		sliceVal.Set(reflect.Append(sliceVal, newElem))
	}

	if err := rows.Err(); err != nil {
		return translateError(err)
	}

	return nil
}

func (s *store) Exists(ctx context.Context, id string, model storage.Model) (bool, error) {
	var query string
	var args []interface{}

	if tableName, isDefault := s.tableName(model); isDefault {
		query = "SELECT COUNT(*) FROM " + tableName + " WHERE id = $1 AND entity_type = $2"
		args = []interface{}{id, storage.Name(model)}
	} else {
		query = "SELECT COUNT(*) FROM " + tableName + " WHERE id = $1"
		args = []interface{}{id}
	}

	var count int
	err := s.db.QueryRowContext(ctx, query, args...).Scan(&count)
	if err != nil {
		return false, translateError(err)
	}

	return count > 0, nil
}

func (s *store) tableName(model storage.Model) (string, bool) {
	name := storage.Name(model)
	s.mu.RLock()
	dedicated := s.tables[name]
	s.mu.RUnlock()
	if !dedicated {
		return s.qualified(storage.SharedTableName), true
	}
	return s.qualified(name), false
}

func (s *store) insert(ctx context.Context, upsert bool, models ...storage.Model) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return translateError(err)
	}

	for _, model := range models {
		id := model.PK()
		entityType := storage.Name(model)
		value, err := json.Marshal(model)
		if err != nil {
			tx.Rollback()
			return errors.Mark(storage.ErrInvalidModel, 0).Append(err.Error())
		}

		var query string
		var args []interface{}

		if tableName, isDefault := s.tableName(model); isDefault {
			if upsert {
				query = `
					INSERT INTO ` + tableName + ` (id, entity_type, value, created_at, updated_at) 
					VALUES ($1, $2, $3, NOW(), NOW())
					ON CONFLICT (id, entity_type) DO UPDATE SET 
					value = $3, updated_at = NOW()
				`
			} else {
				query = `
					INSERT INTO ` + tableName + ` (id, entity_type, value, created_at, updated_at) 
					VALUES ($1, $2, $3, NOW(), NOW())
				`
			}
			args = []interface{}{id, entityType, value}
		} else {
			if upsert {
				query = `
					INSERT INTO ` + tableName + ` (id, value, created_at, updated_at) 
					VALUES ($1, $2, NOW(), NOW())
					ON CONFLICT (id) DO UPDATE SET 
					value = $2, updated_at = NOW()
				`
			} else {
				query = `
					INSERT INTO ` + tableName + ` (id, value, created_at, updated_at) 
					VALUES ($1, $2, NOW(), NOW())
				`
			}
			args = []interface{}{id, value}
		}

		_, err = prepareAndExec(ctx, tx, query, args...)
		if err != nil {
			tx.Rollback()
			return translateError(err)
		}
	}

	if err := tx.Commit(); err != nil {
		tx.Rollback()
		return translateError(err)
	}

	return nil
}

func (s *store) ensureDefaultTable() error {
	ctx := context.Background()
	schema := quoteIdent(s.schema)
	table := s.qualified(storage.SharedTableName)
	trigger := s.derived("update_", storage.SharedTableName, "_timestamp")

	// First ensure schema exists
	_, err := s.db.ExecContext(ctx, `CREATE SCHEMA IF NOT EXISTS `+schema+`;`)
	if err != nil {
		return fmt.Errorf("failed to create schema: %w", err)
	}

	// Create default table with proper constraints and types
	_, err = s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS `+table+` (
		id TEXT NOT NULL,
		entity_type TEXT NOT NULL,
		value JSONB NOT NULL,
		created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
		updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
		PRIMARY KEY (id, entity_type)
	);`)
	if err != nil {
		return fmt.Errorf("failed to create default table: %w", err)
	}

	// Create index on entity_type
	_, err = s.db.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS `+s.derived("idx_", storage.SharedTableName, "_entity_type")+`
		ON `+table+`(entity_type);`)
	if err != nil {
		return fmt.Errorf("failed to create entity_type index: %w", err)
	}

	// Create GIN index on JSONB value
	_, err = s.db.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS `+s.derived("idx_", storage.SharedTableName, "_value")+`
		ON `+table+` USING GIN (value jsonb_path_ops);`)
	if err != nil {
		return fmt.Errorf("failed to create JSONB index: %w", err)
	}

	// Create update timestamp function if it doesn't exist
	_, err = s.db.ExecContext(ctx, `
		CREATE OR REPLACE FUNCTION `+schema+`.update_timestamp()
		RETURNS TRIGGER AS $$
		BEGIN
			NEW.updated_at = NOW();
			RETURN NEW;
		END;
		$$ LANGUAGE plpgsql;
	`)
	if err != nil {
		return fmt.Errorf("failed to create timestamp function: %w", err)
	}

	// Create trigger for automatic timestamp updates
	_, err = s.db.ExecContext(ctx, `
		DROP TRIGGER IF EXISTS `+trigger+`
		ON `+table+`;

		CREATE TRIGGER `+trigger+`
		BEFORE UPDATE ON `+table+`
		FOR EACH ROW
		EXECUTE FUNCTION `+schema+`.update_timestamp();
	`)
	if err != nil {
		return fmt.Errorf("failed to create timestamp trigger: %w", err)
	}

	return nil
}

func (s *store) ensureTable(tableName string) error {
	ctx := context.Background()
	schema := quoteIdent(s.schema)
	table := s.qualified(tableName)
	trigger := s.derived("update_", tableName, "_timestamp")

	// First ensure schema exists
	_, err := s.db.ExecContext(ctx, `CREATE SCHEMA IF NOT EXISTS `+schema+`;`)
	if err != nil {
		return errors.Errorf("failed to create schema: %w", err)
	}

	// Create model-specific table with proper constraints and types
	_, err = s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS `+table+` (
		id TEXT NOT NULL PRIMARY KEY,
		value JSONB NOT NULL,
		created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
		updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
	);`)
	if err != nil {
		return errors.Errorf("failed to create table [%s]: %w", tableName, err)
	}

	// Create GIN index on JSONB value
	_, err = s.db.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS `+s.derived("idx_", tableName, "_value")+`
		ON `+table+` USING GIN (value jsonb_path_ops);`)
	if err != nil {
		return errors.Errorf("failed to create JSONB index for [%s]: %w", tableName, err)
	}

	// Ensure the update timestamp function exists
	_, err = s.db.ExecContext(ctx, `
		CREATE OR REPLACE FUNCTION `+schema+`.update_timestamp()
		RETURNS TRIGGER AS $$
		BEGIN
			NEW.updated_at = NOW();
			RETURN NEW;
		END;
		$$ LANGUAGE plpgsql;
	`)
	if err != nil {
		return errors.Errorf("failed to create timestamp function: %w", err)
	}

	// Create trigger for automatic timestamp updates
	_, err = s.db.ExecContext(ctx, `
		DROP TRIGGER IF EXISTS `+trigger+`
		ON `+table+`;

		CREATE TRIGGER `+trigger+`
		BEFORE UPDATE ON `+table+`
		FOR EACH ROW
		EXECUTE FUNCTION `+schema+`.update_timestamp();
	`)
	if err != nil {
		return errors.Errorf("failed to create timestamp trigger for [%s]: %w", tableName, err)
	}

	return nil
}

func (s *store) buildListQuery(model storage.Model) (string, []interface{}) {
	tableName, isDefault := s.tableName(model)
	modelType := reflect.TypeOf(model)
	modelValue := reflect.ValueOf(model)

	var whereClauses []string
	var args []interface{}
	paramIdx := 1

	if isDefault {
		whereClauses = append(whereClauses, fmt.Sprintf("entity_type = $%d", paramIdx))
		args = append(args, storage.Name(model))
		paramIdx++
	}

	for i := range modelType.NumField() {
		field := modelValue.Field(i)
		typeField := modelType.Field(i)

		// Only include fields that are non-nil pointers or are non-zero values.
		if (field.Kind() == reflect.Ptr && !field.IsNil()) || (!field.IsZero() && field.Kind() != reflect.Ptr) {
			// The field name is built into the statement as a string literal.
			// Reflection only yields Go identifiers, which can not contain a
			// quote; quotes are doubled regardless.
			// In PostgreSQL, we use the JSON path notation for JSONB fields
			w := fmt.Sprintf("value->>'%s' = $%d", strings.ReplaceAll(typeField.Name, "'", "''"), paramIdx)
			whereClauses = append(whereClauses, w)

			// For postgres, we need to convert the value to string for JSONB comparison
			var paramValue interface{}
			if field.Kind() == reflect.Ptr {
				paramValue = fmt.Sprintf("%v", reflect.Indirect(field).Interface())
			} else {
				paramValue = fmt.Sprintf("%v", field.Interface())
			}

			args = append(args, paramValue)
			paramIdx++
		}
	}

	query := "SELECT value FROM " + tableName
	if len(whereClauses) > 0 {
		query += " WHERE " + strings.Join(whereClauses, " AND ")
	}

	return query, args
}

func translateError(err error) error {
	if err == nil {
		return nil
	}

	if errors.Is(err, sql.ErrNoRows) {
		return errors.Wrap(storage.ErrNotFound, 0)
	}

	var pqErr *pq.Error
	if errors.As(err, &pqErr) {
		if pqErr.Code == "23505" { // unique_violation
			return errors.Wrap(storage.ErrAlreadyExists, 0)
		}
	}

	// If the error message contains specific phrases, map to storage errors
	errMsg := err.Error()
	switch {
	case strings.Contains(errMsg, "violates unique constraint"):
		return errors.Wrap(storage.ErrAlreadyExists, 0)
	case strings.Contains(errMsg, "violates not-null constraint"):
		return errors.Wrap(storage.ErrInvalidModel, 0)
	case strings.Contains(errMsg, "no rows in result set"):
		return errors.Wrap(storage.ErrNotFound, 0)
	case strings.Contains(errMsg, "record not found"):
		return errors.Wrap(storage.ErrNotFound, 0)
	}

	// Default: wrap the error
	return errors.MaybeWrap(err, 0)
}

func prepareAndExec(ctx context.Context, tx *sql.Tx, query string, args ...interface{}) (sql.Result, error) {
	stmt, err := tx.PrepareContext(ctx, query)
	if err != nil {
		return nil, errors.Wrap(err, 0)
	}
	defer stmt.Close()
	return stmt.ExecContext(ctx, args...)
}
