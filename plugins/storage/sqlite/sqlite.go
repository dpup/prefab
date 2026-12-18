// Package sqlite provides a SQLite implementation of storage.Store
// interface.
//
// # Identifiers
//
// The table prefix (WithPrefix) and the names of models registered with
// InitModel become part of the SQL text, since identifiers can not be query
// parameters. The prefix (which may be empty) and model names may contain only
// A-Z, a-z, 0-9 and _, and the table name they form together must start with a
// letter or underscore and be at most 63 bytes; so a model named "2fa_codes"
// is fine behind the prefix "prefab_". A model can not be named "default" (in
// any case): that is the shared table. Anything else is rejected when the
// store is created or the model is registered. Identifiers are also double-quoted in
// generated SQL; SQLite matches table names case-insensitively whether or not
// they are quoted, so tables created by earlier releases are found as before.
//
// # Data at rest
//
// The database file is not encrypted. Protect it with file permissions and
// disk or volume encryption, as you would any file holding application data.
//
// Examples:
//
//	store, err := sqlite.SafeNew("file:test.s3db", sqlite.WithPrefix("myapp_"))
//
//	store := sqlite.New(":memory:")
//
//nolint:gosec // Reports on G202. SQL string concat used to parameterize table.
package sqlite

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

	sqlitedriver "modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

// Option is a functional option for configuring the store.
type Option func(*store)

// WithPrefix overides the default prefix for table names. The prefix must be
// empty or match ^[A-Za-z_][A-Za-z0-9_]*$; New panics and SafeNew returns an
// error otherwise.
func WithPrefix(prefix string) Option {
	return func(s *store) {
		s.prefix = prefix
	}
}

// New returns a store that provides sqlite backed storage, the table will be
// created optimistically on initialization. Any errors are considered
// non-recoverable and will panic. Prefer SafeNew, which returns the error.
func New(conn string, opts ...Option) storage.Store {
	s, err := SafeNew(conn, opts...)
	if err != nil {
		panic(err.Error())
	}
	return s
}

// SafeNew is like New but returns errors instead of panicking. It is the
// preferred constructor.
//
// Errors from opening the database carry the driver's message, which can
// include the file name and the values of options given in conn (for example
// `unknown _txlock "..."` or `no such vfs: ...`). An SQLite connection string
// holds a path and options, not credentials, so these are not hidden; do not
// put anything secret in it.
func SafeNew(conn string, opts ...Option) (storage.Store, error) {
	s := &store{
		prefix: "prefab_",
		tables: map[string]bool{},
	}
	for _, opt := range opts {
		opt(s)
	}
	// Check the options before touching the database: the prefix is built into
	// every statement.
	if err := storage.ValidateTablePrefix(s.prefix); err != nil {
		return nil, err
	}

	db, err := sql.Open("sqlite", withBusyTimeout(conn))
	if err != nil {
		return nil, errors.Errorf("failed to open sqlite connection: %w", err)
	}
	s.db = db
	if err := s.ensureDefaultTable(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

type store struct {
	db     *sql.DB
	prefix string

	mu     sync.RWMutex    // Guards tables.
	tables map[string]bool // Models with a dedicated table, by storage.Name.
}

// quoteIdent returns name as a double-quoted SQLite identifier. Identifiers
// are validated before they get here; quoting is defence in depth, so that a
// name can not break out of its position in the statement even if validation
// were bypassed. SQLite compares table names case-insensitively with or
// without quotes, so quoting does not change which table a name refers to.
//
// SQLite reads statement text up to the first NUL byte, so a name containing
// one would be cut short and become a different name. Validation rejects NUL,
// so one here means that validation was bypassed: quoteIdent panics rather
// than address the wrong table.
func quoteIdent(name string) string {
	if strings.IndexByte(name, 0) >= 0 {
		panic("sqlite: NUL byte in an SQL identifier")
	}
	return `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
}

// From ModelInitializer interface. Sets up dedicated for the model.
func (s *store) InitModel(model storage.Model) error {
	name := storage.Name(model)
	// The name becomes part of a table name, so it is checked here, before the
	// model is registered or any SQL is built.
	if err := storage.ValidateModelTableName(s.prefix, name); err != nil {
		return err
	}
	if err := s.ensureTable(name); err != nil {
		return err
	}
	// Registered only once its table exists: if creating the table failed the
	// model stays in the shared table rather than being pointed at a table
	// that is not there.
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
	if tableName, isDefault := s.tableName(model); isDefault {
		query = "SELECT value FROM " + tableName + " WHERE id = ? AND entity_type = ?"
	} else {
		query = "SELECT value FROM " + tableName + " WHERE id = ?"
	}
	row := s.db.QueryRowContext(ctx, query, id, storage.Name(model))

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
				"UPDATE "+tableName+" SET value = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND entity_type = ?",
				value, id, entityType)
		} else {
			res, err = prepareAndExec(ctx, tx,
				"UPDATE "+tableName+" SET value = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
				value, id)
		}
		if err != nil {
			tx.Rollback()
			return translateError(err)
		}
		if i, err := res.RowsAffected(); i == 0 || err != nil {
			tx.Rollback()
			return errors.Mark(storage.ErrNotFound, 0)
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
	var params []any
	var stmt *sql.Stmt
	var err error
	if tableName, isDefault := s.tableName(model); isDefault {
		stmt, err = s.db.PrepareContext(ctx, "DELETE FROM "+tableName+" WHERE id = ? AND entity_type = ?")
		params = []any{model.PK(), storage.Name(model)}
	} else {
		stmt, err = s.db.PrepareContext(ctx, "DELETE FROM "+tableName+" WHERE id = ?")
		params = []any{model.PK()}
	}
	if err != nil {
		return translateError(err)
	}
	defer stmt.Close()

	res, err := stmt.ExecContext(ctx, params...)
	if err != nil {
		return translateError(err)
	}
	if i, err := res.RowsAffected(); i == 0 || err != nil {
		return errors.Mark(storage.ErrNotFound, 0)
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
	if tableName, isDefault := s.tableName(model); isDefault {
		query = "SELECT COUNT(*) FROM " + tableName + " WHERE id = ? AND entity_type = ?"
	} else {
		query = "SELECT COUNT(*) FROM " + tableName + " WHERE id = ?"
	}

	var value int
	err := s.db.QueryRowContext(ctx, query, id, storage.Name(model)).Scan(&value)
	if err != nil {
		return false, translateError(err)
	}
	return value > 0, nil
}

func (s *store) tableName(model storage.Model) (string, bool) {
	name := storage.Name(model)
	s.mu.RLock()
	dedicated := s.tables[name]
	s.mu.RUnlock()
	if !dedicated {
		return quoteIdent(s.prefix + storage.SharedTableName), true
	}
	return quoteIdent(s.prefix + name), false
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

		if tableName, isDefault := s.tableName(model); isDefault {
			query := `INSERT INTO ` + tableName + ` (id, entity_type, value, created_at, updated_at) 
				VALUES (?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)`
			if upsert {
				query += `
					ON CONFLICT(id, entity_type) DO UPDATE SET 
					value = excluded.value, updated_at = CURRENT_TIMESTAMP`
			}
			_, err = prepareAndExec(ctx, tx, query, id, entityType, value)
		} else {
			query := `INSERT INTO ` + tableName + ` (id, value, created_at, updated_at)
				VALUES (?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)`
			if upsert {
				query += `
					ON CONFLICT(id) DO UPDATE SET
					value = excluded.value, updated_at = CURRENT_TIMESTAMP`
			}
			_, err = prepareAndExec(ctx, tx, query, id, value)
		}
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
	_, err := s.db.ExecContext(context.Background(), `CREATE TABLE IF NOT EXISTS `+quoteIdent(s.prefix+storage.SharedTableName)+` (
		id TEXT,
		entity_type TEXT,
		value BLOB,
		created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
		updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
		PRIMARY KEY (id, entity_type)
	);`)
	if err != nil {
		return errors.Errorf("failed to create default table: %w", err)
	}
	return nil
}

func (s *store) ensureTable(tableName string) error {
	_, err := s.db.ExecContext(context.Background(), `CREATE TABLE IF NOT EXISTS `+quoteIdent(s.prefix+tableName)+` (
		id TEXT,
		value BLOB,
		created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
		updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
		PRIMARY KEY (id)
	);`)
	if err != nil {
		return errors.Errorf("failed to create table [%s]: %w", tableName, err)
	}
	return nil
}

func (s *store) buildListQuery(model storage.Model) (string, []any) {
	tableName, isDefault := s.tableName(model)
	filterValue := reflect.ValueOf(model)

	var whereClauses []string
	var params []interface{}

	if isDefault {
		whereClauses = append(whereClauses, "entity_type = ?")
		params = append(params, storage.Name(model))
	}

	for i := range filterValue.NumField() {
		field := filterValue.Field(i)
		typeField := filterValue.Type().Field(i)

		// Only include fields that are non-nil pointers or are non-zero values.
		if (field.Kind() == reflect.Ptr && !field.IsNil()) || (!field.IsZero() && field.Kind() != reflect.Ptr) {
			// The field name is built into the statement as a string literal.
			// Reflection only yields Go identifiers, which can not contain a
			// quote; quotes are doubled regardless.
			w := fmt.Sprintf("json_extract(value, '$.%s') = ?", strings.ReplaceAll(typeField.Name, "'", "''"))
			whereClauses = append(whereClauses, w)
			params = append(params, field.Interface())
		}
	}

	query := "SELECT value FROM " + tableName
	if len(whereClauses) > 0 {
		query += " WHERE " + strings.Join(whereClauses, " AND ")
	}
	return query, params
}

func translateError(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return errors.Mark(storage.ErrNotFound, 0)
	}
	var sqlErr *sqlitedriver.Error
	if errors.As(err, &sqlErr) {
		// Code() may return an extended result code; the low 8 bits hold the
		// primary code we want to match against.
		switch sqlErr.Code() & 0xff {
		case sqlite3.SQLITE_NOTFOUND:
			return errors.Mark(storage.ErrNotFound, 0)
		case sqlite3.SQLITE_CONSTRAINT:
			return errors.Mark(storage.ErrAlreadyExists, 0)
		}
	}
	return errors.MaybeWrap(err, 0)
}

func prepareAndExec(ctx context.Context, tx *sql.Tx, query string, params ...any) (sql.Result, error) {
	stmt, err := tx.PrepareContext(ctx, query)
	if err != nil {
		return nil, errors.Wrap(err, 0)
	}
	defer stmt.Close()
	return stmt.ExecContext(ctx, params...)
}
