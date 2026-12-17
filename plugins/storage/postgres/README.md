# PostgreSQL Storage Plugin for Prefab

This package provides a PostgreSQL implementation of the `storage.Store` interface for the Prefab framework. It enables storing data in PostgreSQL with full support for the CRUUDLE (Create, Read, Update, Upsert, Delete, List, Exists) operations.

## Features

- Store model data in PostgreSQL using JSONB for efficient storage and querying
- Support for model-specific tables or a shared default table
- Automatic table creation on initialization
- Full transaction support
- Compatible with all storage operations defined in the Prefab storage interface

## Installation

Ensure you have the PostgreSQL driver installed:

```bash
go get github.com/lib/pq
```

### Database Setup

You have two options for setting up the required database schema:

1. **Automatic setup** (development): The PostgreSQL implementation will automatically create the necessary schema, tables, and indexes when first used. This is the default behavior and requires no additional setup:

   ```go
   store := postgres.New("postgres://user:password@localhost/dbname?sslmode=disable")
   ```

2. **Manual setup using migrations** (production): For production environments, you should manage schema changes using migrations. The package includes [Goose](https://github.com/pressly/goose) compatible migration files in the [migrations](./migrations/) directory. In this case, you should disable automatic table creation:

   ```go
   store := postgres.New(
       "postgres://user:password@db.example.com/dbname?sslmode=verify-full",
       postgres.WithAutoCreateTables(false),
   )
   ```

## Usage

```go
import (
    "github.com/dpup/prefab"
    "github.com/dpup/prefab/plugins/storage"
    "github.com/dpup/prefab/plugins/storage/postgres"
)

func main() {
    // Preferred: SafeNew returns configuration and connection errors.
    store, err := postgres.SafeNew(
        "postgres://user:password@db.example.com/dbname?sslmode=verify-full",
        postgres.WithPrefix("prefab_"),
        postgres.WithSchema("myapp"),
        postgres.WithAutoCreateTables(false), // Use migrations in production
    )
    if err != nil {
        log.Fatalf("Failed to set up PostgreSQL storage: %v", err)
    }

    // Alternative: New panics with the same message instead of returning it.
    store := postgres.New(
        "postgres://user:password@db.example.com/dbname?sslmode=verify-full",
        postgres.WithPrefix("prefab_"),
        postgres.WithSchema("myapp"),
    )
    
    // Register the storage plugin
    s := prefab.New(
        prefab.WithPlugin(storage.Plugin(store)),
        // Other plugins...
    )
    
    // Start your server
    if err := s.Start(); err != nil {
        panic(err)
    }
}
```

## Configuration Options

### Connection String

The PostgreSQL connection string follows the standard format:

```
postgres://[username]:[password]@[host]:[port]/[database-name]?[parameters]
```

Example:
```
postgres://postgres:secret@db.example.com:5432/myapp?sslmode=verify-full&sslrootcert=/path/to/ca.pem
```

Use `sslmode=verify-full` for anything other than a local development database.
It encrypts the connection and verifies both the server certificate and its
hostname. `require` encrypts without authenticating the server, `prefer` may
fall back to an unencrypted connection, and `disable` sends credentials and
data in the clear. `sslrootcert` points at the CA bundle that issued the server
certificate; without it the driver uses `~/.postgresql/root.crt` if that file
exists and the system trust store otherwise.

### Connection Errors

When the store cannot be opened, `SafeNew` returns a `*postgres.ConnectError`
and `New` panics with its message. The message is fixed text plus a coarse
category, and nothing else:

```
failed to connect to PostgreSQL: authentication failed (driver detail withheld because it can contain credentials; see postgres.ConnectError.Unredacted)
```

It contains no text from the driver, the operating system or the server, and no
part of the connection string. Those messages quote whatever they failed on (a
host, a database name, an option name), and when a connection string is
malformed that can be a piece of the password: an unescaped `@`, `?`, `#` or
space in a password makes the rest of it parse as a host or an option.

| Category | Meaning |
|----------|---------|
| `invalid connection string` | The connection string, or a `PG*` environment variable, did not parse. |
| `could not resolve host` | DNS lookup of the host failed. |
| `connection refused` | Nothing is listening on the host and port. |
| `timed out` | The connection or login timed out. |
| `network error` | Another network failure (reset, unreachable). |
| `authentication failed` | The server rejected the user or password (SQLSTATE class 28). |
| `database does not exist` | SQLSTATE 3D000. |
| `permission denied` | SQLSTATE 42501, typically when creating the schema or shared table. |
| `TLS error` | Certificate verification failed, or the server does not support TLS. |
| `other` | Anything else. |

A message that starts `failed to initialize PostgreSQL storage` means the
connection worked and creating the schema or the shared table failed.

To see the driver's error while debugging, ask for it explicitly. It may
contain credentials: do not log it in production or return it to a client.

```go
store, err := postgres.SafeNew(dsn)
var ce *postgres.ConnectError
if errors.As(err, &ce) {
    fmt.Fprintln(os.Stderr, "DEBUG ONLY:", ce.Category(), ce.Unredacted())
}
```

`ConnectError` does not implement `Unwrap`, so `errors.Is`, `errors.As` and
`%+v` do not reach the driver error. An invalid schema or prefix option is
reported separately, before connecting, with an error that wraps
`storage.ErrInvalidIdentifier` and quotes the option value. Errors from later
queries are the driver's own and can name the user, database and tables.

### Storage Options

- `WithPrefix(prefix string)`: Set a custom prefix for table names (default: `"prefab_"`)
- `WithSchema(schema string)`: Set a custom PostgreSQL schema for tables (default: `"public"`)
- `WithAutoCreateTables(bool)`: Control whether tables, indexes, and triggers are automatically created (default: `true`)

### Identifier Rules

The schema, the table prefix and the names of models registered with `InitModel`
become part of the generated SQL (identifiers cannot be query parameters), so
they are validated and the store refuses to start, or to register the model,
if one is not a plain identifier:

- The schema must match `^[A-Za-z_][A-Za-z0-9_]*$` and be at most 63 bytes.
- The prefix (which may be empty) and the model name may contain only `A-Z`,
  `a-z`, `0-9` and `_`. The table name they form together must start with a
  letter or underscore and be at most 63 bytes, the longest PostgreSQL
  keeps (longer names would be truncated and could collide). So `2fa_codes` is a valid model
  name behind the prefix `prefab_`, but not with an empty prefix.
- A model cannot be registered under the name `default` or `<prefix>default`
  (in any mix of case). That is the shared table, and a model given it as its
  own table could read and delete every other model's rows.
- A model's name is the snake-cased plural of its struct name, or whatever its
  `Name()` method returns.
- Errors wrap `storage.ErrInvalidIdentifier` and name the option to fix.

Identifiers are also double-quoted in generated SQL after being lower-cased.
PostgreSQL folds unquoted identifiers to lower case, which is how tables were
created before v0.7.0, so the same tables are used: `WithPrefix("MyApp_")`
refers to `myapp_default`, as it always has. If you create tables or schemas
yourself, use lower-case names. A schema created with a quoted, case-sensitive
name can no longer be selected (`WithSchema("\"CaseSchema\"")` is rejected);
rename it: `ALTER SCHEMA "CaseSchema" RENAME TO caseschema;` and use
`WithSchema("caseschema")`.

Models that are not registered with `InitModel` live in the shared table, where
the model name is a query parameter and is not restricted.

## Model Storage

Models are stored as JSONB documents in PostgreSQL tables. The default behavior is:

1. All models are stored in a single table named `[prefix]default` unless explicitly initialized
2. For initialized models, data is stored in model-specific tables named `[prefix][model_name]`

## Database Schema

The PostgreSQL implementation creates a schema with tables, indexes and triggers needed to efficiently store model data.

For the complete database schema, please see the [migrations documentation](./migrations/README.md) and the [Goose migration files](./migrations/) which serve as the canonical documentation for the database schema.

Key PostgreSQL features used:
- `JSONB` data type for efficient JSON storage and querying
- `GIN` indexes for optimized JSON path lookups
- Automatic schema/table creation
- Triggers for automatically updating timestamps

## Testing

The PostgreSQL implementation includes tests that verify compatibility with the storage interface, but they require a real PostgreSQL database to run.

For detailed instructions on setting up and running the tests, see [TESTING.md](./TESTING.md).