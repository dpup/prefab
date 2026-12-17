# Storage

Prefab provides storage plugins for data persistence.

## In-Memory Storage

For testing and development:

```go
import (
    "github.com/dpup/prefab"
    "github.com/dpup/prefab/plugins/storage"
    "github.com/dpup/prefab/plugins/storage/memstore"
)

s := prefab.New(
    prefab.WithPlugin(storage.Plugin(memstore.New())),
)
```

## SQLite Storage

For development or lightweight production:

```go
import (
    "github.com/dpup/prefab/plugins/storage/sqlite"
)

s := prefab.New(
    prefab.WithPlugin(storage.Plugin(sqlite.New("database.db"))),
)
```

`sqlite.New` panics if the store cannot be set up; `sqlite.SafeNew` returns the
error instead and is preferred outside of examples. The database file is not
encrypted: protect it with file permissions and disk encryption.

Connections wait up to five seconds for a lock held by another writer
(`busy_timeout`) instead of failing with `SQLITE_BUSY`. To choose another
value, put it in the connection string:
`sqlite.New("file:database.db?_pragma=busy_timeout(1000)")`.

## PostgreSQL Storage

```go
import (
    "github.com/dpup/prefab/plugins/storage/postgres"
)

store, err := postgres.SafeNew(
    "postgres://user:password@db.example.com/app?sslmode=verify-full",
    postgres.WithSchema("myapp"),
    postgres.WithPrefix("prefab_"),
)
if err != nil {
    return err // Safe to log: no driver text, no part of the connection string.
}
s := prefab.New(prefab.WithPlugin(storage.Plugin(store)))
```

Prefer `SafeNew` to `New` (which panics with the same message).

When the store cannot be opened the error is a `*postgres.ConnectError`. Its
message is fixed text plus a coarse category, for example
`failed to connect to PostgreSQL: authentication failed (...)`. The categories
are `invalid connection string`, `could not resolve host`, `connection refused`,
`timed out`, `network error`, `authentication failed`, `database does not
exist`, `permission denied`, `TLS error` and `other`. The driver's own message
is withheld because it quotes what it failed on, and with a malformed
connection string (an unescaped `@`, `?`, `#` or space in the password) that
can be part of the password. To see it while debugging:

```go
var ce *postgres.ConnectError
if errors.As(err, &ce) {
    fmt.Fprintln(os.Stderr, "DEBUG ONLY:", ce.Unredacted()) // may contain credentials
}
```

Never log `Unredacted()` in production or return it to a client.

## Table Names and Identifier Rules

The SQL stores keep unregistered models in a shared table and give each model
registered with `InitModel` its own table, named `<prefix><model name>`. The
model name is the snake-cased plural of the struct name (`CapitalCity` becomes
`capital_cities`), or the result of the model's `Name() string` method.

Schema (`postgres.WithSchema`), prefix (`WithPrefix`) and registered model names
end up in SQL text, so they must be plain identifiers:

- The schema must match `^[A-Za-z_][A-Za-z0-9_]*$` and be at most 63 bytes.
- The prefix (which may be empty) and the model name may contain only `A-Z`,
  `a-z`, `0-9` and `_`. The table name they form together must start with a
  letter or underscore and be at most 63 bytes. So `2fa_codes` is a valid model
  name behind the prefix `prefab_`, but not with an empty prefix.
- A model cannot be registered under the name `default` or `<prefix>default`
  (in any mix of case). That is the shared table, and a model given it as its
  own table could read and delete every other model's rows.
- An invalid schema or prefix fails `SafeNew` (and panics `New`); an invalid
  model name fails `InitModel`. The error wraps `storage.ErrInvalidIdentifier`.
- PostgreSQL identifiers are lower-cased, as PostgreSQL itself does for
  unquoted names: `WithPrefix("MyApp_")` uses tables named `myapp_...`.

- A model is only given its own table once `InitModel` has created it; if that
  fails the model stays in the shared table.

Never build a schema, prefix or `Name()` from request data. Custom `Store`
implementations that generate SQL should call `storage.ValidateIdentifier`,
`storage.ValidateTablePrefix` and `storage.ValidateModelTableName` on what they
build into statements, and quote it.

## Using Storage

Access storage in your services:

```go
func (s *Server) CreateItem(ctx context.Context, req *pb.CreateItemRequest) (*pb.Item, error) {
    store, ok := storage.FromContext(ctx)
    if !ok {
        return nil, errors.NewC("storage unavailable", codes.Internal)
    }

    item := &Item{
        ID:   uuid.New().String(),
        Name: req.Name,
    }

    if err := store.Put(ctx, "items", item.ID, item); err != nil {
        return nil, errors.Wrap(err, codes.Internal)
    }

    return item.ToProto(), nil
}

func (s *Server) GetItem(ctx context.Context, req *pb.GetItemRequest) (*pb.Item, error) {
    store, ok := storage.FromContext(ctx)
    if !ok {
        return nil, errors.NewC("storage unavailable", codes.Internal)
    }

    var item Item
    if err := store.Get(ctx, "items", req.Id, &item); err != nil {
        if errors.Is(err, storage.ErrNotFound) {
            return nil, errors.NewC("item not found", codes.NotFound)
        }
        return nil, errors.Wrap(err, codes.Internal)
    }

    return item.ToProto(), nil
}
```

## Storage Interface

The storage plugin implements a simple key-value interface:

```go
type Store interface {
    Get(ctx context.Context, bucket, key string, value interface{}) error
    Put(ctx context.Context, bucket, key string, value interface{}) error
    Delete(ctx context.Context, bucket, key string) error
    List(ctx context.Context, bucket string) ([]string, error)
}
```

## Token Storage

The auth plugin uses storage for token revocation when a storage plugin is
registered:

```go
s := prefab.New(
    prefab.WithPlugin(storage.Plugin(sqlite.New("app.db"))),
    prefab.WithPlugin(auth.Plugin()),  // Uses storage for token revocation
)
```

Revoked tokens are stored as `auth.BlockedToken{Key, ExpiresAt}` and deleted
after they expire, by a background loop the auth plugin runs (about hourly,
at most 1000 entries per run, stopped at shutdown). Without a storage plugin (or `auth.WithBlocklist`) the auth
plugin falls back to an in-memory blocklist: revocation then works within one
process only and is lost on restart, so use a shared store when running more
than one instance.
