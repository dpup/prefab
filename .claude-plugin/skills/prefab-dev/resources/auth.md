# Authentication

Prefab provides multiple authentication plugins for different use cases.

## Google OAuth

```go
import (
    "github.com/dpup/prefab"
    "github.com/dpup/prefab/plugins/auth"
    "github.com/dpup/prefab/plugins/auth/google"
)

s := prefab.New(
    prefab.WithPlugin(auth.Plugin()),
    prefab.WithPlugin(google.Plugin()),
)
```

The auth plugin needs a signing key and the server will not start without one.
Supply at least 32 random bytes (`openssl rand -hex 32`) as
`PF__AUTH__SIGNING_KEY`; for local development and tests add
`prefab.WithEphemeralSigningKeys()` to `prefab.New(...)` instead.

Configure via YAML:
```yaml
auth:
  # signingKey: a secret, set PF__AUTH__SIGNING_KEY instead of committing it
  expiration: 24h
  google:
    id: your-google-client-id
    secret: your-google-client-secret
```

## Password Authentication

```go
import (
    "github.com/dpup/prefab/plugins/auth/pwdauth"
)

s := prefab.New(
    prefab.WithPlugin(auth.Plugin()),
    prefab.WithPlugin(pwdauth.Plugin(
        pwdauth.WithAccountFinder(myAccountStore),
    )),
)
```

Passwords are hashed with Argon2id by default (`pwdauth.DefaultHasher`), which also verifies existing bcrypt hashes. Hash new passwords with `pwdauth.DefaultHasher.Generate`.

To migrate stored hashes as users sign in, implement `pwdauth.PasswordUpdater` on the account store. After a successful login with an outdated hash (bcrypt, or Argon2id with older parameters) the plugin stores a fresh one:

```go
// Must be a conditional update: only replace the hash the login verified
// against, so a concurrent password change is never undone.
func (s *accountStore) UpdatePasswordHash(ctx context.Context, accountID string, oldHash, newHash []byte) error {
    _, err := s.db.ExecContext(ctx,
        `UPDATE accounts SET password_hash = $1 WHERE id = $2 AND password_hash = $3`,
        newHash, accountID, oldHash)
    return err
}
```

Argon2id hashes are 97 bytes by default (bcrypt's are 60), so check the column width first.

Use `pwdauth.WithHasher` to tune parameters while still accepting bcrypt hashes (`pwdauth.MigratingHasher{Current: pwdauth.Argon2idHasher{Memory: 64 * 1024, Time: 3, Threads: 4}}`), to stay on bcrypt (`pwdauth.BcryptHasher{Cost: 12}`), or to supply your own. A bare `pwdauth.Argon2idHasher` does not verify bcrypt hashes. `pwdauthtest.PlaintextHasher` is for tests and examples only.

## Magic Link Authentication

Requires email and templates plugins:

```go
import (
    "github.com/dpup/prefab/plugins/auth/magiclink"
    "github.com/dpup/prefab/plugins/email"
    "github.com/dpup/prefab/plugins/templates"
)

s := prefab.New(
    prefab.WithPlugin(auth.Plugin()),
    prefab.WithPlugin(email.Plugin()),
    prefab.WithPlugin(templates.Plugin()),
    prefab.WithPlugin(magiclink.Plugin()),
)
```

Magic links are signed with their own key, `auth.magiclink.signingKey`
(`PF__AUTH__MAGICLINK__SIGNING_KEY`, at least 32 random bytes, different from
`auth.signingKey`), and `auth.magiclink.expiration` must be set. The server does
not start without the key unless `prefab.WithEphemeralSigningKeys()` is used.

The `email` credential must be a bare, printable-ASCII address with a host name
domain (`email.NormalizeAddress`): display names, quoted local parts, address
literals, `localhost`, white space and invisible or non-ASCII characters are
rejected with `InvalidArgument`. The domain is lower-cased, and that normalized
address is both mailed and used as the identity's subject and email.

## Fake Authentication (Testing)

```go
import (
    "github.com/dpup/prefab/plugins/auth/fakeauth"
)

s := prefab.New(
    prefab.WithPlugin(auth.Plugin()),
    prefab.WithPlugin(fakeauth.Plugin(
        fakeauth.WithDefaultIdentity(auth.Identity{
            Subject: "test-user-123",
            Email:   "test@example.com",
            Name:    "Test User",
        }),
        fakeauth.WithIdentityValidator(validateTestIdentity),
    )),
)
```

## API Key Authentication

For programmatic access to your API:

```go
import (
    "github.com/dpup/prefab/plugins/auth/apikey"
)

s := prefab.New(
    prefab.WithPlugin(auth.Plugin()),
    prefab.WithPlugin(apikey.Plugin(
        apikey.WithKeyFunc(func(ctx context.Context, key string) (*apikey.KeyOwner, error) {
            // Look up key in your database
            owner, err := db.GetAPIKeyOwner(ctx, key)
            if err != nil {
                return nil, err
            }
            return &apikey.KeyOwner{
                UserID:        owner.UserID,
                Email:         owner.Email,
                EmailVerified: true,
                Name:          owner.Name,
                KeyCreatedAt:  owner.CreatedAt,
            }, nil
        }),
        apikey.WithKeyPrefix("myapp"), // Keys will be "myapp_xxx..."
    )),
)
```

### Generating API Keys

```go
// In your user management service
func (s *Server) CreateAPIKey(ctx context.Context, req *pb.CreateAPIKeyRequest) (*pb.APIKey, error) {
    apiKeyPlugin := s.registry.Get("auth_apikey").(*apikey.APIPlugin)

    key := apiKeyPlugin.NewKey() // Generates "myapp_<random>"

    // Store key hash in database (never store plain key)
    if err := s.db.StoreAPIKey(ctx, req.UserId, hashKey(key)); err != nil {
        return nil, err
    }

    // Return plain key to user (only time it's visible)
    return &pb.APIKey{Key: key}, nil
}
```

### Client Usage

```bash
curl -H "Authorization: myapp_abc123def456..." https://api.example.com/endpoint
```

## Accessing Identity in Handlers

```go
func (s *Server) GetProfile(ctx context.Context, req *pb.GetProfileRequest) (*pb.Profile, error) {
    identity, ok := auth.IdentityFromContext(ctx)
    if !ok {
        return nil, errors.NewC("unauthorized", codes.Unauthenticated)
    }

    return &pb.Profile{
        Id:    identity.Subject,
        Email: identity.Email,
        Name:  identity.Name,
    }, nil
}
```

## Authentication Configuration

```yaml
auth:
  # signingKey: required, at least 32 random bytes. Set PF__AUTH__SIGNING_KEY.
  expiration: 24h                    # Token lifetime (default 24h; at least 1s, always with a unit)
  # audience: billing-api            # aud claim; defaults to the server address. Set but empty is a startup error

  google:
    id: google-client-id
    secret: google-client-secret
```

Environment variables:
```bash
export PF__AUTH__SIGNING_KEY="$(openssl rand -hex 32)"  # generate once and store it
export PF__AUTH__GOOGLE__ID=your-client-id
export PF__AUTH__GOOGLE__SECRET=your-client-secret
```
