package auth

import (
	"container/heap"
	"context"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/dpup/prefab/errors"
	"github.com/dpup/prefab/logging"
	"github.com/dpup/prefab/plugins/storage"
	"google.golang.org/grpc/codes"
)

type blocklistKey struct{}

// ErrNoBlocklist is returned by Block and IsBlocked when the context carries
// no blocklist, so that a revocation that cannot happen is never mistaken for
// one that did, and a token whose revocation cannot be checked is never
// mistaken for one that was not revoked. Request contexts of a server with
// the auth plugin always carry a blocklist, and so do contexts from the
// ForTest helpers (see WithSigningKeyForTest).
var ErrNoBlocklist = errors.NewC("auth: no blocklist in context: the auth plugin is not registered or not "+
	"initialized, or the context did not pass through the server's request config", codes.Internal)

// BlocklistExpiryMargin is added to a token's expiry when it is blocked by the
// auth plugin, so that the entry outlives the token on servers whose clocks
// disagree slightly.
const BlocklistExpiryMargin = time.Minute

// RevocationExpiry returns how long a blocklist entry that revokes a session
// must be kept: until tokenExpiry, or until an identity token issued right now
// would expire, whichever is later, plus BlocklistExpiryMargin.
//
// The token's own expiry is not enough. The blocklist is keyed on the session
// ID (`jti`), and IdentityToken(ctx, identity) issues a new token for the same
// session with a later expiry, which is how an application refreshes a
// session. Any such copy was issued before now, so it expires no later than
// now plus the configured lifetime (`auth.expiration`).
func RevocationExpiry(ctx context.Context, tokenExpiry time.Time) time.Time {
	latest := timeFunc().Add(expirationFromContext(ctx))
	if tokenExpiry.After(latest) {
		latest = tokenExpiry
	}
	return latest.Add(BlocklistExpiryMargin)
}

// Blocklist records tokens that must no longer be accepted. By default
// identity tokens are valid until they expire; the blocklist is how a token is
// revoked before then, for example on logout. It is consulted every time an
// identity token is validated.
//
// The auth plugin uses, in order: the blocklist passed to WithBlocklist, one
// backed by the storage plugin if it is registered (NewBlocklist), or a
// built-in in-memory blocklist (NewMemoryBlocklist) whose entries are neither
// shared between instances nor kept across restarts.
//
// All methods accept a context.Context as the first parameter to enable proper
// cancellation, timeout, and tracing support through to the underlying storage.
//
// # Implementing a Blocklist
//
// Entries carry the time at which the blocked token expires, so that an
// implementation can drop them afterwards (a TTL, an expiring key, a periodic
// delete). An implementation may keep them longer but never shorter.
//
// Block must be atomic per key: when several calls race to block the same
// key, exactly one of them reports added == true. Prefab relies on this to
// make single-use tokens single-use (the magic-link plugin redeems a link by
// blocking its ID and only proceeds when added is true). With a database,
// insert under a unique key and map the conflict to added == false; a
// read-then-write is not enough. A blocklist shared by several server
// instances gives that guarantee across all of them; a per-process one only
// within the process.
type Blocklist interface {
	// IsBlocked checks if a token with the given key is blocked.
	IsBlocked(ctx context.Context, key string) (bool, error)

	// Block adds a key to the blocklist. The key is normally a token's ID
	// (`jti`). expiresAt is when the token itself expires and the entry may be
	// dropped; the zero time means unknown, and the entry must be kept
	// indefinitely.
	//
	// added reports whether this call blocked the key. It is false, with a nil
	// error, when the key was already blocked, and may be false when expiresAt
	// has already passed (there is nothing left to revoke). If err is non-nil
	// the key may not be blocked.
	Block(ctx context.Context, key string, expiresAt time.Time) (added bool, err error)
}

// BlocklistPurger is an optional interface for a Blocklist that needs to be
// told to drop expired entries. The auth plugin calls PurgeExpired from a
// background goroutine: shortly after startup and about once an hour after
// that, never while handling a request.
type BlocklistPurger interface {
	// PurgeExpired removes entries whose expiry has passed and returns how many
	// were removed. It should bound the work it does in one call and stop when
	// ctx is done (the auth plugin gives each run a deadline); whatever is left
	// is picked up by a later run.
	PurgeExpired(ctx context.Context) (int, error)
}

// IsBlocked checks if a token is blocked, using the blocklist in the context.
//
// It returns ErrNoBlocklist when the context has no blocklist. Before v0.7.0
// it reported "not blocked" in that case, which made a missing blocklist
// indistinguishable from a token that had not been revoked.
func IsBlocked(ctx context.Context, key string) (bool, error) {
	bl, ok := ctx.Value(blocklistKey{}).(Blocklist)
	if !ok || bl == nil {
		return false, errors.Mark(ErrNoBlocklist, 0)
	}
	return bl.IsBlocked(ctx, key)
}

// WithBlockist adds a blocklist to the context.
func WithBlockist(ctx context.Context, bl Blocklist) context.Context {
	return context.WithValue(ctx, blocklistKey{}, bl)
}

// Block revokes a token by adding its key (normally the `jti`, which is
// Identity.SessionID) to the blocklist in the context. expiresAt is when the
// token expires; pass an upper bound such as time.Now().Add(maxTokenLifetime)
// if the exact time is not known, or the zero time to keep the entry
// indefinitely.
//
// added is false when the key was already blocked. Unlike the MaybeBlock
// function it replaces, Block returns ErrNoBlocklist when the context has no
// blocklist instead of silently doing nothing.
func Block(ctx context.Context, key string, expiresAt time.Time) (added bool, err error) {
	bl, ok := ctx.Value(blocklistKey{}).(Blocklist)
	if !ok || bl == nil {
		return false, errors.Mark(ErrNoBlocklist, 0)
	}
	if key == "" {
		return false, errors.NewC("auth: cannot block an empty key", codes.InvalidArgument)
	}
	return bl.Block(ctx, key, expiresAt)
}

// NewBlocklist creates a Blocklist backed by a storage.Store. Use it when the
// store is shared by every instance of the service, so that a token revoked on
// one instance is rejected by all of them.
//
// Expired entries are deleted by PurgeExpired (see BlocklistPurger), which the
// auth plugin calls from a background goroutine. Entries written by versions
// before v0.7.0 have no expiry and are never purged; the upgrade notes have
// the statements that delete them.
//
// PurgeExpired lists the whole table (storage.Store has no way to list a
// part of it) and then deletes at most a thousand expired entries per run.
// That is fine for the number of sessions revoked within one token lifetime
// on most services; a very busy one is better served by a Blocklist over a
// store with native expiry (WithBlocklist).
//
// Atomicity of Block comes from the store: Create must fail with
// storage.ErrAlreadyExists when the primary key exists, as the stores shipped
// with prefab do.
func NewBlocklist(store storage.Store) Blocklist {
	return &basicBlocklist{store: store}
}

type basicBlocklist struct {
	store storage.Store
}

func (b *basicBlocklist) IsBlocked(ctx context.Context, key string) (bool, error) {
	// An entry counts for as long as it is stored, expired or not: by the time
	// it expires the token has too, and erring towards "blocked" is the safe
	// side if clocks disagree.
	return b.store.Exists(ctx, key, &BlockedToken{})
}

func (b *basicBlocklist) Block(ctx context.Context, key string, expiresAt time.Time) (bool, error) {
	err := b.store.Create(ctx, &BlockedToken{Key: key, ExpiresAt: expiresAt})
	if errors.Is(err, storage.ErrAlreadyExists) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// maxPurgePerRun is the most entries one call to basicBlocklist.PurgeExpired
// deletes, so that a large backlog (the first run after an upgrade, or after
// a long outage) is worked off over several short runs instead of one that
// holds a database busy. The auth plugin runs the next one sooner when a run
// stops at this limit.
const maxPurgePerRun = 1000

// PurgeExpired implements BlocklistPurger. See NewBlocklist for its cost.
func (b *basicBlocklist) PurgeExpired(ctx context.Context) (int, error) {
	var tokens []BlockedToken
	if err := b.store.List(ctx, &tokens, BlockedToken{}); err != nil {
		return 0, err
	}
	now := timeFunc()
	purged := 0
	for i := range tokens {
		if purged >= maxPurgePerRun {
			break
		}
		bt := &tokens[i]
		if !bt.expired(now) {
			continue
		}
		if err := ctx.Err(); err != nil {
			return purged, err
		}
		if err := b.store.Delete(ctx, bt); err != nil && !errors.Is(err, storage.ErrNotFound) {
			return purged, err
		}
		purged++
	}
	return purged, nil
}

// BlockedToken is a model for storing blocked tokens.
type BlockedToken struct {
	// Key identifies the blocked token, normally its `jti`.
	Key string

	// ExpiresAt is when the blocked token expires, after which the record can
	// be deleted. The zero time means the expiry is unknown (records written
	// before v0.7.0) and the record is kept.
	ExpiresAt time.Time
}

// Implements storage.Model. The receiver is a value so that stores can list
// into a []BlockedToken.
func (bt BlockedToken) PK() string {
	return bt.Key
}

func (bt BlockedToken) expired(now time.Time) bool {
	return !bt.ExpiresAt.IsZero() && !now.Before(bt.ExpiresAt)
}

// NewMemoryBlocklist creates a Blocklist that keeps blocked keys in the
// memory of this process. It is what the auth plugin uses when neither
// WithBlocklist nor a storage plugin provides one.
//
// Memory: one entry (the key, its expiry and bookkeeping, on the order of 150
// bytes for a UUID key) for every key blocked and not yet expired. The auth
// plugin blocks one key per logout and the magiclink plugin one per redeemed
// link, each kept for about one identity token lifetime (see
// RevocationExpiry), so the size is the number of logouts and redemptions per
// `auth.expiration`: 100,000 logouts a day with the default 24h lifetime is
// about 15 MB. Nothing caps it. Entries blocked with a zero expiry are kept
// until the process exits. Expired entries are dropped a few at a time by
// later calls, so no call ever scans the whole list.
//
// Revocations are not shared with other instances and are lost when the
// process restarts: a deployment with more than one instance, or one that must
// keep revocations across restarts, needs a shared blocklist.
func NewMemoryBlocklist() Blocklist {
	return &memoryBlocklist{entries: map[string]time.Time{}}
}

// memoryBlocklistDropPerCall is how many expired entries a single IsBlocked
// or Block removes at most. Each call adds at most one entry, so removing up
// to several keeps the list at its live size without any call paying for a
// full sweep.
const memoryBlocklistDropPerCall = 8

type memoryBlocklist struct {
	mu      sync.Mutex
	entries map[string]time.Time // key -> expiry, zero for never

	// expiries orders the entries that expire by expiry, soonest first. An
	// item is stale when the key has since been dropped or blocked again with
	// a different expiry; stale items are discarded when they surface.
	expiries expiryHeap
}

type expiryItem struct {
	key       string
	expiresAt time.Time
}

// expiryHeap implements heap.Interface as a min-heap on expiresAt.
type expiryHeap []expiryItem

func (h expiryHeap) Len() int           { return len(h) }
func (h expiryHeap) Less(i, j int) bool { return h[i].expiresAt.Before(h[j].expiresAt) }
func (h expiryHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *expiryHeap) Push(x any)        { *h = append(*h, x.(expiryItem)) }
func (h *expiryHeap) Pop() any {
	old := *h
	item := old[len(old)-1]
	old[len(old)-1] = expiryItem{}
	*h = old[:len(old)-1]
	return item
}

func (m *memoryBlocklist) IsBlocked(_ context.Context, key string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := timeFunc()
	m.dropExpiredLocked(now, memoryBlocklistDropPerCall)
	return m.blockedLocked(key, now), nil
}

// blockedLocked reports whether key is blocked at now. An entry that has
// expired does not count, whether or not it has been dropped yet.
func (m *memoryBlocklist) blockedLocked(key string, now time.Time) bool {
	expiresAt, ok := m.entries[key]
	if !ok {
		return false
	}
	return expiresAt.IsZero() || now.Before(expiresAt)
}

// Block checks and inserts under one lock, so concurrent calls for the same
// key cannot both report added.
func (m *memoryBlocklist) Block(_ context.Context, key string, expiresAt time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := timeFunc()
	m.dropExpiredLocked(now, memoryBlocklistDropPerCall)
	if m.blockedLocked(key, now) {
		return false, nil
	}
	if !expiresAt.IsZero() && !now.Before(expiresAt) {
		// The token has already expired, so there is nothing to revoke and an
		// entry would not be kept. Report "not added" rather than let every
		// caller racing on an expired key believe it was the first.
		return false, nil
	}
	m.entries[key] = expiresAt
	if !expiresAt.IsZero() {
		heap.Push(&m.expiries, expiryItem{key: key, expiresAt: expiresAt})
	}
	return true, nil
}

// dropExpiredLocked removes up to limit expired entries, soonest expiry
// first, and returns how many it removed. The cost is O(limit log n).
func (m *memoryBlocklist) dropExpiredLocked(now time.Time, limit int) int {
	dropped := 0
	for dropped < limit && len(m.expiries) > 0 && !now.Before(m.expiries[0].expiresAt) {
		item := heap.Pop(&m.expiries).(expiryItem)
		// Only if the entry is still the one this item was pushed for.
		if current, ok := m.entries[item.key]; ok && current.Equal(item.expiresAt) {
			delete(m.entries, item.key)
			dropped++
		}
	}
	return dropped
}

// PurgeExpired implements BlocklistPurger. It works in small batches and
// releases the lock between them, so it never holds up requests for long.
func (m *memoryBlocklist) PurgeExpired(ctx context.Context) (int, error) {
	const batch = 256
	purged := 0
	for {
		if err := ctx.Err(); err != nil {
			return purged, err
		}
		m.mu.Lock()
		n := m.dropExpiredLocked(timeFunc(), batch)
		more := len(m.expiries) > 0 && !timeFunc().Before(m.expiries[0].expiresAt)
		m.mu.Unlock()
		purged += n
		if !more {
			return purged, nil
		}
	}
}

// Timing of the background purge. Variables so that tests can shorten them.
var (
	// purgeInterval is the time between two purges of a BlocklistPurger.
	purgeInterval = time.Hour

	// purgeInitialDelay is the time between startup and the first purge, which
	// drops what expired while the server was down. Not zero: instances that
	// start together should not all purge at the same instant, and startup
	// itself is not held up.
	purgeInitialDelay = 30 * time.Second

	// purgeBacklogDelay replaces purgeInterval after a run that stopped at
	// maxPurgePerRun, so that a backlog is worked off promptly.
	purgeBacklogDelay = time.Minute

	// purgeRunTimeout bounds one call to PurgeExpired.
	purgeRunTimeout = 2 * time.Minute
)

// jittered returns d changed by a random amount of up to a quarter either
// way, so that the instances of a service drift apart rather than purge a
// shared store in step.
func jittered(d time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	const spread = 0.25
	return time.Duration(float64(d) * (1 - spread + 2*spread*rand.Float64())) //nolint:gosec // jitter, not a secret
}

// blocklistJanitor purges a BlocklistPurger in the background. It replaces
// purging while a token was being blocked: that put a scan of the whole
// blocklist on the logout request path.
type blocklistJanitor struct {
	purger BlocklistPurger
	cancel context.CancelFunc
	done   chan struct{}
}

// startBlocklistJanitor starts the purge loop. ctx supplies the logger; the
// loop runs until stop is called, whatever happens to ctx.
func startBlocklistJanitor(ctx context.Context, purger BlocklistPurger) *blocklistJanitor {
	ctx, cancel := context.WithCancel(context.WithoutCancel(logging.EnsureLogger(ctx)))
	j := &blocklistJanitor{purger: purger, cancel: cancel, done: make(chan struct{})}
	go j.run(ctx)
	return j
}

func (j *blocklistJanitor) run(ctx context.Context) {
	defer close(j.done)
	timer := time.NewTimer(jittered(purgeInitialDelay))
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		next := purgeInterval
		if j.purgeOnce(ctx) >= maxPurgePerRun {
			next = purgeBacklogDelay
		}
		timer.Reset(jittered(next))
	}
}

// purgeOnce runs one purge and logs the outcome. A failure is logged and the
// loop carries on: the next run tries again.
func (j *blocklistJanitor) purgeOnce(ctx context.Context) (purged int) {
	defer func() {
		if r := recover(); r != nil {
			logging.Errorw(ctx, "auth: panic while purging expired blocklist entries", "panic", r)
		}
	}()
	runCtx, cancel := context.WithTimeout(ctx, purgeRunTimeout)
	defer cancel()
	n, err := j.purger.PurgeExpired(runCtx)
	switch {
	case err != nil && ctx.Err() != nil:
		// Shutting down.
	case err != nil:
		logging.Errorw(ctx, "auth: failed to purge expired blocklist entries", "error", err, "purged", n)
	case n > 0:
		logging.Infow(ctx, "auth: purged expired blocklist entries", "count", n)
	}
	return n
}

// stop ends the purge loop and waits for a run in progress to return, or for
// ctx to be done.
func (j *blocklistJanitor) stop(ctx context.Context) error {
	j.cancel()
	select {
	case <-j.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Attempts and pauses for revoking a credential within one request. A store
// that is briefly unavailable (a lock, a failover, a dropped connection)
// usually answers on the second or third try; a client that is told to retry
// a logout often does not.
var (
	revokeAttempts = 3
	revokeBackoff  = 50 * time.Millisecond
)

// revoke blocks key until expiresAt, retrying a failed attempt a few times
// with a short, growing pause. It returns the last error if every attempt
// failed, and stops early when ctx is done. A missing blocklist is not
// retried: it will not appear.
func revoke(ctx context.Context, key string, expiresAt time.Time) error {
	var err error
	for attempt := range revokeAttempts {
		if attempt > 0 {
			timer := time.NewTimer(jittered(revokeBackoff << (attempt - 1)))
			select {
			case <-ctx.Done():
				timer.Stop()
				return err
			case <-timer.C:
			}
		}
		if _, err = Block(ctx, key, expiresAt); err == nil || errors.Is(err, ErrNoBlocklist) {
			return err
		}
	}
	return err
}
