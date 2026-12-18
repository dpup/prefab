package auth

import (
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dpup/prefab"
	"github.com/dpup/prefab/errors"
	"github.com/dpup/prefab/internal/logtest"
	"github.com/dpup/prefab/logging"
	"github.com/dpup/prefab/plugins/eventbus"
	"github.com/dpup/prefab/plugins/storage"
	"github.com/dpup/prefab/plugins/storage/memstore"
	"github.com/dpup/prefab/plugins/storage/sqlite"
	"github.com/dpup/prefab/serverutil"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// stubTime makes the package clock return a settable time for the test.
func stubTime(t *testing.T, start time.Time) *time.Time {
	t.Helper()
	now := start
	orig := timeFunc
	timeFunc = func() time.Time { return now }
	t.Cleanup(func() { timeFunc = orig })
	return &now
}

// Both shipped implementations satisfy the same contract.
func blocklistImplementations() map[string]func() Blocklist {
	return map[string]func() Blocklist{
		"memory":  NewMemoryBlocklist,
		"storage": func() Blocklist { return NewBlocklist(memstore.New()) },
	}
}

func TestBlocklist_contract(t *testing.T) {
	for name, newBlocklist := range blocklistImplementations() {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			bl := newBlocklist()
			exp := time.Now().Add(time.Hour)

			blocked, err := bl.IsBlocked(ctx, "a")
			require.NoError(t, err)
			assert.False(t, blocked)

			added, err := bl.Block(ctx, "a", exp)
			require.NoError(t, err)
			assert.True(t, added, "the first Block adds the key")

			added, err = bl.Block(ctx, "a", exp)
			require.NoError(t, err, "blocking a blocked key is not an error")
			assert.False(t, added, "the second Block does not")

			blocked, err = bl.IsBlocked(ctx, "a")
			require.NoError(t, err)
			assert.True(t, blocked)

			blocked, err = bl.IsBlocked(ctx, "b")
			require.NoError(t, err)
			assert.False(t, blocked, "other keys are unaffected")

			// A zero expiry means "keep".
			added, err = bl.Block(ctx, "forever", time.Time{})
			require.NoError(t, err)
			assert.True(t, added)
			if purger, ok := bl.(BlocklistPurger); ok {
				_, err = purger.PurgeExpired(ctx)
				require.NoError(t, err)
			}
			blocked, err = bl.IsBlocked(ctx, "forever")
			require.NoError(t, err)
			assert.True(t, blocked)
		})
	}
}

// Of any number of concurrent attempts to block one key, exactly one is told
// it added the key. Single-use tokens are built on this.
func TestBlocklist_blockIsAtomic(t *testing.T) {
	for name, newBlocklist := range blocklistImplementations() {
		t.Run(name, func(t *testing.T) {
			bl := newBlocklist()
			exp := time.Now().Add(time.Hour)

			for round := range 50 {
				key := "key-" + strconv.Itoa(round)
				const attempts = 32
				var winners atomic.Int32
				var wg sync.WaitGroup
				start := make(chan struct{})
				for range attempts {
					wg.Go(func() {
						<-start
						added, err := bl.Block(context.Background(), key, exp)
						if err == nil && added {
							winners.Add(1)
						}
					})
				}
				close(start)
				wg.Wait()
				require.Equal(t, int32(1), winners.Load(), "round %d", round)
			}
		})
	}
}

func TestMemoryBlocklist_entriesExpireWithTheToken(t *testing.T) {
	now := stubTime(t, time.Now())
	bl := NewMemoryBlocklist().(*memoryBlocklist)
	ctx := t.Context()

	added, err := bl.Block(ctx, "short", now.Add(time.Minute))
	require.NoError(t, err)
	require.True(t, added)
	_, err = bl.Block(ctx, "long", now.Add(time.Hour))
	require.NoError(t, err)

	*now = now.Add(time.Minute - time.Nanosecond)
	blocked, _ := bl.IsBlocked(ctx, "short")
	assert.True(t, blocked, "blocked right up to the expiry")

	*now = now.Add(time.Nanosecond)
	blocked, _ = bl.IsBlocked(ctx, "short")
	assert.False(t, blocked, "dropped once the token has expired")
	blocked, _ = bl.IsBlocked(ctx, "long")
	assert.True(t, blocked)
	assert.Len(t, bl.entries, 1, "the expired entry is gone, not just hidden")

	// An expiry that has already passed leaves nothing behind and is not
	// reported as added, so callers racing on an expired key all lose.
	added, err = bl.Block(ctx, "stale", now.Add(-time.Second))
	require.NoError(t, err)
	assert.False(t, added)
	assert.Len(t, bl.entries, 1)
}

// The in-memory blocklist cannot be grown without bound by logging out again
// and again: entries for expired tokens are dropped as new ones arrive.
func TestMemoryBlocklist_isBounded(t *testing.T) {
	now := stubTime(t, time.Now())
	bl := NewMemoryBlocklist().(*memoryBlocklist)
	ctx := t.Context()

	const lifetime = time.Hour
	const perStep = 500
	peak := 0
	// Ten token lifetimes of steady revocations, 500 every 10 minutes: at most
	// 6 * 500 = 3000 entries are live at any time.
	for step := range 60 {
		for i := range perStep {
			added, err := bl.Block(ctx, fmt.Sprintf("k-%d-%d", step, i), now.Add(lifetime))
			require.NoError(t, err)
			require.True(t, added)
		}
		peak = max(peak, len(bl.entries))
		assert.Len(t, bl.expiries, len(bl.entries), "the expiry index does not outgrow the entries")
		*now = now.Add(10 * time.Minute)
	}
	const live = 6 * perStep
	assert.LessOrEqual(t, peak, live+perStep, "size stays close to the live entries")

	n, err := bl.PurgeExpired(ctx)
	require.NoError(t, err)
	assert.Positive(t, n)
	assert.LessOrEqual(t, len(bl.entries), live)
	assert.Len(t, bl.expiries, len(bl.entries))
}

// No call sweeps the whole list: each one removes a few expired entries at
// most, however many have expired. An expired entry that has not been removed
// yet does not count as blocked.
func TestMemoryBlocklist_workPerCallIsBounded(t *testing.T) {
	now := stubTime(t, time.Now())
	bl := NewMemoryBlocklist().(*memoryBlocklist)
	ctx := t.Context()

	const n = 1000
	for i := range n {
		_, err := bl.Block(ctx, "k"+strconv.Itoa(i), now.Add(time.Minute))
		require.NoError(t, err)
	}
	_, err := bl.Block(ctx, "forever", time.Time{})
	require.NoError(t, err)
	require.Len(t, bl.entries, n+1)

	*now = now.Add(2 * time.Minute)

	blocked, err := bl.IsBlocked(ctx, "k999")
	require.NoError(t, err)
	assert.False(t, blocked, "expired, though still stored")
	assert.Len(t, bl.entries, n+1-memoryBlocklistDropPerCall, "one call removes a bounded number of entries")

	added, err := bl.Block(ctx, "new", now.Add(time.Hour))
	require.NoError(t, err)
	assert.True(t, added)
	assert.Len(t, bl.entries, n+2-2*memoryBlocklistDropPerCall)

	// The background purge finishes the job, in batches.
	purged, err := bl.PurgeExpired(ctx)
	require.NoError(t, err)
	assert.Equal(t, n-2*memoryBlocklistDropPerCall, purged)
	assert.Len(t, bl.entries, 2, "the entry without an expiry and the new one remain")
	for key, want := range map[string]bool{"forever": true, "new": true, "k0": false} {
		blocked, err := bl.IsBlocked(ctx, key)
		require.NoError(t, err)
		assert.Equal(t, want, blocked, key)
	}

	// A cancelled purge stops.
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	_, err = bl.PurgeExpired(cancelled)
	require.ErrorIs(t, err, context.Canceled)
}

// A key can be blocked again after its entry expired. The index entry left
// over from the first time must not remove the second.
func TestMemoryBlocklist_reblockedKeySurvivesItsOldExpiry(t *testing.T) {
	now := stubTime(t, time.Now())
	bl := NewMemoryBlocklist().(*memoryBlocklist)
	ctx := t.Context()

	// Enough keys ahead of "k" in expiry order that its stale index entry is
	// not reached by the calls below.
	for i := range 3 * memoryBlocklistDropPerCall {
		_, err := bl.Block(ctx, "filler"+strconv.Itoa(i), now.Add(30*time.Second))
		require.NoError(t, err)
	}
	added, err := bl.Block(ctx, "k", now.Add(time.Minute))
	require.NoError(t, err)
	require.True(t, added)

	*now = now.Add(2 * time.Minute)
	added, err = bl.Block(ctx, "k", now.Add(time.Hour))
	require.NoError(t, err)
	assert.True(t, added, "the first entry had expired, so this call blocks the key anew")

	_, err = bl.PurgeExpired(ctx)
	require.NoError(t, err)
	blocked, err := bl.IsBlocked(ctx, "k")
	require.NoError(t, err)
	assert.True(t, blocked, "still blocked: the old expiry does not apply to the new entry")

	*now = now.Add(time.Hour)
	blocked, err = bl.IsBlocked(ctx, "k")
	require.NoError(t, err)
	assert.False(t, blocked)
	assert.Empty(t, bl.entries)
	assert.Empty(t, bl.expiries)
}

func TestStorageBlocklist_storesExpiryAndPurges(t *testing.T) {
	now := stubTime(t, time.Now())
	store := memstore.New()
	bl := NewBlocklist(store)
	ctx := t.Context()

	exp := now.Add(time.Hour).UTC().Truncate(time.Second)
	_, err := bl.Block(ctx, "expiring", exp)
	require.NoError(t, err)
	_, err = bl.Block(ctx, "later", now.Add(3*time.Hour))
	require.NoError(t, err)
	// A record from before v0.7.0: no expiry.
	require.NoError(t, store.Create(ctx, &BlockedToken{Key: "legacy"}))

	var stored BlockedToken
	require.NoError(t, store.Read(ctx, "expiring", &stored))
	assert.True(t, exp.Equal(stored.ExpiresAt), "the token's expiry is stored with the entry")

	purger, ok := bl.(BlocklistPurger)
	require.True(t, ok)

	n, err := purger.PurgeExpired(ctx)
	require.NoError(t, err)
	assert.Zero(t, n, "nothing has expired yet")

	*now = now.Add(2 * time.Hour)
	n, err = purger.PurgeExpired(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, n)

	for key, want := range map[string]bool{"expiring": false, "later": true, "legacy": true} {
		blocked, err := bl.IsBlocked(ctx, key)
		require.NoError(t, err)
		assert.Equal(t, want, blocked, key)
	}

	// However long ago a record without an expiry was written, it is kept.
	*now = now.Add(10 * 365 * 24 * time.Hour)
	_, err = purger.PurgeExpired(ctx)
	require.NoError(t, err)
	blocked, err := bl.IsBlocked(ctx, "legacy")
	require.NoError(t, err)
	assert.True(t, blocked, "a 0.6.x record is never purged")
}

// One purge deletes a bounded number of entries; a backlog takes several.
func TestStorageBlocklist_purgeIsBoundedPerRun(t *testing.T) {
	now := stubTime(t, time.Now())
	bl := NewBlocklist(memstore.New())
	ctx := t.Context()

	const total = 2*maxPurgePerRun + 300
	for i := range total {
		_, err := bl.Block(ctx, "k"+strconv.Itoa(i), now.Add(time.Minute))
		require.NoError(t, err)
	}
	_, err := bl.Block(ctx, "live", now.Add(time.Hour))
	require.NoError(t, err)
	*now = now.Add(2 * time.Minute)

	purger := bl.(BlocklistPurger)
	var runs []int
	for range 4 {
		n, err := purger.PurgeExpired(ctx)
		require.NoError(t, err)
		runs = append(runs, n)
	}
	assert.Equal(t, []int{maxPurgePerRun, maxPurgePerRun, 300, 0}, runs)
	blocked, err := bl.IsBlocked(ctx, "live")
	require.NoError(t, err)
	assert.True(t, blocked)

	// A cancelled run stops and says how far it got.
	_, err = bl.Block(ctx, "expired-later", now.Add(time.Second))
	require.NoError(t, err)
	*now = now.Add(time.Minute)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	n, err := purger.PurgeExpired(cancelled)
	require.ErrorIs(t, err, context.Canceled)
	assert.Zero(t, n)
}

// The reviewer's reproduction: purging a large memstore-backed blocklist while
// another goroutine keeps blocking tokens. memstore.List used to take the read
// lock and then call Read, which takes it again; with a writer queued between
// the two the store deadlocked for good.
func TestStorageBlocklist_purgeDoesNotDeadlockWithConcurrentWriters(t *testing.T) {
	bl := NewBlocklist(memstore.New())
	ctx := t.Context()
	past := time.Now().Add(-time.Hour)
	const rows = 30000
	// Block refuses nothing here: the storage blocklist records what it is
	// given, expired or not.
	for i := range rows {
		_, err := bl.Block(ctx, "k"+strconv.Itoa(i), past)
		require.NoError(t, err)
	}

	stop := make(chan struct{})
	var writes atomic.Int64
	var wg sync.WaitGroup
	for w := range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				_, _ = bl.Block(context.Background(), fmt.Sprintf("w%d-%d", w, i), time.Now().Add(time.Hour))
				writes.Add(1)
			}
		}()
	}

	done := make(chan int)
	go func() {
		total := 0
		for {
			n, err := bl.(BlocklistPurger).PurgeExpired(context.Background())
			if err != nil || n == 0 {
				done <- total
				return
			}
			total += n
		}
	}()

	select {
	case total := <-done:
		assert.Equal(t, rows, total)
	case <-time.After(60 * time.Second):
		t.Fatal("PurgeExpired did not return while other goroutines were blocking tokens: deadlock")
	}
	close(stop)
	wg.Wait()
	assert.Positive(t, writes.Load(), "the writers made progress too")
}

// failingStore fails the operations a test asks it to.
type failingStore struct {
	storage.Store
	createErr error
	listErr   error
}

func (s *failingStore) Create(ctx context.Context, models ...storage.Model) error {
	if s.createErr != nil {
		return s.createErr
	}
	return s.Store.Create(ctx, models...)
}

func (s *failingStore) List(ctx context.Context, models any, filter storage.Model) error {
	if s.listErr != nil {
		return s.listErr
	}
	return s.Store.List(ctx, models, filter)
}

// A storage failure is reported. Before v0.7.0 every error except "already
// exists" was swallowed, so a logout that revoked nothing looked successful.
func TestStorageBlocklist_reportsStoreErrors(t *testing.T) {
	boom := errors.New("database is down")
	bl := NewBlocklist(&failingStore{Store: memstore.New(), createErr: boom, listErr: boom})

	added, err := bl.Block(t.Context(), "k", time.Now().Add(time.Hour))
	require.ErrorIs(t, err, boom)
	assert.False(t, added)

	_, err = bl.(BlocklistPurger).PurgeExpired(t.Context())
	require.ErrorIs(t, err, boom)
}

func TestIsBlockedAndBlock_viaContext(t *testing.T) {
	bl := NewMemoryBlocklist()
	ctx := WithBlockist(t.Context(), bl)

	added, err := Block(ctx, "token123", time.Now().Add(time.Hour))
	require.NoError(t, err)
	assert.True(t, added)

	added, err = Block(ctx, "token123", time.Now().Add(time.Hour))
	require.NoError(t, err)
	assert.False(t, added)

	blocked, err := IsBlocked(ctx, "token123")
	require.NoError(t, err)
	assert.True(t, blocked)

	blocked, err = IsBlocked(ctx, "token456")
	require.NoError(t, err)
	assert.False(t, blocked)

	_, err = Block(ctx, "", time.Now().Add(time.Hour))
	require.Error(t, err, "an empty key is never blocked")
}

// Block never pretends: without a blocklist it is an error, not a no-op.
func TestBlock_noBlocklistInContextIsAnError(t *testing.T) {
	added, err := Block(t.Context(), "any-token", time.Now().Add(time.Hour))
	require.ErrorIs(t, err, ErrNoBlocklist)
	assert.False(t, added)

	_, err = Block(context.WithValue(t.Context(), blocklistKey{}, nil), "any-token", time.Now().Add(time.Hour))
	require.ErrorIs(t, err, ErrNoBlocklist)
}

// Nor does IsBlocked: "cannot tell" is an error, never "not blocked". A token
// is therefore not accepted on a context where its revocation cannot be
// checked.
func TestIsBlocked_noBlocklistInContextIsAnError(t *testing.T) {
	for name, ctx := range map[string]context.Context{
		"no blocklist":  t.Context(),
		"nil blocklist": context.WithValue(t.Context(), blocklistKey{}, nil),
	} {
		blocked, err := IsBlocked(ctx, "any-token")
		require.ErrorIs(t, err, ErrNoBlocklist, name)
		assert.False(t, blocked, name)
		assert.Equal(t, codes.Internal, status.Code(err), name)
	}

	// ParseIdentityToken fails closed on such a context, and so do the
	// extractors a request goes through.
	p := initPlugin(t)
	withBlocklist := pluginCtx(t, p, "http://localhost:8000")
	token, err := IdentityToken(withBlocklist, someIdentity)
	require.NoError(t, err)
	_, err = ParseIdentityToken(withBlocklist, token)
	require.NoError(t, err, "control")

	without := context.WithValue(withBlocklist, blocklistKey{}, nil)
	id, err := ParseIdentityToken(without, token)
	require.ErrorIs(t, err, ErrNoBlocklist)
	assert.Equal(t, Identity{}, id)
	_, err = IdentityFromContext(metadataCtx(without, "authorization", "Bearer "+token))
	require.ErrorIs(t, err, ErrNoBlocklist)

	// The test helpers supply one, so handler tests keep working.
	forTest := WithSigningKeyForTest(serverutil.WithAddress(t.Context(), "http://localhost:8000"))
	token, err = IdentityToken(forTest, someIdentity)
	require.NoError(t, err)
	_, err = ParseIdentityToken(forTest, token)
	require.NoError(t, err)
	_, err = Block(forTest, someIdentity.SessionID, time.Now().Add(time.Hour))
	require.NoError(t, err)
	_, err = ParseIdentityToken(forTest, token)
	require.ErrorIs(t, err, ErrRevoked)

	// And they keep a blocklist that is already there.
	mine := NewMemoryBlocklist()
	kept := WithSigningKeyForTest(WithBlockist(t.Context(), mine))
	assert.Same(t, mine, kept.Value(blocklistKey{}))
}

func TestBlockedToken_PK(t *testing.T) {
	bt := &BlockedToken{Key: "test-key-123"}
	assert.Equal(t, "test-key-123", bt.PK())
}

// countingPurger records how often it is purged.
type countingPurger struct {
	Blocklist
	purges atomic.Int32
	// result is what each run reports; nil means (0, nil).
	result func(run int32) (int, error)
	// sawDeadline records whether the last run was given a deadline.
	sawDeadline atomic.Bool
}

func (c *countingPurger) PurgeExpired(ctx context.Context) (int, error) {
	run := c.purges.Add(1)
	_, hasDeadline := ctx.Deadline()
	c.sawDeadline.Store(hasDeadline)
	if c.result != nil {
		return c.result(run)
	}
	return 0, nil
}

// fastPurge shortens the timing of the background purge for a test.
func fastPurge(t *testing.T, initial, interval, backlog time.Duration) {
	t.Helper()
	origInitial, origInterval, origBacklog := purgeInitialDelay, purgeInterval, purgeBacklogDelay
	purgeInitialDelay, purgeInterval, purgeBacklogDelay = initial, interval, backlog
	t.Cleanup(func() { purgeInitialDelay, purgeInterval, purgeBacklogDelay = origInitial, origInterval, origBacklog })
}

// A blocklist that needs purging is purged in the background: not during
// Init, not when a token is blocked, and not after Shutdown.
func TestAuthPlugin_purgesBlocklistInTheBackground(t *testing.T) {
	fastPurge(t, 40*time.Millisecond, 20*time.Millisecond, time.Hour)
	purger := &countingPurger{Blocklist: NewMemoryBlocklist()}
	p := Plugin(WithSigningKey(testStrongKey), WithExpiration(time.Hour), WithBlocklist(purger))
	rec := logtest.New()
	require.NoError(t, p.Init(logging.With(t.Context(), rec.Logger()), &prefab.Registry{}))
	t.Cleanup(func() { _ = p.Shutdown(context.Background()) })
	assert.Zero(t, purger.purges.Load(), "Init does not purge: startup is not held up by it")

	// Nothing on the request path purges.
	ctx := p.injectBlocklist(t.Context())
	for i := range 50 {
		_, err := Block(ctx, "k"+strconv.Itoa(i), time.Now().Add(time.Hour))
		require.NoError(t, err)
		_, err = IsBlocked(ctx, "k"+strconv.Itoa(i))
		require.NoError(t, err)
	}
	assert.Zero(t, purger.purges.Load(), "blocking and checking tokens does not purge")

	// The loop does, after the initial delay and then repeatedly.
	require.Eventually(t, func() bool { return purger.purges.Load() >= 3 }, 5*time.Second, 5*time.Millisecond)
	assert.True(t, purger.sawDeadline.Load(), "each run is given a deadline")

	// Shutdown stops it and waits for it.
	require.NoError(t, p.Shutdown(t.Context()))
	after := purger.purges.Load()
	time.Sleep(100 * time.Millisecond)
	assert.Equal(t, after, purger.purges.Load(), "no purge after Shutdown")
	require.NoError(t, p.Shutdown(t.Context()), "Shutdown twice is fine")
}

// The plugin is a prefab.ShutdownPlugin, so the server stops the loop.
func TestAuthPlugin_isAShutdownPlugin(t *testing.T) {
	var p prefab.Plugin = Plugin()
	_, ok := p.(prefab.ShutdownPlugin)
	assert.True(t, ok)

	// Without Init, and with the in-memory blocklist (which needs no loop),
	// there is nothing to stop.
	require.NoError(t, Plugin().Shutdown(t.Context()))
	mem := initPlugin(t)
	assert.Nil(t, mem.janitor)
	require.NoError(t, mem.Shutdown(t.Context()))

	// A storage-backed blocklist gets one.
	registry := &prefab.Registry{}
	registry.Register(storage.Plugin(memstore.New()))
	stored := Plugin(WithSigningKey(testStrongKey))
	require.NoError(t, stored.Init(initCtx(t), registry))
	assert.NotNil(t, stored.janitor)
	require.NoError(t, stored.Shutdown(t.Context()))
	assert.Nil(t, stored.janitor)
}

// A failed purge is logged and the loop carries on. A purge that panics does
// not take the process down.
func TestBlocklistJanitor_errorsAreLoggedAndTheLoopContinues(t *testing.T) {
	fastPurge(t, time.Millisecond, 5*time.Millisecond, time.Hour)
	boom := errors.New("database is down")
	purger := &countingPurger{result: func(run int32) (int, error) {
		switch run {
		case 1:
			return 0, boom
		case 2:
			panic("purger bug")
		case 3:
			return 7, nil
		}
		return 0, nil
	}}
	rec := logtest.New()
	j := startBlocklistJanitor(logging.With(t.Context(), rec.Logger()), purger)
	require.Eventually(t, func() bool { return purger.purges.Load() >= 4 }, 5*time.Second, time.Millisecond)
	require.NoError(t, j.stop(t.Context()))

	errs := strings.Join(rec.Level("error"), "\n")
	assert.Contains(t, errs, "failed to purge expired blocklist entries")
	assert.Contains(t, errs, "database is down")
	assert.Contains(t, errs, "panic while purging")
	assert.Contains(t, strings.Join(rec.Level("info"), "\n"), "purged expired blocklist entries count=7")
}

// After a run that stopped at its limit the next one comes sooner, so a
// backlog is worked off without waiting an hour per thousand entries.
func TestBlocklistJanitor_backlogIsWorkedOffPromptly(t *testing.T) {
	fastPurge(t, time.Millisecond, time.Hour, 5*time.Millisecond)
	purger := &countingPurger{result: func(run int32) (int, error) {
		if run <= 3 {
			return maxPurgePerRun, nil
		}
		return 12, nil
	}}
	j := startBlocklistJanitor(initCtx(t), purger)
	require.Eventually(t, func() bool { return purger.purges.Load() == 4 }, 5*time.Second, time.Millisecond)
	time.Sleep(50 * time.Millisecond)
	assert.Equal(t, int32(4), purger.purges.Load(), "once the backlog is gone the normal interval applies")
	require.NoError(t, j.stop(t.Context()))
}

// stop gives up waiting when its context ends, and a purge in progress is
// told to stop through its own context.
func TestBlocklistJanitor_stopCancelsARunInProgress(t *testing.T) {
	fastPurge(t, time.Millisecond, time.Hour, time.Hour)
	started := make(chan struct{})
	released := make(chan struct{})
	j := startBlocklistJanitor(initCtx(t), purgerFunc(func(ctx context.Context) (int, error) {
		close(started)
		<-ctx.Done()
		close(released)
		return 0, ctx.Err()
	}))
	<-started
	require.NoError(t, j.stop(t.Context()))
	select {
	case <-released:
	default:
		t.Fatal("stop returned before the run in progress had ended")
	}

	// A purger that ignores its context cannot hold Shutdown beyond its deadline.
	block := make(chan struct{})
	t.Cleanup(func() { close(block) })
	started = make(chan struct{})
	j = startBlocklistJanitor(initCtx(t), purgerFunc(func(context.Context) (int, error) {
		close(started)
		<-block
		return 0, nil
	}))
	<-started
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	require.ErrorIs(t, j.stop(ctx), context.DeadlineExceeded)
}

type purgerFunc func(ctx context.Context) (int, error)

func (f purgerFunc) PurgeExpired(ctx context.Context) (int, error) { return f(ctx) }

func TestJittered(t *testing.T) {
	assert.Zero(t, jittered(0))
	assert.Zero(t, jittered(-time.Second))
	seen := map[time.Duration]bool{}
	for range 1000 {
		d := jittered(time.Hour)
		assert.GreaterOrEqual(t, d, 45*time.Minute)
		assert.LessOrEqual(t, d, 75*time.Minute)
		seen[d] = true
	}
	assert.Greater(t, len(seen), 900, "the delays differ from one another")
}

// If the storage plugin cannot hold the blocklist the server does not start.
// It used to log the error and run with no revocation at all.
type failingInitStore struct{ storage.Store }

func (failingInitStore) InitModel(storage.Model) error { return errors.New("no such table") }

func TestAuthPluginInit_blocklistModelFailureIsFatal(t *testing.T) {
	registry := &prefab.Registry{}
	registry.Register(storage.Plugin(failingInitStore{memstore.New()}))

	p := Plugin(WithSigningKey(testStrongKey), WithExpiration(time.Hour))
	err := p.Init(initCtx(t), registry)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "blocklist")
}

// --- Logout -----------------------------------------------------------------

// headerRecorder captures the response headers a handler sets.
type headerRecorder struct {
	md metadata.MD
}

func (*headerRecorder) Method() string { return "/test" }
func (h *headerRecorder) SetHeader(md metadata.MD) error {
	h.md = metadata.Join(h.md, md)
	return nil
}
func (h *headerRecorder) SendHeader(md metadata.MD) error { return h.SetHeader(md) }
func (*headerRecorder) SetTrailer(metadata.MD) error      { return nil }

// clearedCookieNamed reports whether the response expires the named cookie.
func (h *headerRecorder) clearedCookieNamed(name string) bool {
	for _, key := range []string{"grpc-metadata-set-cookie", "set-cookie"} {
		for _, v := range h.md.Get(key) {
			if strings.HasPrefix(v, name+"=") {
				return true
			}
		}
	}
	return false
}

func (h *headerRecorder) clearedCookie() bool {
	for _, v := range h.md.Get("grpc-metadata-set-cookie") {
		if len(v) > len(IdentityTokenCookieName) && v[:len(IdentityTokenCookieName)+1] == IdentityTokenCookieName+"=" {
			return true
		}
	}
	for _, v := range h.md.Get("set-cookie") {
		if len(v) > len(IdentityTokenCookieName) && v[:len(IdentityTokenCookieName)+1] == IdentityTokenCookieName+"=" {
			return true
		}
	}
	return false
}

// brokenBlocklist fails to record anything. It counts the attempts.
type brokenBlocklist struct {
	err      error
	attempts *atomic.Int32
}

func (b brokenBlocklist) IsBlocked(context.Context, string) (bool, error) { return false, nil }
func (b brokenBlocklist) Block(context.Context, string, time.Time) (bool, error) {
	if b.attempts != nil {
		b.attempts.Add(1)
	}
	return false, b.err
}

// scriptedBlocklist is an in-memory blocklist whose Block and IsBlocked can be
// made to fail, per key or for a number of calls.
type scriptedBlocklist struct {
	Blocklist
	mu          sync.Mutex
	failFirst   int             // fail this many Block calls, then work
	failKeys    map[string]bool // always fail Block for these keys
	isBlockedOK bool            // when false, IsBlocked works; when true it fails
	blockCalls  []string
	err         error
}

func newScriptedBlocklist() *scriptedBlocklist {
	return &scriptedBlocklist{Blocklist: NewMemoryBlocklist(), err: errors.New("blocklist unavailable")}
}

func (b *scriptedBlocklist) Block(ctx context.Context, key string, expiresAt time.Time) (bool, error) {
	b.mu.Lock()
	b.blockCalls = append(b.blockCalls, key)
	fail := b.failKeys[key]
	if b.failFirst > 0 {
		b.failFirst--
		fail = true
	}
	b.mu.Unlock()
	if fail {
		return false, b.err
	}
	return b.Blocklist.Block(ctx, key, expiresAt)
}

func (b *scriptedBlocklist) IsBlocked(ctx context.Context, key string) (bool, error) {
	if b.isBlockedOK {
		return false, b.err
	}
	return b.Blocklist.IsBlocked(ctx, key)
}

func (b *scriptedBlocklist) calls() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]string(nil), b.blockCalls...)
}

// fastRevoke removes the pauses between revocation attempts for a test.
func fastRevoke(t *testing.T) {
	t.Helper()
	orig := revokeBackoff
	revokeBackoff = time.Millisecond
	t.Cleanup(func() { revokeBackoff = orig })
}

// logoutPlugin returns an initialized plugin with a one hour token lifetime.
func logoutPlugin(t *testing.T, opts ...AuthOption) *AuthPlugin {
	t.Helper()
	p := Plugin(append([]AuthOption{WithSigningKey(testStrongKey), WithExpiration(time.Hour)}, opts...)...)
	require.NoError(t, p.Init(initCtx(t), &prefab.Registry{}))
	t.Cleanup(func() { _ = p.Shutdown(context.Background()) })
	return p
}

// sessionToken mints a token for a session of its own.
func sessionToken(t *testing.T, ctx context.Context, sessionID string) string {
	t.Helper()
	token, err := IdentityToken(ctx, Identity{Subject: "user-" + sessionID, Provider: "test", SessionID: sessionID, AuthTime: time.Now()})
	require.NoError(t, err)
	return token
}

// requestWith returns the context of a request that carries the given
// metadata (credentials), and the recorder for its response headers.
func requestWith(t *testing.T, p *AuthPlugin, base context.Context, md ...string) (context.Context, *headerRecorder) {
	t.Helper()
	if base == nil {
		base = pluginCtx(t, p, "http://localhost:8000")
	}
	rec := &headerRecorder{}
	ctx := metadata.NewIncomingContext(base, metadata.Pairs(md...))
	return grpc.NewContextWithServerTransportStream(ctx, rec), rec
}

// logoutCtx returns a request context for a logged-in user, the user's token
// and the recorder for the response headers.
func logoutCtx(t *testing.T, p *AuthPlugin) (context.Context, string, *headerRecorder) {
	t.Helper()
	base := pluginCtx(t, p, "http://localhost:8000")
	token := sessionToken(t, base, "session-1")
	ctx, rec := requestWith(t, p, base, "grpcgateway-cookie", IdentityTokenCookieName+"="+token)
	return ctx, token, rec
}

// With no configuration at all, logout revokes the token: a copy of it stops
// working, and the blocklist entry lives as long as any token for the session
// could.
func TestLogout_revokesTokenByDefault(t *testing.T) {
	now := stubTime(t, time.Now())
	p := logoutPlugin(t)
	ctx, token, rec := logoutCtx(t, p)

	_, err := ParseIdentityToken(ctx, token)
	require.NoError(t, err, "valid before logout")

	resp, err := p.authService.Logout(ctx, &LogoutRequest{})
	require.NoError(t, err)
	assert.Equal(t, "http://localhost:8000", resp.RedirectUri)
	assert.True(t, rec.clearedCookie())
	assert.Equal(t, []string{"no-store"}, rec.md.Get("grpc-metadata-cache-control"))

	_, err = ParseIdentityToken(ctx, token)
	require.ErrorIs(t, err, ErrRevoked, "a copy of the token is rejected after logout")

	// Through the Authorization header as well as the cookie.
	withHeader := metadata.NewIncomingContext(ctx, metadata.Pairs("authorization", "Bearer "+token))
	_, err = IdentityFromContext(withHeader)
	require.ErrorIs(t, err, ErrRevoked)

	// The entry outlives the token by the margin.
	mem := p.blocklist.(*memoryBlocklist)
	assert.Len(t, mem.entries, 1)
	assert.WithinDuration(t, now.Add(time.Hour+BlocklistExpiryMargin), mem.entries["session-1"], time.Second)

	*now = now.Add(time.Hour + BlocklistExpiryMargin + time.Second)
	blocked, err := mem.IsBlocked(ctx, "session-1")
	require.NoError(t, err)
	assert.False(t, blocked)
	assert.Empty(t, mem.entries)
	_, err = ParseIdentityToken(ctx, token)
	require.Error(t, err, "and by then the token has expired on its own")
}

// RevocationExpiry covers every token that can exist for the session, not only
// the one presented.
func TestRevocationExpiry(t *testing.T) {
	now := stubTime(t, time.Now())
	ctx := injectExpiration(time.Hour)(t.Context())

	// A token about to expire: a copy issued a moment ago lasts a full lifetime.
	assert.Equal(t, now.Add(time.Hour+BlocklistExpiryMargin), RevocationExpiry(ctx, now.Add(time.Minute)))
	// An already expired or unknown expiry: the same.
	assert.Equal(t, now.Add(time.Hour+BlocklistExpiryMargin), RevocationExpiry(ctx, now.Add(-time.Hour)))
	assert.Equal(t, now.Add(time.Hour+BlocklistExpiryMargin), RevocationExpiry(ctx, time.Time{}))
	// A token that outlasts the configured lifetime (a longer-lived delegated
	// token, or the lifetime was shortened since): its own expiry.
	assert.Equal(t, now.Add(5*time.Hour+BlocklistExpiryMargin), RevocationExpiry(ctx, now.Add(5*time.Hour)))
	// No configured lifetime in the context: the default.
	assert.Equal(t, now.Add(defaultTokenExpiration+BlocklistExpiryMargin), RevocationExpiry(t.Context(), now.Add(time.Minute)))
}

// The reviewer's reproduction. An application refreshes a session by issuing
// a new token for the same Identity: same jti, later expiry. Logging out with
// the older copy must keep the newer one revoked until it expires, not just
// until the older one would have.
func TestLogout_revocationOutlivesARefreshedToken(t *testing.T) {
	now := stubTime(t, time.Now())
	start := *now
	p := logoutPlugin(t)
	ctx, oldToken, _ := logoutCtx(t, p)
	id, err := ParseIdentityToken(ctx, oldToken)
	require.NoError(t, err)

	// 50 minutes later the session is refreshed.
	*now = start.Add(50 * time.Minute)
	newToken, err := IdentityToken(ctx, id)
	require.NoError(t, err)
	require.Equal(t, unverifiedClaims(t, oldToken).ID, unverifiedClaims(t, newToken).ID)

	// The logout presents the old copy (another device, a cookie not yet replaced).
	_, err = p.authService.Logout(ctx, &LogoutRequest{})
	require.NoError(t, err)

	// The refreshed token is revoked now, after the old token would have
	// expired, and right up to its own expiry.
	for _, at := range []time.Duration{50 * time.Minute, 62 * time.Minute, 90 * time.Minute, 110*time.Minute - time.Second} {
		*now = start.Add(at)
		_, err = ParseIdentityToken(ctx, newToken)
		require.ErrorIs(t, err, ErrRevoked, "at +%s", at)
	}

	// Once the blocklist entry is gone the token has expired on its own.
	*now = start.Add(111*time.Minute + time.Second)
	blocked, err := IsBlocked(ctx, id.SessionID)
	require.NoError(t, err)
	assert.False(t, blocked, "the entry is not kept longer than needed")
	_, err = ParseIdentityToken(ctx, newToken)
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrRevoked, "expired, which is why the entry could go")
}

// Logout revokes what the request presents. A client that authenticates with
// a bearer token and has no cookie can log out.
func TestLogout_bearerOnly(t *testing.T) {
	p := logoutPlugin(t)
	base := pluginCtx(t, p, "http://localhost:8000")
	bearer := sessionToken(t, base, "session-bearer")

	for name, header := range map[string]string{
		"bearer":       "Bearer " + bearer,
		"lower case":   "bearer " + bearer,
		"bare token":   bearer,
		"basic (curl)": "Basic " + base64.StdEncoding.EncodeToString([]byte(bearer+":")),
	} {
		t.Run(name, func(t *testing.T) {
			p := logoutPlugin(t)
			base := pluginCtx(t, p, "http://localhost:8000")
			ctx, rec := requestWith(t, p, base, "authorization", header)
			_, err := IdentityFromContext(ctx)
			require.NoError(t, err, "control: the request is authenticated")

			resp, err := p.authService.Logout(ctx, &LogoutRequest{})
			require.NoError(t, err)
			assert.Equal(t, "http://localhost:8000", resp.RedirectUri)
			assert.True(t, rec.clearedCookie(), "any cookie is cleared as well")

			_, err = ParseIdentityToken(base, bearer)
			require.ErrorIs(t, err, ErrRevoked)
			_, err = IdentityFromContext(ctx)
			require.ErrorIs(t, err, ErrRevoked, "the bearer token no longer authenticates")
		})
	}
}

// A request may present two credentials for two different sessions. The
// request is authenticated as the bearer (the header extractor runs first),
// but both are revoked: logging out leaves no presented token working.
func TestLogout_cookieAndBearerForDifferentSessions(t *testing.T) {
	p := logoutPlugin(t)
	base := pluginCtx(t, p, "http://localhost:8000")
	cookieToken := sessionToken(t, base, "session-cookie")
	bearerToken := sessionToken(t, base, "session-bearer")
	other := sessionToken(t, base, "session-other")

	ctx, rec := requestWith(t, p, base,
		"authorization", "Bearer "+bearerToken,
		"grpcgateway-cookie", IdentityTokenCookieName+"="+cookieToken)
	who, err := IdentityFromContext(ctx)
	require.NoError(t, err)
	require.Equal(t, "session-bearer", who.SessionID)

	_, err = p.authService.Logout(ctx, &LogoutRequest{})
	require.NoError(t, err)
	assert.True(t, rec.clearedCookie())

	_, err = ParseIdentityToken(base, cookieToken)
	require.ErrorIs(t, err, ErrRevoked, "the cookie's session")
	_, err = ParseIdentityToken(base, bearerToken)
	require.ErrorIs(t, err, ErrRevoked, "the bearer's session")
	_, err = ParseIdentityToken(base, other)
	require.NoError(t, err, "a session that was not presented is untouched")

	// The same token in both places is revoked once.
	scripted := newScriptedBlocklist()
	p = logoutPlugin(t, WithBlocklist(scripted))
	base = pluginCtx(t, p, "http://localhost:8000")
	token := sessionToken(t, base, "session-both")
	ctx, _ = requestWith(t, p, base, "authorization", "Bearer "+token, "grpcgateway-cookie", IdentityTokenCookieName+"="+token)
	_, err = p.authService.Logout(ctx, &LogoutRequest{})
	require.NoError(t, err)
	assert.Equal(t, []string{"session-both"}, scripted.calls())
}

// Success means every presented credential was revoked. If one of two cannot
// be, the logout fails as a whole: no cookie cleared, no redirect.
func TestLogout_failsUnlessEveryPresentedCredentialIsRevoked(t *testing.T) {
	fastRevoke(t)
	for _, failing := range []string{"session-cookie", "session-bearer"} {
		t.Run(failing+" cannot be revoked", func(t *testing.T) {
			scripted := newScriptedBlocklist()
			scripted.failKeys = map[string]bool{failing: true}
			p := logoutPlugin(t, WithBlocklist(scripted))
			base := pluginCtx(t, p, "http://localhost:8000")
			tokens := map[string]string{
				"session-cookie": sessionToken(t, base, "session-cookie"),
				"session-bearer": sessionToken(t, base, "session-bearer"),
			}
			ctx, rec := requestWith(t, p, base,
				"authorization", "Bearer "+tokens["session-bearer"],
				"grpcgateway-cookie", IdentityTokenCookieName+"="+tokens["session-cookie"])

			resp, err := p.authService.Logout(ctx, &LogoutRequest{RedirectUri: "/bye"})
			require.Error(t, err)
			assert.Nil(t, resp)
			assert.Equal(t, codes.Unavailable, status.Code(err))
			assert.False(t, rec.clearedCookie(), "the cookie stays, so the client can retry")
			assert.Empty(t, rec.md.Get("grpc-metadata-location"))

			_, err = ParseIdentityToken(base, tokens[failing])
			require.NoError(t, err, "control: that token is still valid")

			// Once the blocklist recovers, the retry completes the logout.
			scripted.mu.Lock()
			scripted.failKeys = nil
			scripted.mu.Unlock()
			_, err = p.authService.Logout(ctx, &LogoutRequest{})
			require.NoError(t, err)
			for session, token := range tokens {
				_, err = ParseIdentityToken(base, token)
				require.ErrorIs(t, err, ErrRevoked, session)
			}
		})
	}
}

// When the token cannot be revoked the caller is told, after a few attempts,
// with a code that says "try again". The cookie is not cleared: the browser
// would be signed out while a token that still works could no longer be
// presented for revocation by anyone.
func TestLogout_revocationFailureLeavesTheSessionIntact(t *testing.T) {
	fastRevoke(t)
	boom := errors.New("blocklist unavailable")
	var attempts atomic.Int32
	p := logoutPlugin(t, WithBlocklist(brokenBlocklist{err: boom, attempts: &attempts}))
	ctx, token, rec := logoutCtx(t, p)

	resp, err := p.authService.Logout(ctx, &LogoutRequest{RedirectUri: "/bye"})
	require.Error(t, err)
	assert.Nil(t, resp)
	require.ErrorIs(t, err, boom)
	assert.Equal(t, codes.Unavailable, status.Code(err))
	assert.Equal(t, http.StatusServiceUnavailable, errors.HTTPStatusCode(err))
	assert.Contains(t, err.Error(), "could not be revoked")
	assert.Equal(t, int32(revokeAttempts), attempts.Load(), "retried before giving up")

	assert.False(t, rec.clearedCookie(), "the cookie is not cleared")
	assert.Empty(t, rec.md.Get("grpc-metadata-location"), "no redirect is sent")
	assert.Empty(t, rec.md.Get("x-http-code"), "and no redirect status")
	assert.Equal(t, []string{"no-store"}, rec.md.Get("grpc-metadata-cache-control"))

	_, err = ParseIdentityToken(ctx, token)
	require.NoError(t, err, "control: the token is indeed still valid, which is why logout must not report success")
}

// A blocklist that fails briefly does not fail the logout.
func TestLogout_retriesATransientFailure(t *testing.T) {
	fastRevoke(t)
	scripted := newScriptedBlocklist()
	scripted.failFirst = revokeAttempts - 1
	p := logoutPlugin(t, WithBlocklist(scripted))
	ctx, token, rec := logoutCtx(t, p)

	_, err := p.authService.Logout(ctx, &LogoutRequest{})
	require.NoError(t, err)
	assert.True(t, rec.clearedCookie())
	assert.Len(t, scripted.calls(), revokeAttempts)
	_, err = ParseIdentityToken(ctx, token)
	require.ErrorIs(t, err, ErrRevoked)

	// The retries stop when the request is cancelled.
	scripted = newScriptedBlocklist()
	scripted.failFirst = 100
	p = logoutPlugin(t, WithBlocklist(scripted))
	ctx, _, _ = logoutCtx(t, p)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	_, err = p.authService.Logout(cancelled, &LogoutRequest{})
	require.Error(t, err)
	assert.Len(t, scripted.calls(), 1)
}

// Revoking does not depend on being able to read the blocklist.
func TestLogout_worksWhileTheBlocklistCannotBeRead(t *testing.T) {
	scripted := newScriptedBlocklist()
	p := logoutPlugin(t, WithBlocklist(scripted))
	ctx, _, rec := logoutCtx(t, p)
	scripted.isBlockedOK = true

	_, err := IdentityFromContext(ctx)
	require.Error(t, err, "control: the request cannot be authenticated right now")

	_, err = p.authService.Logout(ctx, &LogoutRequest{})
	require.NoError(t, err)
	assert.True(t, rec.clearedCookie())
	assert.Equal(t, []string{"session-1"}, scripted.calls())
}

func TestLogout_noBlocklistInContextIsAnError(t *testing.T) {
	p := logoutPlugin(t)
	ctx, _, rec := logoutCtx(t, p)
	ctx = context.WithValue(ctx, blocklistKey{}, nil)

	_, err := p.authService.Logout(ctx, &LogoutRequest{})
	require.ErrorIs(t, err, ErrNoBlocklist)
	assert.Equal(t, codes.Internal, status.Code(err), "a server fault, not something a retry fixes")
	assert.False(t, rec.clearedCookie())
}

// Logging out is idempotent: when there is nothing left to revoke it clears
// the cookie and succeeds.
func TestLogout_nothingToRevoke(t *testing.T) {
	now := stubTime(t, time.Now())
	scripted := newScriptedBlocklist()
	p := logoutPlugin(t, WithBlocklist(scripted))
	base := pluginCtx(t, p, "http://localhost:8000")
	valid := sessionToken(t, base, "session-1")
	expired := mutateToken(t, valid, testStrongKey, func(c *Claims) { c.ExpiresAt = jwt.NewNumericDate(now.Add(-time.Hour)) })
	// A token for somebody else's session, signed with a key that is not ours.
	forged := mutateToken(t, valid, "7a1c3e5f9b2d4068a1c3e5f7092b4d6f8a0c2e4f6b8d0a1c", func(c *Claims) { c.ID = "victim-session" })
	otherAudience := mutateToken(t, valid, testStrongKey, func(c *Claims) { c.Audience = jwt.ClaimStrings{"another-service"} })

	for name, md := range map[string][]string{
		"no credentials":           nil,
		"empty cookie":             {"grpcgateway-cookie", IdentityTokenCookieName + "="},
		"cookie is not a token":    {"grpcgateway-cookie", IdentityTokenCookieName + "=[invalidated]"},
		"expired cookie":           {"grpcgateway-cookie", IdentityTokenCookieName + "=" + expired},
		"forged cookie":            {"grpcgateway-cookie", IdentityTokenCookieName + "=" + forged},
		"forged bearer":            {"authorization", "Bearer " + forged},
		"token for other audience": {"authorization", "Bearer " + otherAudience},
		"opaque bearer":            {"authorization", "Bearer some-oauth-access-token"},
		"malformed header":         {"authorization", "Digest abc"},
		"unrelated cookie":         {"grpcgateway-cookie", "other=" + valid},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, rec := requestWith(t, p, base, md...)

			resp, err := p.authService.Logout(ctx, &LogoutRequest{RedirectUri: "/bye"})
			require.NoError(t, err)
			assert.Equal(t, "/bye", resp.RedirectUri)
			assert.True(t, rec.clearedCookie(), "the cookie is cleared anyway")
			assert.Equal(t, []string{"/bye"}, rec.md.Get("grpc-metadata-location"))
		})
	}
	assert.Empty(t, scripted.calls(), "nothing was written to the blocklist: in particular not the forged token's session")
	_, err := ParseIdentityToken(base, valid)
	require.NoError(t, err)
}

// Logging out twice: the second attempt presents a revoked token, and succeeds.
func TestLogout_twice(t *testing.T) {
	p := logoutPlugin(t)
	ctx, token, _ := logoutCtx(t, p)

	_, err := p.authService.Logout(ctx, &LogoutRequest{})
	require.NoError(t, err)

	rec := &headerRecorder{}
	again := grpc.NewContextWithServerTransportStream(ctx, rec)
	_, err = p.authService.Logout(again, &LogoutRequest{})
	require.NoError(t, err)
	assert.True(t, rec.clearedCookie())
	_, err = ParseIdentityToken(ctx, token)
	require.ErrorIs(t, err, ErrRevoked)
}

// On a deployment with Secure cookies the identity cookie is "__Host-pf-id".
// Logout reads, revokes and clears that one, and does not treat a cookie
// under the legacy name as a credential.
func TestLogout_secureCookies(t *testing.T) {
	p := logoutPlugin(t)
	base := serverutil.WithCookieMode(pluginCtx(t, p, "https://app.example.com"), serverutil.CookieModeSecure)
	require.Equal(t, "__Host-pf-id", IdentityCookieName(base))
	token := sessionToken(t, base, "session-secure")
	legacy := sessionToken(t, base, "session-legacy-name")

	ctx, rec := requestWith(t, p, base, "grpcgateway-cookie", "__Host-pf-id="+token+"; pf-id="+legacy)
	_, err := p.authService.Logout(ctx, &LogoutRequest{})
	require.NoError(t, err)

	assert.True(t, rec.clearedCookieNamed("__Host-pf-id"), "the prefixed cookie is cleared")
	assert.False(t, rec.clearedCookieNamed("pf-id"), "no cookie is set under the legacy name")
	var setCookie string
	for _, key := range []string{"grpc-metadata-set-cookie", "set-cookie"} {
		setCookie += strings.Join(rec.md.Get(key), "\n")
	}
	assert.Contains(t, setCookie, "Secure")
	assert.Contains(t, setCookie, "Path=/")
	assert.NotContains(t, setCookie, "Domain=")

	_, err = ParseIdentityToken(base, token)
	require.ErrorIs(t, err, ErrRevoked)
	_, err = ParseIdentityToken(base, legacy)
	require.NoError(t, err, "a cookie under the legacy name is not a credential here and is not revoked")

	// Only a legacy-named cookie: nothing to revoke, the real cookie is cleared.
	ctx, rec = requestWith(t, p, base, "grpcgateway-cookie", "pf-id="+legacy)
	_, err = p.authService.Logout(ctx, &LogoutRequest{})
	require.NoError(t, err)
	assert.True(t, rec.clearedCookieNamed("__Host-pf-id"))
	_, err = ParseIdentityToken(base, legacy)
	require.NoError(t, err)
}

// The reviewer's reproduction: sixteen logouts at once against a blocklist in
// a SQLite file. Without a busy timeout all but one or two failed with
// SQLITE_BUSY.
func TestLogout_concurrentAgainstSQLite(t *testing.T) {
	store := sqlite.New(filepath.Join(t.TempDir(), "blocklist.db"))
	// Count the writes that fail, so that the retry in Logout cannot hide a
	// store that reports SQLITE_BUSY.
	bl := &errorCountingBlocklist{Blocklist: NewBlocklist(store)}
	p := logoutPlugin(t, WithBlocklist(bl))
	base := pluginCtx(t, p, "http://localhost:8000")

	const n = 16
	var failed atomic.Int32
	var firstErr atomic.Value
	var wg sync.WaitGroup
	start := make(chan struct{})
	tokens := make([]string, n)
	for i := range n {
		tokens[i] = sessionToken(t, base, "s"+strconv.Itoa(i))
		ctx, _ := requestWith(t, p, base, "grpcgateway-cookie", IdentityTokenCookieName+"="+tokens[i])
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if _, err := p.authService.Logout(ctx, &LogoutRequest{}); err != nil {
				failed.Add(1)
				firstErr.CompareAndSwap(nil, err.Error())
			}
		}()
	}
	close(start)
	wg.Wait()
	require.Zero(t, failed.Load(), "first error: %v", firstErr.Load())
	assert.Zero(t, bl.blockErrors.Load(), "no write to the store failed, so none needed the retry")
	for i, token := range tokens {
		_, err := ParseIdentityToken(base, token)
		require.ErrorIs(t, err, ErrRevoked, "session %d", i)
	}
}

// errorCountingBlocklist counts the Block calls that fail.
type errorCountingBlocklist struct {
	Blocklist
	blockErrors atomic.Int32
}

func (b *errorCountingBlocklist) Block(ctx context.Context, key string, expiresAt time.Time) (bool, error) {
	added, err := b.Blocklist.Block(ctx, key, expiresAt)
	if err != nil {
		b.blockErrors.Add(1)
	}
	return added, err
}

// recordingBus is an event bus that records the logout events published.
type recordingBus struct {
	mu     sync.Mutex
	events []any
}

func (b *recordingBus) Subscribe(string, eventbus.Handler) {}
func (b *recordingBus) Wait(context.Context) error         { return nil }
func (b *recordingBus) Publish(topic string, data any) {
	if topic != LogoutEvent {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.events = append(b.events, data)
}

func (b *recordingBus) published() []any {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]any(nil), b.events...)
}

// The storage-backed blocklist that the plugin picks up from the storage
// plugin is shared: a token revoked through one server is rejected by another
// that uses the same store.
func TestLogout_sharedStoreRevokesAcrossInstances(t *testing.T) {
	store := memstore.New()
	newInstance := func() *AuthPlugin {
		registry := &prefab.Registry{}
		registry.Register(storage.Plugin(store))
		p := Plugin(WithSigningKey(testStrongKey), WithExpiration(time.Hour))
		require.NoError(t, p.Init(initCtx(t), registry))
		return p
	}
	a, b := newInstance(), newInstance()

	ctxA, token, _ := logoutCtx(t, a)
	ctxB := b.injectBlocklist(pluginCtx(t, b, "http://localhost:8000"))
	_, err := ParseIdentityToken(ctxB, token)
	require.NoError(t, err)

	_, err = a.authService.Logout(ctxA, &LogoutRequest{})
	require.NoError(t, err)

	_, err = ParseIdentityToken(ctxB, token)
	require.ErrorIs(t, err, ErrRevoked)
}

// End to end over HTTP: a failed revocation reaches the client as a 503 that
// leaves the cookie alone, and a successful one is a redirect that clears it.
func TestLogout_overHTTP(t *testing.T) {
	bareConfig(t)

	type result struct {
		resp     *http.Response
		meStatus map[string]string // session -> status of /api/auth/me with its token afterwards
		events   []any
	}
	// run starts a server and logs out with the cookie and bearer sessions
	// named ("" for none).
	run := func(t *testing.T, bl Blocklist, cookieSession, bearerSession string) result {
		t.Helper()
		l, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		port := l.Addr().(*net.TCPAddr).Port
		require.NoError(t, l.Close())
		address := fmt.Sprintf("http://127.0.0.1:%d", port)
		setConfigForTest(t, "address", address)

		opts := []AuthOption{WithSigningKey(testStrongKey), WithExpiration(time.Hour)}
		if bl != nil {
			opts = append(opts, WithBlocklist(bl))
		}
		p := Plugin(opts...)
		bus := &recordingBus{}
		s := prefab.New(prefab.WithHost("127.0.0.1"), prefab.WithPort(port),
			prefab.WithPlugin(eventbus.Plugin(bus)), prefab.WithPlugin(p))
		// Start only returns after a signal, so it is left running; Shutdown
		// closes the listener.
		go func() { _ = s.Start() }()
		t.Cleanup(func() { _ = s.Shutdown() })

		client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		require.Eventually(t, func() bool {
			resp, err := client.Get(address + "/api/auth/me")
			if err != nil {
				return false
			}
			resp.Body.Close()
			return true
		}, 5*time.Second, 20*time.Millisecond)

		ctx := serverutil.WithAddress(logging.With(t.Context(), logging.NewDevLogger()), address)
		ctx = p.injectExpiration(p.injectSigningKey(ctx))
		tokens := map[string]string{}
		for _, session := range []string{cookieSession, bearerSession} {
			if session != "" {
				tokens[session] = sessionToken(t, ctx, session)
			}
		}

		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, address+"/api/auth/logout", nil)
		require.NoError(t, err)
		if cookieSession != "" {
			req.AddCookie(&http.Cookie{Name: IdentityTokenCookieName, Value: tokens[cookieSession]})
		}
		if bearerSession != "" {
			req.Header.Set("Authorization", "Bearer "+tokens[bearerSession])
		}
		resp, err := client.Do(req)
		require.NoError(t, err)
		t.Cleanup(func() { resp.Body.Close() })

		// Are the tokens still accepted afterwards?
		res := result{resp: resp, meStatus: map[string]string{}, events: bus.published()}
		for session, token := range tokens {
			req, err = http.NewRequestWithContext(t.Context(), http.MethodGet, address+"/api/auth/me", nil)
			require.NoError(t, err)
			req.Header.Set("Authorization", "Bearer "+token)
			me, err := client.Do(req)
			require.NoError(t, err)
			me.Body.Close()
			res.meStatus[session] = me.Status
		}
		return res
	}

	clearsCookie := func(resp *http.Response) bool {
		for _, c := range resp.Cookies() {
			if c.Name == IdentityTokenCookieName && c.Expires.Before(time.Now()) {
				return true
			}
		}
		return false
	}

	t.Run("cookie", func(t *testing.T) {
		res := run(t, nil, "s-cookie", "")
		assert.Equal(t, http.StatusFound, res.resp.StatusCode)
		assert.True(t, clearsCookie(res.resp))
		assert.Equal(t, "401 Unauthorized", res.meStatus["s-cookie"], "the token no longer works")
		assert.Len(t, res.events, 1)
	})

	t.Run("bearer only", func(t *testing.T) {
		res := run(t, nil, "", "s-bearer")
		assert.Equal(t, http.StatusFound, res.resp.StatusCode)
		assert.True(t, clearsCookie(res.resp))
		assert.Equal(t, "401 Unauthorized", res.meStatus["s-bearer"])
		assert.Len(t, res.events, 1)
	})

	t.Run("cookie and bearer for different sessions", func(t *testing.T) {
		res := run(t, nil, "s-cookie", "s-bearer")
		assert.Equal(t, http.StatusFound, res.resp.StatusCode)
		assert.Equal(t, "401 Unauthorized", res.meStatus["s-cookie"])
		assert.Equal(t, "401 Unauthorized", res.meStatus["s-bearer"])
		var sessions []string
		for _, e := range res.events {
			sessions = append(sessions, e.(AuthEvent).Identity.SessionID)
		}
		assert.ElementsMatch(t, []string{"s-cookie", "s-bearer"}, sessions, "one logout event per session ended")
	})

	t.Run("nothing presented", func(t *testing.T) {
		res := run(t, nil, "", "")
		assert.Equal(t, http.StatusFound, res.resp.StatusCode)
		assert.True(t, clearsCookie(res.resp))
		assert.Empty(t, res.events, "no session ended, so no logout event")
	})

	t.Run("revocation fails", func(t *testing.T) {
		fastRevoke(t)
		res := run(t, brokenBlocklist{err: errors.New("blocklist unavailable")}, "s-cookie", "")
		assert.Equal(t, http.StatusServiceUnavailable, res.resp.StatusCode, "the failure is visible to the caller, as retryable")
		assert.False(t, clearsCookie(res.resp), "the cookie is left in place for the retry")
		assert.Empty(t, res.resp.Cookies())
		assert.Empty(t, res.resp.Header.Get("Location"))
		assert.Equal(t, "no-store", res.resp.Header.Get("Cache-Control"))
		assert.Equal(t, "200 OK", res.meStatus["s-cookie"], "control: the token is still valid")
		assert.Empty(t, res.events, "nothing claims a logout happened")
	})
}
