package memstore

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/dpup/prefab/plugins/storage/storagetests"
	"github.com/stretchr/testify/require"
)

func TestMemoryStore(t *testing.T) {
	storagetests.Run(t, New)
}

// List must not take the store's lock twice. sync.RWMutex is not reentrant: a
// second RLock blocks once a writer is waiting, and the writer waits for the
// first RLock, so List and every later operation on the store hung for good.
func TestList_doesNotDeadlockWithConcurrentWriters(t *testing.T) {
	s := New()
	ctx := context.Background()
	const rows = 5000
	for i := range rows {
		require.NoError(t, s.Create(ctx, &lockModel{ID: "seed-" + strconv.Itoa(i)}))
	}

	stop := make(chan struct{})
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
				m := &lockModel{ID: "w" + strconv.Itoa(w) + "-" + strconv.Itoa(i%50)}
				_ = s.Upsert(ctx, m)
				_ = s.Delete(ctx, m)
			}
		}()
	}

	done := make(chan error, 1)
	go func() {
		for range 20 {
			var all []lockModel
			if err := s.List(ctx, &all, lockModel{}); err != nil {
				done <- err
				return
			}
			if len(all) < rows {
				done <- errors.New("list returned fewer rows than were seeded")
				return
			}
		}
		done <- nil
	}()

	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(60 * time.Second):
		t.Fatal("List did not return while other goroutines were writing: deadlock")
	}
	close(stop)
	wg.Wait()
}

type lockModel struct {
	ID string
}

func (m lockModel) PK() string { return m.ID }
