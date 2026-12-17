package sqlite

import (
	"context"
	"path/filepath"
	"strconv"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWithBusyTimeout(t *testing.T) {
	for conn, want := range map[string]string{
		"app.db":                                      "app.db?_pragma=busy_timeout(5000)",
		":memory:":                                    ":memory:?_pragma=busy_timeout(5000)",
		"file:app.db":                                 "file:app.db?_pragma=busy_timeout(5000)",
		"file:app.db?cache=shared":                    "file:app.db?cache=shared&_pragma=busy_timeout(5000)",
		"file:app.db?_pragma=journal_mode(WAL)":       "file:app.db?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)",
		"file:app.db?_pragma=busy_timeout(100)":       "file:app.db?_pragma=busy_timeout(100)",
		"file:app.db?_pragma=BUSY_TIMEOUT%3D250":      "file:app.db?_pragma=BUSY_TIMEOUT%3D250",
		"app.db?_pragma=busy_timeout(0)&cache=shared": "app.db?_pragma=busy_timeout(0)&cache=shared",
	} {
		assert.Equal(t, want, withBusyTimeout(conn), conn)
	}
}

// The timeout really is in effect on the connections of a store, including
// for the plain path and in-memory forms of the connection string.
func TestNew_setsBusyTimeout(t *testing.T) {
	for _, conn := range []string{
		filepath.Join(t.TempDir(), "plain.db"),
		"file:" + filepath.Join(t.TempDir(), "uri.db"),
		"file:" + filepath.Join(t.TempDir(), "query.db") + "?cache=shared",
		":memory:",
	} {
		s := New(conn).(*store)
		var timeout int
		require.NoError(t, s.db.QueryRowContext(t.Context(), "PRAGMA busy_timeout").Scan(&timeout), conn)
		assert.Equal(t, 5000, timeout, conn)
		require.NoError(t, s.db.Close())
	}

	// A timeout chosen by the application is left alone.
	s := New("file:" + filepath.Join(t.TempDir(), "own.db") + "?_pragma=busy_timeout(250)").(*store)
	var timeout int
	require.NoError(t, s.db.QueryRowContext(t.Context(), "PRAGMA busy_timeout").Scan(&timeout))
	assert.Equal(t, 250, timeout)
	require.NoError(t, s.db.Close())
}

type busyModel struct {
	ID string
}

func (m busyModel) PK() string { return m.ID }

// Concurrent writers to one database file wait for each other instead of
// failing with SQLITE_BUSY.
func TestStore_concurrentWritersDoNotFailBusy(t *testing.T) {
	s := New(filepath.Join(t.TempDir(), "concurrent.db"))
	const writers, perWriter = 16, 10
	errs := make(chan error, writers*perWriter)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for w := range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for i := range perWriter {
				if err := s.Create(context.Background(), busyModel{ID: strconv.Itoa(w) + "-" + strconv.Itoa(i)}); err != nil {
					errs <- err
				}
			}
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("write failed: %v", err)
	}
	var all []busyModel
	require.NoError(t, s.List(t.Context(), &all, busyModel{}))
	assert.Len(t, all, writers*perWriter)
}
