package sqlite

import "strings"

// defaultBusyTimeout is how long, in milliseconds, a connection waits for a
// lock held by another connection before giving up with SQLITE_BUSY.
const defaultBusyTimeout = "5000"

// withBusyTimeout adds a busy timeout to a sqlite connection string, unless
// the string already sets one.
//
// SQLite allows one writer at a time. Without a busy timeout a write that
// finds the database locked fails at once with SQLITE_BUSY instead of waiting
// its turn, so concurrent writers (two requests, or two connections of the
// same pool) fail under ordinary load. The pragma has to be part of the
// connection string, not a statement run after opening: database/sql opens
// connections as it needs them and each one has its own setting.
func withBusyTimeout(conn string) string {
	if strings.Contains(strings.ToLower(conn), "busy_timeout") {
		return conn
	}
	sep := "?"
	if strings.Contains(conn, "?") {
		sep = "&"
	}
	return conn + sep + "_pragma=busy_timeout(" + defaultBusyTimeout + ")"
}
