package postgres

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"os"
	"strings"
	"syscall"

	"github.com/lib/pq"
)

// Categories reported by ConnectError. They are fixed strings chosen from the
// type or SQLSTATE of the underlying error, never from its text.
const (
	categoryInvalidConnString = "invalid connection string"
	categoryResolve           = "could not resolve host"
	categoryRefused           = "connection refused"
	categoryTimeout           = "timed out"
	categoryNetwork           = "network error"
	categoryAuth              = "authentication failed"
	categoryNoDatabase        = "database does not exist"
	categoryPermission        = "permission denied"
	categoryTLS               = "TLS error"
	categoryOther             = "other"
)

// ConnectError is the error returned by SafeNew, and whose message New panics
// with, when the store could not be opened: the connection string did not
// parse, the server could not be reached or refused the login, or the schema
// and shared table could not be created.
//
// Its message is fixed text plus a coarse Category. It deliberately contains
// nothing written by the driver, the operating system or the database, and no
// part of the connection string. Those messages quote whatever they failed on
// (a host name, an option name, a database name), and when a connection string
// is malformed that can be a piece of the password: an unescaped '@', '?', '#'
// or space in a password makes the rest of it parse as a host or an option.
//
// The underlying error is available from Unredacted and nowhere else:
// ConnectError does not implement Unwrap, so errors.Is, errors.As and "%+v"
// do not reach it.
type ConnectError struct {
	stage    string
	category string
	// The cause is held in a closure rather than a field so that reflection
	// based printers ("%#v", structured loggers, crash reporters) can not
	// reach it either.
	cause func() error
}

func newConnectError(stage string, err error) *ConnectError {
	return &ConnectError{stage: stage, category: classify(err), cause: func() error { return err }}
}

func newConnStringError(err error) *ConnectError {
	return &ConnectError{stage: stageConnect, category: categoryInvalidConnString, cause: func() error { return err }}
}

const (
	stageConnect = "failed to connect to PostgreSQL"
	stageSchema  = "failed to initialize PostgreSQL storage (connected, but could not create the schema and shared table)"
)

// Error returns the stage that failed and the category, for example
// "failed to connect to PostgreSQL: authentication failed (...)".
func (e *ConnectError) Error() string {
	return e.stage + ": " + e.category +
		" (driver detail withheld because it can contain credentials; see postgres.ConnectError.Unredacted)"
}

// Category returns a coarse, fixed description of what went wrong: one of
// "invalid connection string", "could not resolve host", "connection refused",
// "timed out", "network error", "authentication failed", "database does not
// exist", "permission denied", "TLS error" or "other". It is safe to log.
func (e *ConnectError) Category() string {
	return e.category
}

// Unredacted returns the underlying error from the driver, as it was.
//
// Its text MAY CONTAIN CREDENTIALS: parts of the connection string, including
// parts of the password if the connection string was malformed, as well as
// host, user and database names. Use it while debugging a connection problem
// by hand. Do not log it in production, return it to a client or attach it to
// an error report.
//
//	store, err := postgres.SafeNew(dsn)
//	var ce *postgres.ConnectError
//	if errors.As(err, &ce) {
//		fmt.Fprintln(os.Stderr, "DEBUG ONLY:", ce.Unredacted())
//	}
func (e *ConnectError) Unredacted() error {
	return e.cause()
}

// GoString keeps "%#v" to the same text as Error.
func (e *ConnectError) GoString() string {
	return "&postgres.ConnectError{" + e.Error() + "}"
}

// classify maps an error from the driver to a category using only its type
// and, for errors sent by the server, its SQLSTATE class.
func classify(err error) string {
	var (
		pqErr     *pq.Error
		dnsErr    *net.DNSError
		netErr    net.Error
		opErr     *net.OpError
		certErr   *tls.CertificateVerificationError
		recordErr tls.RecordHeaderError
		alertErr  tls.AlertError
		unkAuth   x509.UnknownAuthorityError
		hostErr   x509.HostnameError
		invalid   x509.CertificateInvalidError
	)
	switch {
	case errors.As(err, &pqErr):
		code := string(pqErr.Code)
		switch {
		case strings.HasPrefix(code, "28"):
			return categoryAuth
		case code == "3D000":
			return categoryNoDatabase
		case code == "42501":
			return categoryPermission
		}
		return categoryOther
	case errors.Is(err, pq.ErrSSLNotSupported),
		errors.As(err, &certErr), errors.As(err, &recordErr), errors.As(err, &alertErr),
		errors.As(err, &unkAuth), errors.As(err, &hostErr), errors.As(err, &invalid):
		return categoryTLS
	case errors.As(err, &dnsErr):
		return categoryResolve
	case errors.Is(err, syscall.ECONNREFUSED):
		return categoryRefused
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded),
		errors.As(err, &netErr) && netErr.Timeout():
		return categoryTimeout
	case errors.As(err, &opErr):
		return categoryNetwork
	}
	return categoryOther
}
