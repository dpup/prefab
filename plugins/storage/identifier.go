package storage

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/dpup/prefab/errors"
	"google.golang.org/grpc/codes"
)

// MaxIdentifierLength is the longest SQL identifier, in bytes, that
// ValidateIdentifier accepts. It matches PostgreSQL's limit (NAMEDATALEN - 1),
// beyond which PostgreSQL silently truncates names, so that two long names
// could end up referring to the same table.
const MaxIdentifierLength = 63

// SharedTableName is the name, before the table prefix is added, of the table
// in which the SQL stores keep every model that has not been given a table of
// its own with InitModel. A model can not be registered under this name.
const SharedTableName = "default"

// ErrInvalidIdentifier is returned when a schema, table prefix or model name
// can not safely be used in generated SQL.
var ErrInvalidIdentifier = errors.NewC("invalid identifier", codes.InvalidArgument)

// ValidateIdentifier returns an error wrapping ErrInvalidIdentifier unless
// name can be used as an SQL identifier (such as a schema name) without
// quoting: it must match ^[A-Za-z_][A-Za-z0-9_]*$ and be at most
// MaxIdentifierLength bytes long.
//
// SQL identifiers can not be passed as query parameters, so stores have to
// build them into the statement text. Stores must therefore check every
// identifier they derive from configuration or from a model, at the point it
// is supplied, and refuse to continue if the check fails. The kind argument
// describes the identifier in the error message, e.g. "PostgreSQL schema".
//
// Table names are made of two parts and are checked with ValidateTablePrefix
// and ValidateModelTableName instead.
func ValidateIdentifier(kind, name string) error {
	var reason string
	switch {
	case name == "":
		reason = "is empty"
	case len(name) > MaxIdentifierLength:
		reason = fmt.Sprintf("is %d bytes long", len(name))
	default:
		reason = charsetProblem(name)
	}
	if reason == "" && startsWithDigit(name) {
		reason = "starts with a digit"
	}
	if reason != "" {
		return invalidIdentifier("%s %q %s; it must match ^[A-Za-z_][A-Za-z0-9_]*$ and be at most %d bytes",
			kind, name, reason, MaxIdentifierLength)
	}
	return nil
}

// ValidateTablePrefix returns an error wrapping ErrInvalidIdentifier unless
// prefix can be put in front of model names to form table names. The prefix
// may be empty. Otherwise it must consist of ASCII letters, digits and
// underscores, must not start with a digit, and must leave room for the name
// of the shared table (SharedTableName) within MaxIdentifierLength bytes.
func ValidateTablePrefix(prefix string) error {
	if reason := charsetProblem(prefix); reason != "" {
		return invalidIdentifier("table prefix (WithPrefix) %q %s; it may only contain the characters A-Z, a-z, 0-9 and _",
			prefix, reason)
	}
	if startsWithDigit(prefix) {
		return invalidIdentifier("table prefix (WithPrefix) %q starts with a digit; "+
			"table names must start with a letter or an underscore", prefix)
	}
	if full := prefix + SharedTableName; len(full) > MaxIdentifierLength {
		return invalidIdentifier("table prefix (WithPrefix) %q is too long: the table name %q is %d bytes long and at most %d are allowed",
			prefix, full, len(full), MaxIdentifierLength)
	}
	return nil
}

// ValidateModelTableName returns an error wrapping ErrInvalidIdentifier unless
// a model called name (see Name) can be given its own table, named
// prefix+name. Stores call it from InitModel, with a prefix that has passed
// ValidateTablePrefix.
//
// The rules apply to the table name as a whole, so that a name such as
// "2fa_codes" is accepted behind a prefix such as "prefab_":
//
//   - name is not empty and consists of ASCII letters, digits and underscores;
//   - prefix+name starts with a letter or an underscore;
//   - prefix+name is at most MaxIdentifierLength bytes long;
//   - name is not SharedTableName, nor prefix+SharedTableName, in any mix of
//     upper and lower case. A model with that name would be given the shared
//     table as its own and could read and delete the rows of every other
//     model in it.
func ValidateModelTableName(prefix, name string) error {
	const rules = "; a model given its own table needs a name made of the characters A-Z, a-z, 0-9 and _ " +
		"(implement Name() string on the model to choose one)"
	if name == "" {
		return invalidIdentifier("model name is empty" + rules)
	}
	if reason := charsetProblem(name); reason != "" {
		return invalidIdentifier("model name %q %s"+rules, name, reason)
	}
	if strings.EqualFold(name, SharedTableName) || strings.EqualFold(name, prefix+SharedTableName) {
		return invalidIdentifier("model name %q is reserved: %q is the table shared by every model that has no table of its own; "+
			"give the model a different Name()", name, prefix+SharedTableName)
	}
	full := prefix + name
	if startsWithDigit(full) {
		return invalidIdentifier("table name %q (prefix %q plus model name %q) starts with a digit; "+
			"table names must start with a letter or an underscore", full, prefix, name)
	}
	if len(full) > MaxIdentifierLength {
		return invalidIdentifier("table name %q (prefix %q plus model name %q) is %d bytes long; at most %d are allowed",
			full, prefix, name, len(full), MaxIdentifierLength)
	}
	return nil
}

func invalidIdentifier(format string, args ...any) error {
	return errors.Mark(ErrInvalidIdentifier, 2).Append(fmt.Sprintf(format, args...))
}

func startsWithDigit(s string) bool {
	return s != "" && s[0] >= '0' && s[0] <= '9'
}

// charsetProblem describes the first character of s that is not an ASCII
// letter, digit or underscore, or returns "" if there is none.
func charsetProblem(s string) string {
	for i, r := range s {
		switch {
		case r == '_', r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == utf8.RuneError:
			if _, size := utf8.DecodeRuneInString(s[i:]); size == 1 {
				return fmt.Sprintf("contains the invalid UTF-8 byte 0x%02x", s[i])
			}
			return fmt.Sprintf("contains the disallowed character %q", r)
		default:
			return fmt.Sprintf("contains the disallowed character %q", r)
		}
	}
	return ""
}
