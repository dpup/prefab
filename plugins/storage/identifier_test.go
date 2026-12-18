package storage

import (
	"strings"
	"testing"

	"github.com/dpup/prefab/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

func TestValidateIdentifier_valid(t *testing.T) {
	for _, name := range []string{
		"a", "_", "A", "users", "prefab_", "capital_cities", "CamelCase", "_leading", "t1", "a_1_b",
		"default", "user", "select", // Reserved words are fine: stores quote identifiers.
		strings.Repeat("a", MaxIdentifierLength),
	} {
		assert.NoError(t, ValidateIdentifier("thing", name), "%q", name)
	}
}

func TestValidateIdentifier_invalid(t *testing.T) {
	for _, name := range []string{
		"",
		"1abc",
		"9",
		strings.Repeat("a", MaxIdentifierLength+1),
		"users; DROP TABLE users",
		"users;",
		`users"`,
		`"users"`,
		`a"; DROP TABLE b; --`,
		"users'",
		"users--",
		"users/*",
		"a b",
		" a",
		"a ",
		"a\n",
		"a\r",
		"a\t",
		"a\x00",
		"a\x00b",
		"public.users",
		"a.b",
		"a-b",
		"a$b",
		"a\\b",
		"a(b)",
		"a,b",
		"a`b",
		"a[b]",
		"a%b",
		"a=b",
		"caf\u00e9",    // Non-ASCII letter.
		"\uff41bc",     // Fullwidth 'a'.
		"a\u200bb",     // Zero-width space.
		"a\u02bcb",     // Modifier apostrophe, which some collations fold to '.
		"\xff\xfe",     // Invalid UTF-8.
		"a\xc0\xa7b",   // Overlong encoding of '.
		"users\u0000",  // NUL as a rune.
		"\u0430dmin",   // Cyrillic 'a' homoglyph.
		"a\u0301",      // Combining accent.
		"\u00a0a",      // No-break space.
		"a\vb", "a\fb", // Other whitespace.
		"a\x1bb", "a\x7f", // Control characters.
	} {
		err := ValidateIdentifier("thing", name)
		require.Error(t, err, "%q should be rejected", name)
		require.ErrorIs(t, err, ErrInvalidIdentifier, "%q", name)
		assert.Equal(t, codes.InvalidArgument, errors.Code(err))
	}
}

func TestValidateIdentifier_message(t *testing.T) {
	err := ValidateIdentifier("table prefix", "bad prefix")
	require.Error(t, err)
	// The message names what was wrong and the rule, and quotes the value so
	// that control characters can not corrupt a log line.
	assert.Contains(t, err.Error(), `table prefix "bad prefix"`)
	assert.Contains(t, err.Error(), "^[A-Za-z_][A-Za-z0-9_]*$")

	err = ValidateIdentifier("model name", "a\nb")
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "\n")
}

// The message reports the offending character, not the first byte of its
// UTF-8 encoding (which printed as 'Ã' for "é").
func TestValidateIdentifier_reportsRunes(t *testing.T) {
	for name, want := range map[string]string{
		"caf\u00e9":    `contains the disallowed character 'é'`,
		"\u0430dmin":   `contains the disallowed character 'а'`,
		"a$b":          `contains the disallowed character '$'`,
		"a\x00b":       `contains the disallowed character '\x00'`,
		"a\nb":         `contains the disallowed character '\n'`,
		"\xff\xfe":     `contains the invalid UTF-8 byte 0xff`,
		"a\xc0\xa7b":   `contains the invalid UTF-8 byte 0xc0`,
		"a\ufffdb":     `contains the disallowed character '�'`,
		"1abc":         `starts with a digit`,
		"":             `is empty`,
		"a\u200bb":     `contains the disallowed character '\u200b'`,
		"users\u0000x": `contains the disallowed character '\x00'`,
	} {
		err := ValidateIdentifier("thing", name)
		require.Error(t, err, "%q", name)
		assert.Contains(t, err.Error(), want, "%q", name)
		assert.NotContains(t, err.Error(), "Ã")
	}
}

func TestValidateTablePrefix(t *testing.T) {
	for _, prefix := range []string{
		"", "prefab_", "_", "MyApp_", "t1_", "a", strings.Repeat("p", MaxIdentifierLength-len(SharedTableName)),
	} {
		require.NoError(t, ValidateTablePrefix(prefix), "%q", prefix)
	}
	for prefix, want := range map[string]string{
		"2x_":                      "starts with a digit",
		"9":                        "starts with a digit",
		"a$":                       `disallowed character '$'`,
		"main.":                    `disallowed character '.'`,
		`"Quoted"`:                 `disallowed character '"'`,
		"a b_":                     `disallowed character ' '`,
		"a\x00":                    `disallowed character '\x00'`,
		"caf\u00e9_":               `disallowed character 'é'`,
		`x"; DROP TABLE users; --`: `disallowed character '"'`,
		strings.Repeat("p", MaxIdentifierLength-len(SharedTableName)+1): "is 64 bytes long",
	} {
		err := ValidateTablePrefix(prefix)
		require.ErrorIs(t, err, ErrInvalidIdentifier, "%q", prefix)
		assert.Equal(t, codes.InvalidArgument, errors.Code(err))
		assert.Contains(t, err.Error(), want, "%q", prefix)
		assert.Contains(t, err.Error(), "WithPrefix", "the error should name the option to fix")
		assert.NotContains(t, err.Error(), "\n")
	}
}

func TestValidateModelTableName(t *testing.T) {
	for _, tc := range []struct{ prefix, name string }{
		{"prefab_", "users"},
		{"prefab_", "2fa_codes"}, // Valid as part of prefab_2fa_codes, as in v0.6.2.
		{"prefab_", "9"},
		{"_", "1"},
		{"", "users"},
		{"", "_2fa"},
		{"", "select"}, // Reserved words are fine: stores quote identifiers.
		{"prefab_", "CamelCase"},
		{"prefab_", "defaults"},
		{"prefab_", "default_"},
		{"prefab_", "my_default"},
		{"prefab_", strings.Repeat("m", MaxIdentifierLength-len("prefab_"))},
		{"", strings.Repeat("m", MaxIdentifierLength)},
	} {
		require.NoError(t, ValidateModelTableName(tc.prefix, tc.name), "%+v", tc)
	}

	for _, tc := range []struct{ prefix, name, want string }{
		{"prefab_", "", "model name is empty"},
		{"", "", "model name is empty"},
		{"", "2fa_codes", `table name "2fa_codes" (prefix "" plus model name "2fa_codes") starts with a digit`},
		{"prefab_", "a$b", `disallowed character '$'`},
		{"prefab_", "caf\u00e9s", `disallowed character 'é'`},
		{"prefab_", "tok-ens", `disallowed character '-'`},
		{"prefab_", "a.b", `disallowed character '.'`},
		{"prefab_", "box[int]s", `disallowed character '['`},
		{"prefab_", "a\x00b", `disallowed character '\x00'`},
		{"prefab_", "\xff", `invalid UTF-8 byte 0xff`},
		{"prefab_", `x"; DROP TABLE users; --`, `disallowed character '"'`},
		{"prefab_", strings.Repeat("m", MaxIdentifierLength-len("prefab_")+1), "is 64 bytes long"},
		{"", strings.Repeat("m", MaxIdentifierLength+1), "is 64 bytes long"},
	} {
		err := ValidateModelTableName(tc.prefix, tc.name)
		require.ErrorIs(t, err, ErrInvalidIdentifier, "%+v", tc)
		assert.Equal(t, codes.InvalidArgument, errors.Code(err))
		assert.Contains(t, err.Error(), tc.want, "%+v", tc)
		assert.NotContains(t, err.Error(), "\n")
	}
}

// A model named after the shared table would be given that table as its own
// and would read and delete other models' rows, because dedicated tables are
// not filtered by entity type.
func TestValidateModelTableName_rejectsSharedTableName(t *testing.T) {
	for _, prefix := range []string{"prefab_", "", "MyApp_", "_"} {
		for _, name := range []string{
			SharedTableName,
			strings.ToUpper(SharedTableName),
			"Default", "dEfAuLt", "DEFAULt",
			prefix + SharedTableName,
			strings.ToUpper(prefix + SharedTableName),
			strings.ToLower(prefix) + "Default",
		} {
			err := ValidateModelTableName(prefix, name)
			require.ErrorIs(t, err, ErrInvalidIdentifier, "prefix %q name %q", prefix, name)
			assert.Contains(t, err.Error(), "is reserved")
			assert.Contains(t, err.Error(), prefix+SharedTableName)
		}
	}
	// Folding is ASCII only (other characters are rejected before it): the
	// Kelvin sign and dotless i do not fold into the name, they are refused
	// for what they are.
	for _, name := range []string{"\u212aefault", "defa\u0131lt", "ｄefault"} {
		err := ValidateModelTableName("prefab_", name)
		require.ErrorIs(t, err, ErrInvalidIdentifier, "%q", name)
		assert.Contains(t, err.Error(), "disallowed character", "%q", name)
	}
}
