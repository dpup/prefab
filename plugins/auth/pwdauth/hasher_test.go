package pwdauth

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
)

// fastArgon2 keeps tests quick; the format and logic are parameter-independent.
var fastArgon2 = Argon2idHasher{Memory: 64, Time: 1, Threads: 1}

func TestArgon2idHasher_roundTrip(t *testing.T) {
	password := []byte("correct horse battery staple")

	hashed, err := fastArgon2.Generate(password)
	require.NoError(t, err)

	require.NoError(t, fastArgon2.Compare(hashed, password))
	require.ErrorIs(t, fastArgon2.Compare(hashed, []byte("wrong")), ErrMismatchedHashAndPassword)
	require.ErrorIs(t, fastArgon2.Compare(hashed, nil), ErrMismatchedHashAndPassword)
}

func TestArgon2idHasher_format(t *testing.T) {
	hashed, err := fastArgon2.Generate([]byte("pw"))
	require.NoError(t, err)

	parts := strings.Split(string(hashed), "$")
	require.Len(t, parts, 6)
	assert.Equal(t, "argon2id", parts[1])
	assert.Equal(t, "v=19", parts[2])
	assert.Equal(t, "m=64,t=1,p=1", parts[3])
	// The password itself is not stored. Compare whole fields: the salt and
	// key are random base64, so a substring check would fail by chance.
	for _, part := range parts {
		assert.NotEqual(t, "pw", part)
	}

	// Salts are random: the same password hashes differently each time.
	again, err := fastArgon2.Generate([]byte("pw"))
	require.NoError(t, err)
	assert.NotEqual(t, hashed, again)
}

func TestArgon2idHasher_defaults(t *testing.T) {
	hashed, err := Argon2idHasher{}.Generate([]byte("pw"))
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(string(hashed), "$argon2id$v=19$m=19456,t=2,p=1$"), string(hashed))
	require.NoError(t, Argon2idHasher{}.Compare(hashed, []byte("pw")))
}

// The test vector from the Argon2 reference implementation (phc-winner-argon2):
// password "password", salt "somesalt", m=65536, t=2, p=1. Verifying it shows
// the encoding interoperates with other PHC-format implementations.
func TestArgon2idHasher_verifiesReferenceVector(t *testing.T) {
	const vector = "$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc"

	require.NoError(t, fastArgon2.Compare([]byte(vector), []byte("password")))
	require.ErrorIs(t, fastArgon2.Compare([]byte(vector), []byte("Password")), ErrMismatchedHashAndPassword)
}

// A hash assembled by hand from a raw key verifies, using the parameters in
// the hash rather than the hasher's own.
func TestArgon2idHasher_verifiesIndependentlyEncodedHash(t *testing.T) {
	salt := []byte("0123456789abcdef")
	key := argon2.IDKey([]byte("pw"), salt, 3, 128, 2, 32)
	encoded := "$argon2id$v=19$m=128,t=3,p=2$" + b64(salt) + "$" + b64(key)

	// Verification uses the parameters in the hash, not the hasher's own.
	require.NoError(t, fastArgon2.Compare([]byte(encoded), []byte("pw")))
	require.Error(t, fastArgon2.Compare([]byte(encoded), []byte("other")))
}

func TestArgon2idHasher_rejectsMalformedHashes(t *testing.T) {
	valid, err := fastArgon2.Generate([]byte("pw"))
	require.NoError(t, err)
	parts := strings.Split(string(valid), "$")
	salt, key := parts[4], parts[5]

	for name, hashed := range map[string]string{
		"empty":               "",
		"plaintext":           "pw",
		"bcrypt":              "$2a$10$abcdefghijklmnopqrstuuJ6eW0mB1bGg1Rk7cQJYQyN0y0y0y0y0",
		"argon2i":             "$argon2i$v=19$m=64,t=1,p=1$" + salt + "$" + key,
		"wrong version":       "$argon2id$v=16$m=64,t=1,p=1$" + salt + "$" + key,
		"missing version":     "$argon2id$m=64,t=1,p=1$" + salt + "$" + key,
		"zero memory":         "$argon2id$v=19$m=0,t=1,p=1$" + salt + "$" + key,
		"zero time":           "$argon2id$v=19$m=64,t=0,p=1$" + salt + "$" + key,
		"zero threads":        "$argon2id$v=19$m=64,t=1,p=0$" + salt + "$" + key,
		"huge memory":         "$argon2id$v=19$m=4294967295,t=1,p=1$" + salt + "$" + key,
		"huge time":           "$argon2id$v=19$m=64,t=4294967295,p=1$" + salt + "$" + key,
		"threads over 255":    "$argon2id$v=19$m=4096,t=1,p=256$" + salt + "$" + key,
		"memory below 8p":     "$argon2id$v=19$m=8,t=1,p=4$" + salt + "$" + key,
		"negative":            "$argon2id$v=19$m=-64,t=1,p=1$" + salt + "$" + key,
		"reordered params":    "$argon2id$v=19$t=1,m=64,p=1$" + salt + "$" + key,
		"extra param":         "$argon2id$v=19$m=64,t=1,p=1,x=1$" + salt + "$" + key,
		"empty salt":          "$argon2id$v=19$m=64,t=1,p=1$$" + key,
		"empty key":           "$argon2id$v=19$m=64,t=1,p=1$" + salt + "$",
		"bad base64":          "$argon2id$v=19$m=64,t=1,p=1$!!!$" + key,
		"trailing field":      string(valid) + "$extra",
		"truncated":           "$argon2id$v=19$m=64,t=1,p=1$" + salt,
		"leading junk":        "x" + string(valid),
		"oversized key field": "$argon2id$v=19$m=64,t=1,p=1$" + salt + "$" + strings.Repeat("A", 4096),
		"one-byte key":        "$argon2id$v=19$m=64,t=1,p=1$" + salt + "$AA",
		"15-byte key":         "$argon2id$v=19$m=64,t=1,p=1$" + salt + "$" + b64(make([]byte, 15)),
		"7-byte salt":         "$argon2id$v=19$m=64,t=1,p=1$" + b64(make([]byte, 7)) + "$" + key,
		"trailing newline":    string(valid) + "\n",
		"embedded newline":    "$argon2id$v=19$m=64,t=1,p=1$" + salt + "$" + key[:10] + "\n" + key[10:],
		"embedded space":      "$argon2id$v=19$m=64,t=1,p=1$" + salt + " $" + key,
		"time over bound":     "$argon2id$v=19$m=64,t=65,p=1$" + salt + "$" + key,
		"memory over bound":   "$argon2id$v=19$m=1048577,t=1,p=1$" + salt + "$" + key,
	} {
		t.Run(name, func(t *testing.T) {
			require.ErrorIs(t, fastArgon2.Compare([]byte(hashed), []byte("pw")), ErrMismatchedHashAndPassword)
			assert.True(t, fastArgon2.NeedsRehash([]byte(hashed)))
		})
	}
}

func TestArgon2idHasher_NeedsRehash(t *testing.T) {
	hashed, err := fastArgon2.Generate([]byte("pw"))
	require.NoError(t, err)

	assert.False(t, fastArgon2.NeedsRehash(hashed), "same parameters")
	assert.True(t, Argon2idHasher{Memory: 128, Time: 1, Threads: 1}.NeedsRehash(hashed), "more memory")
	assert.True(t, Argon2idHasher{Memory: 64, Time: 2, Threads: 1}.NeedsRehash(hashed), "more time")
	assert.True(t, Argon2idHasher{Memory: 64, Time: 1, Threads: 2}.NeedsRehash(hashed), "more threads")
	assert.True(t, Argon2idHasher{}.NeedsRehash(hashed), "defaults differ from test parameters")
}

func TestBcryptHasher(t *testing.T) {
	password := []byte("my-secure-password")

	h := BcryptHasher{Cost: bcrypt.MinCost}
	hashed, err := h.Generate(password)
	require.NoError(t, err)

	cost, err := bcrypt.Cost(hashed)
	require.NoError(t, err)
	assert.Equal(t, bcrypt.MinCost, cost)

	require.NoError(t, h.Compare(hashed, password))
	require.Error(t, h.Compare(hashed, []byte("wrong-password")))
	require.Error(t, h.Compare(hashed, []byte("")))
	require.Error(t, h.Compare([]byte("not-a-hash"), password))

	assert.False(t, h.NeedsRehash(hashed))
	assert.True(t, BcryptHasher{Cost: bcrypt.MinCost + 1}.NeedsRehash(hashed), "higher configured cost")
	assert.True(t, BcryptHasher{}.NeedsRehash(hashed), "default cost is higher than MinCost")
	assert.True(t, h.NeedsRehash([]byte("not-a-hash")))
}

func TestBcryptHasher_defaultCost(t *testing.T) {
	hashed, err := BcryptHasher{}.Generate([]byte("pw"))
	require.NoError(t, err)
	cost, err := bcrypt.Cost(hashed)
	require.NoError(t, err)
	assert.Equal(t, bcrypt.DefaultCost, cost)
}

// bcrypt ignores everything past 72 bytes, so two long passwords sharing a
// prefix would collide. Generate must refuse rather than truncate silently.
func TestBcryptHasher_rejectsPasswordsOver72Bytes(t *testing.T) {
	_, err := BcryptHasher{Cost: bcrypt.MinCost}.Generate([]byte(strings.Repeat("a", 73)))
	require.ErrorIs(t, err, bcrypt.ErrPasswordTooLong)
}

// Argon2id has no such limit: long passwords that differ only at the end hash
// differently.
func TestArgon2idHasher_longPasswords(t *testing.T) {
	a := []byte(strings.Repeat("a", 200) + "1")
	b := []byte(strings.Repeat("a", 200) + "2")

	hashed, err := fastArgon2.Generate(a)
	require.NoError(t, err)
	require.NoError(t, fastArgon2.Compare(hashed, a))
	require.Error(t, fastArgon2.Compare(hashed, b))
}

func TestDefaultHasher(t *testing.T) {
	password := []byte("test-password")

	t.Run("generates argon2id", func(t *testing.T) {
		hashed, err := DefaultHasher.Generate(password)
		require.NoError(t, err)
		assert.True(t, strings.HasPrefix(string(hashed), argon2idPrefix))
		require.NoError(t, DefaultHasher.Compare(hashed, password))
		require.Error(t, DefaultHasher.Compare(hashed, []byte("wrong")))
		assert.False(t, DefaultHasher.(Rehasher).NeedsRehash(hashed))
	})

	t.Run("verifies existing bcrypt hashes and flags them for rehash", func(t *testing.T) {
		for _, cost := range []int{bcrypt.MinCost, bcrypt.DefaultCost} {
			legacy, err := bcrypt.GenerateFromPassword(password, cost)
			require.NoError(t, err)

			require.NoError(t, DefaultHasher.Compare(legacy, password))
			require.Error(t, DefaultHasher.Compare(legacy, []byte("wrong")))
			assert.True(t, DefaultHasher.(Rehasher).NeedsRehash(legacy))
		}
	})

	t.Run("rejects unknown formats", func(t *testing.T) {
		for _, hashed := range []string{"", "test-password", "$argon2id$garbage", "$1$md5crypt$xxxx"} {
			require.Error(t, DefaultHasher.Compare([]byte(hashed), password), hashed)
		}
	})
}

// A hasher must never produce a hash that it would then refuse to verify:
// accounts created with it could not log in.
func TestArgon2idHasher_rejectsInvalidParameters(t *testing.T) {
	for name, h := range map[string]Argon2idHasher{
		"memory below 8 KiB per thread": {Memory: 16, Threads: 4},
		"memory below 8 KiB":            {Memory: 4},
		"time over bound":               {Memory: 64, Time: 65},
		"memory over bound":             {Memory: 1024*1024 + 1},
	} {
		t.Run(name, func(t *testing.T) {
			hashed, err := h.Generate([]byte("pw"))
			require.Error(t, err)
			assert.Nil(t, hashed)
			assert.Contains(t, err.Error(), "invalid Argon2id parameters")
		})
	}

	// Anything Generate accepts, Compare accepts.
	for _, h := range []Argon2idHasher{
		{Memory: 8, Time: 1, Threads: 1},
		{Memory: 64, Time: 64, Threads: 8},
		{Memory: 2040, Time: 1, Threads: 255},
	} {
		hashed, err := h.Generate([]byte("pw"))
		require.NoError(t, err)
		require.NoError(t, h.Compare(hashed, []byte("pw")), string(hashed))
		assert.False(t, h.NeedsRehash(hashed))
	}
}

// Tuning Argon2id through MigratingHasher keeps existing bcrypt hashes
// working; a bare Argon2idHasher does not verify them.
func TestMigratingHasher_customParametersKeepBcryptFallback(t *testing.T) {
	password := []byte("pw")
	legacy, err := bcrypt.GenerateFromPassword(password, bcrypt.MinCost)
	require.NoError(t, err)

	h := MigratingHasher{Current: fastArgon2}
	require.NoError(t, h.Compare(legacy, password))
	assert.True(t, h.NeedsRehash(legacy))

	hashed, err := h.Generate(password)
	require.NoError(t, err)
	assert.Contains(t, string(hashed), "$m=64,t=1,p=1$")
	require.NoError(t, h.Compare(hashed, password))
	assert.False(t, h.NeedsRehash(hashed))

	require.Error(t, fastArgon2.Compare(legacy, password))
}

// More concurrent hashes than there are slots must all complete correctly.
func TestArgon2idHasher_concurrentUse(t *testing.T) {
	hashed, err := fastArgon2.Generate([]byte("pw"))
	require.NoError(t, err)

	n := 4 * cap(argon2Slots)
	errs := make(chan error, n)
	for range n {
		go func() { errs <- fastArgon2.Compare(hashed, []byte("pw")) }()
	}
	for range n {
		require.NoError(t, <-errs)
	}
	assert.Empty(t, argon2Slots, "every slot must be released")
}

func b64(b []byte) string {
	return base64.RawStdEncoding.EncodeToString(b)
}
