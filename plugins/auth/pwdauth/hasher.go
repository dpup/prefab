package pwdauth

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"runtime"
	"strconv"
	"strings"

	"github.com/dpup/prefab/errors"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
)

// Hasher allows password hashing to be customized.
type Hasher interface {
	// Generate a hashed password from a plaintext password.
	Generate(password []byte) ([]byte, error)

	// Compare a hashed password with a plaintext password. Returns nil when
	// they match and an error otherwise.
	Compare(hashedPassword, password []byte) error
}

// Rehasher is an optional interface a Hasher can implement to report that a
// stored hash was produced with an older algorithm or weaker parameters than
// the hasher would use today. When the account store also implements
// PasswordUpdater, the plugin replaces such hashes after a successful login.
type Rehasher interface {
	NeedsRehash(hashedPassword []byte) bool
}

// ErrMismatchedHashAndPassword is returned by the built-in hashers when a
// password does not match the stored hash, or the stored hash is not in a
// format the hasher understands.
var ErrMismatchedHashAndPassword = bcrypt.ErrMismatchedHashAndPassword

// DefaultHasher hashes new passwords with Argon2id and verifies both Argon2id
// and bcrypt hashes, so accounts created before Argon2id became the default
// keep working. It reports bcrypt hashes, and Argon2id hashes with other
// parameters, as needing a rehash.
//
// Argon2id hashes are 97 bytes with the default parameters, against 60 for
// bcrypt. Make sure the column that stores them is wide enough before enabling
// rehash-on-login (see PasswordUpdater).
var DefaultHasher Hasher = MigratingHasher{}

const (
	argon2idPrefix = "$argon2id$"

	// Defaults follow the OWASP Password Storage Cheat Sheet recommendation
	// for Argon2id: 19 MiB of memory, 2 iterations, 1 degree of parallelism.
	defaultArgon2Memory  = 19 * 1024
	defaultArgon2Time    = 2
	defaultArgon2Threads = 1
	defaultArgon2SaltLen = 16
	defaultArgon2KeyLen  = 32

	// Bounds applied both when generating and when verifying, so a hasher can
	// never produce a hash it would refuse to verify, and a corrupted or hostile
	// stored hash cannot demand unbounded memory or CPU, or be trivially
	// guessable.
	maxArgon2Memory  = 1024 * 1024 // 1 GiB, in KiB.
	maxArgon2Time    = 64
	minArgon2KeyLen  = 16
	maxArgon2KeyLen  = 512
	minArgon2SaltLen = 8
	maxArgon2SaltLen = 512

	// bcrypt only reads the first 72 bytes of a password.
	bcryptMaxPasswordLen = 72
)

// argon2Slots bounds how many Argon2 computations run at once. Each one
// allocates the configured memory (19 MiB by default), and login is reachable
// without authentication, so unbounded concurrency would let a burst of login
// attempts exhaust memory. Excess callers wait their turn.
var argon2Slots = make(chan struct{}, max(4, 2*runtime.GOMAXPROCS(0)))

// argon2Key computes an Argon2id key while holding one of the argon2Slots.
func argon2Key(password, salt []byte, time, memory uint32, threads uint8, keyLen uint32) []byte {
	argon2Slots <- struct{}{}
	defer func() { <-argon2Slots }()
	return argon2.IDKey(password, salt, time, memory, threads, keyLen)
}

// Argon2idHasher hashes passwords with Argon2id (RFC 9106) and encodes them in
// the PHC string format, which records the parameters alongside the salt and
// hash:
//
//	$argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>
//
// Zero-valued fields use the defaults (19 MiB, 2 iterations, 1 thread). Raising
// a parameter takes effect for new hashes immediately; existing hashes still
// verify with the parameters they were created with and are reported by
// NeedsRehash.
//
// Memory must be at least 8 KiB per thread and at most 1 GiB, and Time at most
// 64; Generate returns an error otherwise.
//
// Used on its own with WithHasher, an Argon2idHasher does not verify bcrypt
// hashes. To tune the parameters and keep accepting existing bcrypt hashes,
// use MigratingHasher{Current: Argon2idHasher{...}}.
type Argon2idHasher struct {
	// Memory in KiB.
	Memory uint32
	// Time is the number of iterations.
	Time uint32
	// Threads is the degree of parallelism.
	Threads uint8
}

func (h Argon2idHasher) params() (memory, time uint32, threads uint8) {
	memory, time, threads = h.Memory, h.Time, h.Threads
	if memory == 0 {
		memory = defaultArgon2Memory
	}
	if time == 0 {
		time = defaultArgon2Time
	}
	if threads == 0 {
		threads = defaultArgon2Threads
	}
	return memory, time, threads
}

// Generate implements Hasher.
func (h Argon2idHasher) Generate(password []byte) ([]byte, error) {
	memory, time, threads := h.params()
	if !validArgon2Params(uint64(memory), uint64(time), uint64(threads)) {
		return nil, errors.Errorf("pwdauth: invalid Argon2id parameters m=%d,t=%d,p=%d: "+
			"memory must be between 8 KiB per thread and %d KiB, time at most %d",
			memory, time, threads, maxArgon2Memory, maxArgon2Time)
	}

	salt := make([]byte, defaultArgon2SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	key := argon2Key(password, salt, time, memory, threads, defaultArgon2KeyLen)

	return fmt.Appendf(nil, "%sv=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2idPrefix, argon2.Version, memory, time, threads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key)), nil
}

// Compare implements Hasher.
func (h Argon2idHasher) Compare(hashedPassword, password []byte) error {
	p, err := parseArgon2id(hashedPassword)
	if err != nil {
		return err
	}
	key := argon2Key(password, p.salt, p.time, p.memory, p.threads, uint32(len(p.key))) //nolint:gosec // length bounded by parseArgon2id.
	if subtle.ConstantTimeCompare(key, p.key) != 1 {
		return ErrMismatchedHashAndPassword
	}
	return nil
}

// NeedsRehash implements Rehasher. It reports true for anything that is not an
// Argon2id hash with this hasher's current parameters.
func (h Argon2idHasher) NeedsRehash(hashedPassword []byte) bool {
	p, err := parseArgon2id(hashedPassword)
	if err != nil {
		return true
	}
	memory, time, threads := h.params()
	return p.memory != memory || p.time != time || p.threads != threads ||
		len(p.key) != defaultArgon2KeyLen || len(p.salt) != defaultArgon2SaltLen
}

type argon2idHash struct {
	memory  uint32
	time    uint32
	threads uint8
	salt    []byte
	key     []byte
}

// validArgon2Params reports whether the cost parameters are within the bounds
// this package generates and verifies.
func validArgon2Params(memory, time, threads uint64) bool {
	return threads >= 1 && threads <= 255 &&
		time >= 1 && time <= maxArgon2Time &&
		memory <= maxArgon2Memory &&
		// Argon2 requires at least 8 KiB of memory per thread.
		memory >= 8*threads
}

// parseArgon2id decodes a PHC-format Argon2id hash. Any malformed or
// out-of-range input yields ErrMismatchedHashAndPassword.
func parseArgon2id(hashed []byte) (*argon2idHash, error) {
	// Go's base64 decoder skips CR and LF even in strict mode, so reject
	// whitespace and control characters up front: a stored hash is one token.
	for _, c := range hashed {
		if c <= 0x20 || c >= 0x7f {
			return nil, ErrMismatchedHashAndPassword
		}
	}

	// "$argon2id$v=19$m=..,t=..,p=..$salt$key" splits into
	// ["", "argon2id", "v=19", "m=..,t=..,p=..", "salt", "key"].
	parts := strings.Split(string(hashed), "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return nil, ErrMismatchedHashAndPassword
	}
	if parts[2] != "v="+strconv.Itoa(argon2.Version) {
		return nil, ErrMismatchedHashAndPassword
	}

	params := strings.Split(parts[3], ",")
	if len(params) != 3 {
		return nil, ErrMismatchedHashAndPassword
	}
	memory, errM := parseParam(params[0], "m=", 32)
	time, errT := parseParam(params[1], "t=", 32)
	threads, errP := parseParam(params[2], "p=", 8)
	if errM != nil || errT != nil || errP != nil || !validArgon2Params(memory, time, threads) {
		return nil, ErrMismatchedHashAndPassword
	}

	salt, err := base64.RawStdEncoding.Strict().DecodeString(parts[4])
	if err != nil || len(salt) < minArgon2SaltLen || len(salt) > maxArgon2SaltLen {
		return nil, ErrMismatchedHashAndPassword
	}
	key, err := base64.RawStdEncoding.Strict().DecodeString(parts[5])
	if err != nil || len(key) < minArgon2KeyLen || len(key) > maxArgon2KeyLen {
		return nil, ErrMismatchedHashAndPassword
	}

	// The conversions cannot overflow: each value was parsed with the matching
	// bit size and then bounded by validArgon2Params.
	return &argon2idHash{
		memory:  uint32(memory), //nolint:gosec // see above.
		time:    uint32(time),   //nolint:gosec // see above.
		threads: uint8(threads), //nolint:gosec // see above.
		salt:    salt,
		key:     key,
	}, nil
}

// parseParam parses "<prefix><n>" as an unsigned integer of the given bit size.
func parseParam(s, prefix string, bitSize int) (uint64, error) {
	v, ok := strings.CutPrefix(s, prefix)
	if !ok {
		return 0, ErrMismatchedHashAndPassword
	}
	return strconv.ParseUint(v, 10, bitSize)
}

// BcryptHasher hashes passwords with bcrypt. It was the default before
// Argon2id; use it via WithHasher to keep generating bcrypt hashes.
//
// bcrypt only considers the first 72 bytes of a password; Generate returns an
// error for longer passwords.
type BcryptHasher struct {
	// Cost is the bcrypt work factor. Zero means bcrypt.DefaultCost (10).
	Cost int
}

func (h BcryptHasher) cost() int {
	if h.Cost == 0 {
		return bcrypt.DefaultCost
	}
	return h.Cost
}

// Generate implements Hasher.
func (h BcryptHasher) Generate(password []byte) ([]byte, error) {
	return bcrypt.GenerateFromPassword(password, h.cost())
}

// Compare implements Hasher.
func (BcryptHasher) Compare(hashedPassword, password []byte) error {
	return bcrypt.CompareHashAndPassword(hashedPassword, password)
}

// NeedsRehash implements Rehasher. It reports true when the hash is not bcrypt
// or was created with a lower cost than this hasher is configured for.
func (h BcryptHasher) NeedsRehash(hashedPassword []byte) bool {
	cost, err := bcrypt.Cost(hashedPassword)
	return err != nil || cost < h.cost()
}

// MigratingHasher generates Argon2id hashes and verifies both Argon2id and
// bcrypt hashes, choosing by the stored hash's format. It is what
// DefaultHasher uses; construct one directly to tune the Argon2id parameters
// while still accepting existing bcrypt hashes:
//
//	pwdauth.WithHasher(pwdauth.MigratingHasher{
//		Current: pwdauth.Argon2idHasher{Memory: 64 * 1024, Time: 3, Threads: 4},
//	})
type MigratingHasher struct {
	// Current generates new hashes and verifies Argon2id hashes.
	Current Argon2idHasher
	// Legacy verifies bcrypt hashes. It never generates.
	Legacy BcryptHasher
}

// Generate implements Hasher.
func (h MigratingHasher) Generate(password []byte) ([]byte, error) {
	return h.Current.Generate(password)
}

// Compare implements Hasher.
func (h MigratingHasher) Compare(hashedPassword, password []byte) error {
	if bytes.HasPrefix(hashedPassword, []byte(argon2idPrefix)) {
		return h.Current.Compare(hashedPassword, password)
	}
	return h.Legacy.Compare(hashedPassword, password)
}

// NeedsRehash implements Rehasher.
func (h MigratingHasher) NeedsRehash(hashedPassword []byte) bool {
	return h.Current.NeedsRehash(hashedPassword)
}

// bcryptAmbiguous reports whether a successful bcrypt comparison does not
// establish that password is the one the hash was created from. bcrypt reads
// only the first 72 bytes of a password and repeats shorter ones cyclically
// with a NUL terminator, so a longer password sharing the first 72 bytes, or
// one such as "pw\x00pw", verifies against the hash of another password.
// Rehashing in that case would replace the user's real password with the
// variant that happened to be typed.
func bcryptAmbiguous(hashedPassword, password []byte) bool {
	if !bytes.HasPrefix(hashedPassword, []byte("$2")) {
		return false
	}
	return len(password) > bcryptMaxPasswordLen || bytes.IndexByte(password, 0) >= 0
}
