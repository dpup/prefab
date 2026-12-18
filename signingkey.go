package prefab

import (
	"context"
	"crypto/rand"
	"fmt"
	"strings"
	"unicode"

	"github.com/dpup/prefab/errors"
	"github.com/dpup/prefab/logging"
	"github.com/dpup/prefab/serverutil"
	"google.golang.org/grpc/codes"
)

const (
	// minDistinctKeyBytes is the smallest number of different byte values a
	// signing key may contain. A key from a random source clears it easily;
	// filler such as "aaaa...", "0000..." or "abcabc..." does not.
	//
	// The shortest accepted hex key, 32 characters (`openssl rand -hex 16`),
	// is the worst case: it has fewer than 8 distinct characters with
	// probability 3.5e-8. For 64 hex characters that is 1e-19, for base64 of
	// 24 bytes or more below 1e-22 and for 32 raw bytes 1e-37.
	minDistinctKeyBytes = 8

	// minDistinctDecimalKeyBytes replaces minDistinctKeyBytes for a key made
	// only of decimal digits, which has ten values to draw from. Such a key
	// cannot be refused as a format: a 32-character hex key consists only of
	// decimal digits about once in 3.4 million, and 32 random digits are 106
	// bits. 32 random digits have fewer than 5 distinct values with
	// probability 4e-11 (and fewer than 8 about once in 800, which is why the
	// general threshold cannot be used).
	minDistinctDecimalKeyBytes = 5

	// minKeyMaterialBytes is how much of a key must be left once unrendered
	// placeholders, placeholder words and separators are taken out of it,
	// before any of those count against the key. It is deliberately far below
	// MinSigningKeyBytes: a label in front of a random value
	// ("production-<64 hex>", "secret_<64 hex>") and a passphrase that happens
	// to contain "secret" or "default" both leave much more than this, while
	// "changeme-changeme-changeme-changeme" and
	// "my-secret-key-for-testing-change-me" leave almost nothing.
	minKeyMaterialBytes = 12

	// ephemeralSigningKeysConfigKey is the config key that opts a process in to
	// randomly generated signing keys. See WithEphemeralSigningKeys.
	ephemeralSigningKeysConfigKey = "server.ephemeralSigningKeys"
)

// knownSampleKeys are the literal values that prefab's own sample
// configuration and examples have shipped as signing keys and that are long
// enough to pass the length check. They are public, so they are refused
// outright. They are compared lowercased, with surrounding whitespace and
// quotes removed (a value passed through `docker --env-file` keeps its quotes).
var knownSampleKeys = []string{
	// prefab.yaml, v0.6.2.
	"dev-only-csrf-key-replace-with-32-random-bytes",
	"dev-only-auth-key-replace-with-32-random-bytes",
	"dev-only-magiclink-key-replace-with-32-random-bytes",
	// examples/oauthserver.
	"demo-consent-signing-key-change-me",
}

// placeholderWords are the words that sample, tutorial and hand-written
// signing keys are made of: "changeme-changeme-changeme-changeme",
// "my-secret-key-for-testing-change-me", "your-256-bit-secret" repeated.
//
// A word in this list never disqualifies a key by being in it. The words are
// only taken out of the key, together with separators, and the key is refused
// when fewer than minKeyMaterialBytes other characters are left (see
// placeholderWordsReason). So "secret_<64 hex>" and a passphrase containing
// "default" are accepted. A word matches a whole run of letters and digits, or
// several words written together ("changeme", "MySecretKey", "your256bitsecret"),
// and never part of a longer word: "exchange" does not match "change" and
// "protesting" does not match "test".
//
// Names of environments (production, staging, development, testing) are not in
// the list on purpose: "<environment>-<random>" is a common, sound scheme.
var placeholderWords = []string{
	// Values that stand in for a key.
	"changeme", "changeit", "changethis", "replaceme", "replacethis", "fixme",
	"todo", "tbd", "secret", "secrets", "password", "passw0rd", "passphrase",
	"example", "default", "placeholder", "test", "tests", "insecure",
	"undefined", "null", "nil", "none", "xxx", "admin", "hunter2", "letmein",
	"helloworld", "hello", "world", "foo", "bar", "baz", "abc", "qwerty",
	"qwertyuiop", "asdf", "asdfghjkl", "zxcvbnm",
	"123", "1234", "12345", "123456", "1234567", "12345678", "123456789",
	"1234567890",

	// Vocabulary that pads the values above into something key-shaped.
	"a", "an", "my", "your", "our", "the", "this", "is", "it", "me", "for",
	"with", "not", "no", "do", "dont", "use", "in", "of", "to", "at", "least",
	"only", "please", "very", "long", "super", "strong", "secure", "key",
	"keys", "dev", "jwt", "csrf", "auth", "token", "tokens", "sign", "signing",
	"hmac", "hs256", "app", "api", "server", "prefab", "magiclink", "random",
	"byte", "bytes", "bit", "bits", "char", "chars", "characters", "replace",
	"change", "here", "value", "string", "demo", "sample", "insert", "put",
	"enter", "openssl", "rand", "hex", "base64", "32", "64", "128", "256",
	"512",
}

// placeholderWordSet is placeholderWords as a set, and maxPlaceholderWordLen
// the length of the longest word in it.
var placeholderWordSet, maxPlaceholderWordLen = func() (map[string]bool, int) {
	set := make(map[string]bool, len(placeholderWords))
	longest := 0
	for _, w := range placeholderWords {
		set[w] = true
		longest = max(longest, len(w))
	}
	return set, longest
}()

// placeholderShape is one syntax in which a value that was meant to be
// substituted is written. body lists the characters allowed between open and
// close, besides letters and digits; restricting them is what keeps a random
// key that happens to start with "<" or "%" from looking like a placeholder.
type placeholderShape struct {
	open, close string
	body        string
}

// placeholderShapes are the unrendered forms that are recognised at the start
// of a key: "${AUTH_KEY}", "$(openssl rand -hex 32)", "{{ .Values.key }}",
// "<%= ENV['KEY'] %>", "<your-key-here>" or Go's "<no value>", and "%AUTH_KEY%".
var placeholderShapes = []placeholderShape{
	{open: "${", close: "}", body: "_.:-/? "},
	{open: "$(", close: ")", body: "_.:-/=| "},
	{open: "{{", close: "}}", body: "_.:-/=|$\"'()[] "},
	{open: "<%", close: "%>", body: "_.:-/=|$\"'()[] "},
	{open: "<", close: ">", body: "_- "},
	{open: "%", close: "%", body: "_"},
}

// SigningKeySpec describes a signing key to ValidateSigningKey and
// ResolveSigningKey, so that their errors can say exactly what to set.
type SigningKeySpec struct {
	// Name describes what the key signs, for example "CSRF" or "identity token".
	Name string

	// ConfigKey is the configuration key that holds the key, for example
	// "auth.signingKey".
	ConfigKey string

	// Option is the Go option that sets the key, for example
	// "auth.WithSigningKey". Optional.
	Option string
}

// howToSet describes where the key comes from and how to generate one.
func (s SigningKeySpec) howToSet() string {
	where := fmt.Sprintf("Set %s (environment variable %s)", s.ConfigKey, envVarForConfigKey(s.ConfigKey))
	if s.Option != "" {
		where += " or pass the key to " + s.Option
	}
	return fmt.Sprintf("%s. Use at least %d random bytes, for example the output of `openssl rand -hex 32`.",
		where, MinSigningKeyBytes)
}

// envVarForConfigKey returns the PF__ environment variable that maps to a
// config key: "auth.magiclink.signingKey" is PF__AUTH__MAGICLINK__SIGNING_KEY.
func envVarForConfigKey(configKey string) string {
	var sb strings.Builder
	sb.WriteString("PF__")
	for _, r := range configKey {
		switch {
		case r == '.':
			sb.WriteString("__")
		case unicode.IsUpper(r):
			sb.WriteRune('_')
			sb.WriteRune(r)
		default:
			sb.WriteRune(unicode.ToUpper(r))
		}
	}
	return sb.String()
}

// ValidateSigningKey reports whether key is acceptable as an HMAC-SHA256
// signing key. It returns an error when the key is blank or shorter than
// MinSigningKeyBytes, or when it is plainly a placeholder or a mistake:
//
//   - one of the sample keys from prefab's own configuration and examples;
//   - a template or shell expression that was never rendered: the key is, or
//     starts with, "${...}", "$(...)", "{{...}}", "<%...%>", "<...>" or
//     "%...%", and little else follows;
//   - made of placeholder words ("changeme", "secret", "password", "example",
//     "default", "test", "my", "key", ...) with little else: a label in front
//     of a random value, such as "secret_<64 hex>", is accepted;
//   - filler: fewer than 8 different byte values, mostly one byte, a short
//     sequence repeated, or an alphabet or counting sequence.
//
// The error names the config key and option to set. It never contains the
// key, though it may quote the word or marker that gave the key away (for
// example "secret" or "${").
//
// These checks catch placeholders and obvious mistakes. They are not a test
// of key strength and passing them does not make a key strong: a famous
// phrase, a keyboard walk, the SHA-256 of "password" or a hex string copied
// from a tutorial are all accepted. They are tuned so that a key from a random
// source is never refused, because a false positive stops a server from
// starting. Generate keys with a tool such as `openssl rand -hex 32`.
//
// Prefab applies this check to the CSRF, identity token and magic-link keys at
// startup and refuses to start when it fails. Plugins that sign with their own
// keys should do the same, normally through ResolveSigningKey.
func ValidateSigningKey(spec SigningKeySpec, key []byte) error {
	reason := weakSigningKeyReason(key)
	if reason == "" {
		return nil
	}
	return errors.Codef(codes.FailedPrecondition, "prefab: the %s signing key %s. %s",
		spec.Name, reason, spec.howToSet())
}

// weakSigningKeyReason returns why key must not be used, or "" if it is
// acceptable.
//
// Beyond the length, the checks are conservative heuristics for placeholders
// and obvious mistakes: a sample value, a template that was never rendered,
// words such as "changeme" with nothing else, filler. They do not measure
// entropy. Each is built so that a random key, in any common encoding and
// with or without a label in front, is not refused; see
// TestValidateSigningKey_randomKeysAreNeverRefused.
func weakSigningKeyReason(key []byte) string {
	s := string(key)
	if IsBlankSigningKey(s) {
		return "is blank"
	}
	if isKnownSampleKey(s) {
		return "is a placeholder from the sample configuration and is publicly known"
	}
	if len(key) < MinSigningKeyBytes {
		return fmt.Sprintf("is %d bytes; at least %d are required", len(key), MinSigningKeyBytes)
	}
	// One byte repeated comes first, so that "aaaa..." is reported as that and
	// not as the word "a" many times over.
	if mostCommonByteCount(key)*2 > len(key) {
		return "is not random: more than half of it is one repeated byte"
	}
	minDistinct, seqNum, seqDen := minDistinctKeyBytes, 3, 4
	if isPrintableKey(s) {
		rest, marker := trimUnrenderedPlaceholders(s)
		material, word := keyMaterial(rest)
		if marker != "" && material < minKeyMaterialBytes {
			return fmt.Sprintf("starts with %q and looks like a template or shell expression that was never rendered", marker)
		}
		if word != "" && material < minKeyMaterialBytes {
			return fmt.Sprintf("is made of placeholder words such as %q and little else, so it looks like a sample or "+
				"hand-written value, not a random key", word)
		}
		if isDecimalKey(s) {
			// Ten values instead of sixteen or more: the filler checks
			// below need more room, see the constants and isMostlySequential.
			minDistinct, seqNum, seqDen = minDistinctDecimalKeyBytes, 9, 10
		}
	}
	if distinctBytes(key) < minDistinct {
		return fmt.Sprintf("is not random: it uses fewer than %d different byte values", minDistinct)
	}
	if isPeriodic(key) {
		return "is not random: it is a short sequence repeated"
	}
	if isMostlySequential(key, seqNum, seqDen) {
		return "is not random: it is mostly a run of consecutive or repeated characters"
	}
	return ""
}

// keyWrapping is what a key may be wrapped in by accident: whitespace and
// quotes.
const keyWrapping = " \t\r\n\"'`"

// keySeparators are the characters that join words in a hand-written key.
// They do not count as key material in keyMaterial.
const keySeparators = keyWrapping + "-_.,:;!"

// isKnownSampleKey reports whether s is one of knownSampleKeys, ignoring case
// and surrounding whitespace and quotes.
func isKnownSampleKey(s string) bool {
	s = strings.ToLower(strings.Trim(s, keyWrapping))
	for _, k := range knownSampleKeys {
		if s == k {
			return true
		}
	}
	return false
}

// isPrintableKey reports whether s is printable ASCII (tab, CR and LF aside).
// Anything else is not text that a person typed or a template left behind, and
// the text heuristics do not apply to it.
func isPrintableKey(s string) bool {
	for i := range len(s) {
		c := s[i]
		if c == '\t' || c == '\n' || c == '\r' {
			continue
		}
		if c < ' ' || c > '~' {
			return false
		}
	}
	return true
}

func isASCIILetter(c byte) bool { return (c|0x20) >= 'a' && (c|0x20) <= 'z' }
func isASCIIDigit(c byte) bool  { return c >= '0' && c <= '9' }
func isASCIIAlnum(c byte) bool  { return isASCIILetter(c) || isASCIIDigit(c) }
func isASCIIUpper(c byte) bool  { return c >= 'A' && c <= 'Z' }
func isASCIILower(c byte) bool  { return c >= 'a' && c <= 'z' }

// isDecimalKey reports whether s, separators aside, is made only of decimal
// digits.
func isDecimalKey(s string) bool {
	digits := 0
	for i := range len(s) {
		switch c := s[i]; {
		case isASCIIDigit(c):
			digits++
		case strings.IndexByte(keySeparators, c) < 0:
			return false
		}
	}
	return digits > 0
}

// trimUnrenderedPlaceholders removes the unrendered placeholders that s
// starts with (see placeholderShapes), and any wrapping and separators around
// them. marker is the opening of the first one, or "" when s does not start
// with a placeholder. Placeholders further into the key are left alone: "${"
// or "{{" inside a key is just two characters of it.
func trimUnrenderedPlaceholders(s string) (rest, marker string) {
	rest = strings.Trim(s, keyWrapping)
	for {
		n, open := leadingPlaceholder(rest)
		if n == 0 {
			return rest, marker
		}
		if marker == "" {
			marker = open
		}
		rest = strings.TrimLeft(rest[n:], keySeparators)
	}
}

// leadingPlaceholder returns the length of the placeholder that s starts
// with and its opening marker, or 0.
func leadingPlaceholder(s string) (n int, open string) {
	for _, shape := range placeholderShapes {
		if !strings.HasPrefix(s, shape.open) {
			continue
		}
		body := s[len(shape.open):]
		end := strings.Index(body, shape.close)
		if end <= 0 {
			continue
		}
		valid := true
		for i := range end {
			if c := body[i]; !isASCIIAlnum(c) && strings.IndexByte(shape.body, c) < 0 {
				valid = false
				break
			}
		}
		if valid {
			return len(shape.open) + end + len(shape.close), shape.open
		}
	}
	return 0, ""
}

// keyMaterial returns how many bytes of s are neither separators nor
// placeholder words, and the first placeholder word found ("" when there is
// none). s must be printable ASCII.
//
// s is split into runs of letters and digits, and those again where a lower
// case letter is followed by an upper case one ("PleaseChangeIt"). A run is a
// placeholder when it is one of placeholderWords or several of them written
// together; a run that is anything else counts in full, so a word is never
// matched inside a longer one. Everything outside the runs counts unless it
// is one of keySeparators.
func keyMaterial(s string) (material int, word string) {
	for i := 0; i < len(s); {
		c := s[i]
		if !isASCIIAlnum(c) {
			if strings.IndexByte(keySeparators, c) < 0 {
				material++
			}
			i++
			continue
		}
		j := i + 1
		for j < len(s) && isASCIIAlnum(s[j]) && (!isASCIILower(s[j-1]) || !isASCIIUpper(s[j])) {
			j++
		}
		if first := placeholderWordsIn(strings.ToLower(s[i:j])); first == "" {
			material += j - i
		} else if word == "" {
			word = first
		}
		i = j
	}
	return material, word
}

// placeholderWordsIn reports whether run (lower case letters and digits) is
// nothing more than placeholderWords strung together, such as "changeme",
// "mysecretkey" or "your256bitsecret". It returns the first word of the
// decomposition, or "" when there is none.
func placeholderWordsIn(run string) string {
	if placeholderWordSet[run] {
		return run
	}
	// first[i] is the first word of a decomposition of run[:i], or "" when
	// run[:i] cannot be written as a sequence of placeholder words. furthest
	// is the last position known to be reachable: once i passes it, nothing
	// further can be reached. For a random key that happens at once, so the
	// slice is only allocated when a word starts the run.
	var first []string
	furthest := 0
	for i := 0; i <= furthest && i < len(run); i++ {
		if i > 0 && first[i] == "" {
			continue
		}
		for n := 1; n <= maxPlaceholderWordLen && i+n <= len(run); n++ {
			if !placeholderWordSet[run[i:i+n]] {
				continue
			}
			if first == nil {
				first = make([]string, len(run)+1)
			}
			if first[i+n] != "" {
				continue
			}
			if first[i+n] = first[i]; i == 0 {
				first[i+n] = run[:n]
			}
			furthest = max(furthest, i+n)
		}
	}
	if first == nil {
		return ""
	}
	return first[len(run)]
}

// isPeriodic reports whether key is a shorter sequence repeated, such as
// "0123456789abcdef0123456789abcdef". The last repetition may be cut short,
// and the second of two may lack its final byte, as in "some phrase some
// phrase" where the period includes the space.
func isPeriodic(key []byte) bool {
	for period := 1; period <= (len(key)+1)/2; period++ {
		repeats := true
		for i := period; i < len(key); i++ {
			if key[i] != key[i-period] {
				repeats = false
				break
			}
		}
		if repeats {
			return true
		}
	}
	return false
}

// isMostlySequential reports whether at least num/den of the adjacent byte
// pairs in key, ignoring case, are equal or one apart: alphabets and counting
// sequences in either direction, such as "abcdefghijklmnopqrstuvwxyz123456",
// "0123456789abcdeffedcba9876543210" and "00112233445566778899aabbccddeeff".
//
// The callers use three quarters, and nine tenths for a key of decimal
// digits. In random hex a pair qualifies with probability 0.18, so a
// 32-character key reaches three quarters (24 of 31 pairs) with probability
// 3e-13; base64 and raw bytes are far below that. In random decimal digits a
// pair qualifies with probability 0.28: 32 digits reach three quarters about
// once in 5 million, and nine tenths (28 of 31) with probability 6e-13.
func isMostlySequential(key []byte, num, den int) bool {
	if len(key) < 2 {
		return false
	}
	lower := func(c byte) int {
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		return int(c)
	}
	steps := 0
	for i := 1; i < len(key); i++ {
		if d := lower(key[i]) - lower(key[i-1]); d >= -1 && d <= 1 {
			steps++
		}
	}
	return steps*den >= (len(key)-1)*num
}

// mostCommonByteCount returns how often the most frequent byte value occurs.
func mostCommonByteCount(b []byte) int {
	var counts [256]int
	most := 0
	for _, c := range b {
		counts[c]++
		most = max(most, counts[c])
	}
	return most
}

func distinctBytes(b []byte) int {
	var seen [256]bool
	n := 0
	for _, c := range b {
		if !seen[c] {
			seen[c] = true
			n++
		}
	}
	return n
}

// ResolveSigningKey returns the signing key a component should use, or an
// error that should stop the server from starting. Call it from a plugin's
// Init with the context Init received.
//
// key is the configured value and isSet says whether a value was supplied at
// all, by a config source (use ConfigExists, which is true for an environment
// variable that is set but empty) or by an option:
//
//   - A key that was supplied must pass ValidateSigningKey. A blank, short,
//     sample or placeholder key is always an error, including when
//     ephemeral keys are enabled: a supplied key that is unusable normally
//     means a secret failed to load.
//   - A key that was not supplied is an error, unless the application opted in
//     to ephemeral keys with WithEphemeralSigningKeys or
//     `server.ephemeralSigningKeys`. Then a random key is generated for this
//     process and a warning is logged.
//
// The opt-in is refused, with an error, when the server's `address` is not a
// loopback address (see serverutil.IsLoopbackAddress), so that it cannot be
// left on in a deployed environment.
//
// There is no other fallback: prefab never signs with a built-in or empty key.
func ResolveSigningKey(ctx context.Context, spec SigningKeySpec, key []byte, isSet bool) ([]byte, error) {
	key, ephemeral, err := resolveSigningKey(ctx, spec, key, isSet)
	if err != nil {
		return nil, err
	}
	if ephemeral {
		warnEphemeralSigningKey(ctx, spec)
	} else {
		warnCommaSeparatedSigningKey(ctx, spec, [][]byte{key})
	}
	return key, nil
}

// resolveSigningKey is ResolveSigningKey without the log line. ephemeral
// reports that the returned key was generated.
func resolveSigningKey(ctx context.Context, spec SigningKeySpec, key []byte, isSet bool) (resolved []byte, ephemeral bool, err error) {
	if isSet || len(key) > 0 {
		if err := ValidateSigningKey(spec, key); err != nil {
			return nil, false, err
		}
		return key, false, nil
	}
	if !EphemeralSigningKeysEnabled(ctx) {
		return nil, false, errors.Codef(codes.FailedPrecondition,
			"prefab: the %s signing key is not set. %s For local development and tests only, "+
				"prefab.WithEphemeralSigningKeys() or `%s: true` generates a random key for each process.",
			spec.Name, spec.howToSet(), ephemeralSigningKeysConfigKey)
	}
	if address := Config.String("address"); !serverutil.IsLoopbackAddress(address) {
		return nil, false, errors.Codef(codes.FailedPrecondition,
			"prefab: the %s signing key is not set, and ephemeral signing keys are refused because `address` (%q) "+
				"is not a loopback address: they are for local development and tests only. %s Then remove "+
				"prefab.WithEphemeralSigningKeys() and `%s`.",
			spec.Name, address, spec.howToSet(), ephemeralSigningKeysConfigKey)
	}
	return randomSigningKey(), true, nil
}

// warnEphemeralSigningKey reports, once for each generated key, that the key
// is random. It goes through the structured logger at warning level so that
// it shows up wherever the application's logs go.
func warnEphemeralSigningKey(ctx context.Context, spec SigningKeySpec) {
	logging.Warnw(logging.EnsureLogger(ctx),
		"⚠️  Using a randomly generated "+spec.Name+" signing key because ephemeral signing keys are enabled. "+
			"Tokens signed with it will not survive a restart of this process and will not work across instances. "+
			"This is for local development and tests only: set "+spec.ConfigKey+" and remove the opt-in before deploying.",
		"configKey", spec.ConfigKey, "envVar", envVarForConfigKey(spec.ConfigKey))
}

// randomSigningKey returns MinSigningKeyBytes random bytes.
func randomSigningKey() []byte {
	key := make([]byte, MinSigningKeyBytes)
	if _, err := rand.Read(key); err != nil {
		panic("prefab: failed to generate a random signing key: " + err.Error())
	}
	return key
}

type ephemeralSigningKeysKey struct{}

// WithEphemeralSigningKeys opts the server in to randomly generated signing
// keys, for local development and tests. It is the only way to run without
// configuring keys: with it, the CSRF key, the identity token key
// (`auth.signingKey`) and the magic-link key (`auth.magiclink.signingKey`) are
// each replaced by a random per-process key when they are not set, and a
// warning is logged at startup for each one.
//
// The option is refused when the server's `address` is not a loopback address
// (http or https on localhost, a name under .localhost, 127.0.0.0/8 or ::1):
// New panics, and plugins that resolve a key fail to initialize, with an error
// that names the keys to set. This is what stops it from being left on in a
// deployed environment.
//
// Tokens, sessions and links signed with an ephemeral key stop working when
// the process restarts and are not accepted by other instances, so this must
// not be used in production. Keys that are set are still validated: the option
// never makes a weak key acceptable.
//
// Config key: `server.ephemeralSigningKeys`.
func WithEphemeralSigningKeys() ServerOption {
	return func(b *builder) {
		b.ephemeralSigningKeys = true
	}
}

// ContextWithEphemeralSigningKeys returns a context in which
// EphemeralSigningKeysEnabled reports true. The server does this for the
// context it passes to plugins when WithEphemeralSigningKeys is used; call it
// directly only in tests that initialize a plugin without building a server.
func ContextWithEphemeralSigningKeys(ctx context.Context) context.Context {
	return context.WithValue(ctx, ephemeralSigningKeysKey{}, true)
}

// EphemeralSigningKeysEnabled reports whether the application opted in to
// randomly generated signing keys, through WithEphemeralSigningKeys or the
// `server.ephemeralSigningKeys` config key. Plugins normally call
// ResolveSigningKey, which consults this, rather than checking it themselves.
func EphemeralSigningKeysEnabled(ctx context.Context) bool {
	if v, ok := ctx.Value(ephemeralSigningKeysKey{}).(bool); ok && v {
		return true
	}
	return Config.Bool(ephemeralSigningKeysConfigKey)
}

// csrfSigningKeySpec describes the CSRF signing key in startup errors.
var csrfSigningKeySpec = SigningKeySpec{Name: "CSRF", ConfigKey: "server.csrfSigningKey", Option: "prefab.WithCSRFSigningKey"}

// checkEphemeralSigningKeysAllowed refuses the ephemeral opt-in outright when
// the server is not addressed on loopback, whether or not any key would be
// generated: an opt-in that is on but currently unused in production is one
// deleted environment variable away from signing with a random key.
func (b *builder) checkEphemeralSigningKeysAllowed() error {
	if !b.ephemeralSigningKeys {
		return nil
	}
	address := Config.String("address")
	if serverutil.IsLoopbackAddress(address) {
		return nil
	}
	return errors.Codef(codes.FailedPrecondition,
		"prefab: ephemeral signing keys (prefab.WithEphemeralSigningKeys() or `%s: true`) are for local development "+
			"and tests only and are refused because `address` (%q) is not a loopback address. Remove the opt-in and set "+
			"the signing keys this server uses: server.csrfSigningKey (%s), auth.signingKey (%s) with the auth plugin, "+
			"auth.magiclink.signingKey (%s) with the magiclink plugin. Use at least %d random bytes for each, "+
			"for example the output of `openssl rand -hex 32`.",
		ephemeralSigningKeysConfigKey, address,
		envVarForConfigKey("server.csrfSigningKey"), envVarForConfigKey("auth.signingKey"),
		envVarForConfigKey("auth.magiclink.signingKey"), MinSigningKeyBytes)
}

// resolveCSRFSigningKeys decides which keys sign and verify CSRF tokens once
// all options have been applied: the first signs, every one verifies. It
// returns no keys, and no error, when none was supplied and ephemeral keys
// are off: signed CSRF tokens are then disabled (see csrfInterceptor and
// SendCSRFToken), which is safe because nothing is signed or accepted without
// a key. ephemeral reports that the key was generated; build logs that once a
// logger is available.
func (b *builder) resolveCSRFSigningKeys() (keys [][]byte, ephemeral bool, err error) {
	if err := b.checkEphemeralSigningKeysAllowed(); err != nil {
		return nil, false, err
	}
	if b.csrfSigningKeysErr != nil {
		return nil, false, b.csrfSigningKeysErr
	}
	if !b.csrfSigningKeySet && !b.ephemeralSigningKeys {
		return nil, false, nil
	}
	ctx := context.Background()
	if b.ephemeralSigningKeys {
		ctx = ContextWithEphemeralSigningKeys(ctx)
	}
	return resolveSigningKeys(ctx, csrfSigningKeySpec, b.csrfSigningKeys, b.csrfSigningKeySet)
}
