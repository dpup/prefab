package prefab

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"log"
	mathrand "math/rand/v2"
	"strings"
	"testing"

	"github.com/dpup/prefab/internal/logtest"
	"github.com/dpup/prefab/logging"
	"github.com/dpup/prefab/serverutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// captureLog redirects the standard logger for the duration of fn and returns
// what was written.
func captureLog(t *testing.T, fn func()) string {
	t.Helper()
	var buf bytes.Buffer
	orig := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(orig)
	fn()
	return buf.String()
}

// setConfigForTest sets (or, with a nil value, removes) a key in the global
// config and restores the previous state when the test ends.
func setConfigForTest(t *testing.T, key string, value any) {
	t.Helper()
	existed, orig := Config.Exists(key), Config.Get(key)
	t.Cleanup(func() {
		if existed {
			require.NoError(t, Config.Set(key, orig))
		} else {
			Config.Delete(key)
		}
	})
	if value == nil {
		Config.Delete(key)
		return
	}
	require.NoError(t, Config.Set(key, value))
}

// noSigningKeyConfig removes any CSRF key and ephemeral opt-in from the global
// config, so a test sees a bare process whatever ran before it.
func noSigningKeyConfig(t *testing.T) {
	t.Helper()
	setConfigForTest(t, "server.csrfSigningKey", nil)
	setConfigForTest(t, ephemeralSigningKeysConfigKey, false)
}

func randomHexKey(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	_, err := rand.Read(b)
	require.NoError(t, err)
	return hex.EncodeToString(b)
}

var testKeySpec = SigningKeySpec{Name: "widget", ConfigKey: "auth.magiclink.signingKey", Option: "widget.WithSigningKey"}

func TestValidateSigningKey_accepts(t *testing.T) {
	raw := make([]byte, 32)
	_, err := rand.Read(raw)
	require.NoError(t, err)
	const hex64 = "7f3a9c1e5b2d8f4a6c0e9b1d3f5a7c2e4b6d8f0a1c3e5a7b9d1f3e2c0c8e6a4f"

	for name, key := range map[string][]byte{
		"openssl rand -hex 32":    []byte(randomHexKey(t)),
		"openssl rand -hex 16":    []byte(randomHexKey(t)[:32]),
		"openssl rand -base64 32": []byte(base64.StdEncoding.EncodeToString(raw)),
		"openssl rand -base64 24": []byte(base64.StdEncoding.EncodeToString(raw[:24])),
		"base64url":               []byte(base64.RawURLEncoding.EncodeToString(raw)),
		"raw random bytes":        raw,
		"uuids":                   []byte("7d9f2c4e-1b3a-4f6d-8e0c-5a7b9d1f3e2c-0c8e6a4f"),
		"passphrase":              []byte("correct horse battery staple, plus 9 more words"),
		"short word inside":       []byte("key-" + randomHexKey(t)[:32]),
		// The check that the auth and magic-link keys differ must not be
		// defeated by this, see TestSigningKeysEqual... in the plugins.
		"trailing NUL":   append(append([]byte(nil), raw...), 0),
		"hex upper case": []byte(strings.ToUpper(randomHexKey(t))),

		// A label in front of random material: "<environment>-<random>" and
		// "<what it is>_<random>" are sound schemes and must work in every
		// environment, not only the ones whose name is not in a word list.
		"production label":       []byte("production-" + hex64),
		"prod label":             []byte("prod-" + hex64),
		"staging label":          []byte("staging-" + hex64),
		"development label":      []byte("development-" + hex64),
		"testing label":          []byte("testing-" + hex64),
		"test label":             []byte("test-" + hex64),
		"app and environment":    []byte("myapp_production_" + hex64),
		"secret label":           []byte("secret_" + hex64),
		"secret label, 32 hex":   []byte("secret-" + hex64[:32]),
		"several labels":         []byte("my-secret-signing-key-" + hex64[:32]),
		"example label":          []byte("example-" + hex64[:32]),
		"your key label":         []byte("YOUR_KEY_" + hex64[:32]),
		"dev-only label":         []byte("dev-only-" + hex64),
		"label after the key":    []byte(hex64 + "-default"),
		"label without a hyphen": []byte("secret" + hex64[:32]),

		// Template and shell syntax inside a key is just characters: a
		// password manager produces these.
		"symbols with $(":                  []byte("kR7$(mQ2!vX9@pL4#nB6^tY8&wZ1*cF3%hJ5+dG0"),
		"symbols with ${":                  []byte("W4${q8Zp!2Lm#7Vx@5Nc^9Tb&3Yh*6Rk%1Fj+0Dg"),
		"symbols with {{":                  []byte("pL4#nB6{{tY8&wZ1*cF3%hJ5+dG0kR7!mQ2@vX9^"),
		"symbols with }} <% %>":            []byte("x}}9Qw<%4Zp%>7Lm!2Vx#5Nc@8Tb^3Yh&6Rk*1Fj"),
		"starts with ${, unclosed":         []byte("${q8Zp!2Lm#7Vx@5Nc^9Tb&3Yh*6Rk%1Fj+0DgW4"),
		"starts with <, not a placeholder": []byte("<4Zp%7Lm!2Vx#5Nc@8Tb^3Yh&6Rk*1Fj>x9QwK+s"),
		"placeholder then a real key":      []byte("${PREFIX}" + hex64),

		// Passphrases contain ordinary words, some of which are also what
		// placeholders are made of.
		"passphrase with secret":         []byte("secret horse battery staple correct angle"),
		"passphrase with default":        []byte("default-exchange-protesting-unchanged-walnut-copper"),
		"passphrase with example":        []byte("example testing change orbit lantern meadow"),
		"passphrase, three listed words": []byte("change default secret harbor walnut copper"),
		"passphrase, camel case":         []byte("CorrectHorseBatteryStapleSecretDefaultExample"),

		// A 32-character hex key consists only of decimal digits about once
		// in 3.4 million. This one came out of the property test below.
		"hex key that is all digits": []byte("48558205103693519331408852879886"),
		"decimal with separators":    []byte("8392-0174-6502-8374-6519-2038-4756-1029"),
		"six distinct digits":        []byte("83920183920183029382019283019283"),
	} {
		assert.NoError(t, ValidateSigningKey(testKeySpec, key), name)
	}
}

// Each "not random" check is the only one that refuses its key here, so that
// removing any one of them fails this test.
func TestWeakSigningKeyReason_eachEntropyCheckIsLoadBearing(t *testing.T) {
	for _, tt := range []struct {
		name, key, want string
	}{
		// Seven distinct characters, no order to them, none dominant.
		{"few distinct bytes", "kqz7afvzq7kfvakz7qfvkaq7zfkvaqz7fkva", "fewer than 8 different byte values"},
		{"few distinct raw bytes", "\x01\x80\xfe\x33\x80\x01\xfe\x7a\x33\x01\xc4\x80\x7a\xfe\x01\x33\xc4\x7a\x80\xfe\x01\xc4\x33\x7a\xfe\x80\x01\x33\xc4\x7a\x80\x01", "fewer than 8 different byte values"},
		// Plenty of distinct characters but one of them is most of the key.
		{"one byte dominates", "m7mfmqm2mxmbmkm9mmmmmmmmmmmmmmmmmmmm", "more than half of it is one repeated byte"},
		// Varied, unordered, and the same 17 characters twice.
		{"periodic", "k7qz2fvx9bm4hw6pdk7qz2fvx9bm4hw6pd", "short sequence repeated"},
		// Varied, not repeating, but counting.
		{"sequential", "hijklmnopqrstuvwxyz23456789abcdefg", "run of consecutive or repeated characters"},
	} {
		got := weakSigningKeyReason([]byte(tt.key))
		assert.Contains(t, got, tt.want, tt.name)

		// Control for the test itself: the key trips exactly one of the checks.
		key := []byte(tt.key)
		tripped := 0
		for _, bad := range []bool{
			distinctBytes(key) < minDistinctKeyBytes,
			mostCommonByteCount(key)*2 > len(key),
			isPeriodic(key),
			isMostlySequential(key, 3, 4),
		} {
			if bad {
				tripped++
			}
		}
		assert.Equal(t, 1, tripped, "%s should trip exactly one check", tt.name)
	}
}

// ValidateSigningKey catches placeholders and obvious mistakes. It is not a
// strength test, and these weak keys pass it. The test exists so that nobody
// reads the heuristics as a promise: if one of these starts to be refused,
// check what else the change refuses (see the property test below).
func TestValidateSigningKey_isNotAStrengthTest(t *testing.T) {
	for name, key := range map[string]string{
		"sha256 of password":     "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8",
		"sha256 of empty string": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		"keyboard walk":          "1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik,9ol.0p;/",
		"famous phrase":          "the quick brown fox jumps over the lazy dog",
		"famous phrase, twice":   "correct horse battery staple! Correct Horse Battery Staple?",
		"hand-written sentence":  "a shared consent signing key for acme",
		"low entropy with label": "secret-aaaaqqqqqqqqzzzzzzzzmmmmmmmmeeee1",
	} {
		assert.NoError(t, ValidateSigningKey(testKeySpec, []byte(key)), name)
	}
}

// passphraseWords is a word list for the property test below. It starts with
// the words that used to get passphrases refused: "change", "default",
// "secret" and "example" are placeholder words, and the other four contain
// one. The rest is ordinary vocabulary and was not filtered against
// placeholderWords.
var passphraseWords = strings.Fields(`
	change default secret unchanged exchange protesting testing example able about above absent
	accent accept access acid acorn across action active actor adapt adult advice afford afraid
	after again agent agree ahead alarm album alert alike alive alley allow almond alone alpha alter
	always amber amount anchor angle angry animal ankle annual answer antler apart apple april apron
	arcade arctic arena argue armor army around arrow artist ashes aside asset atlas atom attic
	audio august aunt author autumn avenue avoid awake award aware awful axis baby bacon badge baker
	balance ballet bamboo banana banjo banner barely bargain barrel basic basil basket battery beach
	beacon bean beard beauty become before begin behind believe bench berry better beyond bicycle
	bishop black blade blanket blast blend bless blind blink blossom blue board boat body bonus book
	border borrow bottle bottom bounce brain branch brass brave bread breeze brick bridge brief
	bright bring broken bronze brother brown brush bubble bucket budget buffalo build bundle burden
	burger butter button cabin cable cactus camel camera camp canal candle candy canoe canvas canyon
	captain carbon cargo carpet carrot castle casual cattle caught cause cedar cellar cement census
	century cereal chain chair chalk chamber chapter charge cheese cherry chess chicken chief child
	chimney choice circle citizen city claim clap clarify clever client cliff climb clinic clock
	close cloth cloud clover coach coast cobra coconut coffee collar color column comfort common
	company concert copper coral corner cotton couch country couple course cousin cover coyote
	cradle craft crane crater crazy cream credit creek cricket crisp crop cross crowd crown cruise
	crystal cube culture cupboard curtain curve cushion custom cycle daisy damage dance danger
	daring dawn debate decade decide deer delay deliver dentist depart depth desert design desk
	detail device diamond diary diesel dinner dinosaur direct dish divide dizzy doctor dolphin
	domain donkey double dove dragon drama drawer dream dress drift drink drive drum duck dune
	during dust dwarf eager eagle early earth easel east echo edge editor effort eight elbow elder
	elegant element elephant elite else ember emerald empty enable energy engine enjoy enough entire
	entry envelope equal era erase escape essay estate eternal evening every evidence exact exhibit
	exist exotic expand eyebrow fabric face faculty fade faith falcon family famous fancy fantasy
	farm fashion father fatigue feather feature fellow fence ferry festival fiber fiction field
	figure filter final finger finish fire first fish flag flame flavor flight float flock floor
	flower fluid flute focus fog foil follow forest fork fortune forum fossil fountain fox frame
	fresh friend frog front frost frozen fruit funny furnace future gadget galaxy gallery game
	garage garden garlic gather gentle ghost giant gift ginger giraffe glacier glass globe glove
	glue goat gold gorilla gospel gossip govern grace grain grape grass gravity great green grid
	grocery group grow guard guess guitar habit hammer hamster hand happy harbor harvest hawk hazard
	head health heart heavy hedgehog height helmet hero hidden hill history hobby hockey holiday
	hollow honey horse hospital hotel hour hover human humble hundred hungry hurdle hybrid icon idea
	ignore image immune impact inch income index infant inner input insect inside invite iron island
	ivory jacket jaguar jazz jeans jelly jewel join journey judge juice jungle junior kangaroo kayak
	keen kettle kidney kingdom kitchen kite kitten kiwi knee knife ladder lady lake lamp language
	laptop large later laugh laundry lava lawn layer leader leaf learn leather lecture legend lemon
	length lens leopard lesson letter level liberty library light lilac limb linen lion liquid
	little lizard lobster lock logic lonely lotus lucky lumber lunar lunch lyrics machine magnet
	maid major mammal mango mansion maple marble march margin marine market mask master match meadow
	melody member mention mercy metal method middle midnight milk million mimic mineral minute
	mirror mixture mobile model modify moment monkey monster month moon morning mosquito mother
	motor mountain mouse movie muffin muscle museum music mystery narrow nation nature nephew nest
	network neutral never noble noise north notable novel nurse oasis object ocean october office
	often olive olympic onion opera orange orbit orchard ordinary organ orient ostrich other outdoor
	oval oven owner oxygen oyster paddle page palace panda panel panther paper parade parent park
	parrot patch path patrol pause peanut pear pelican pencil people pepper perfect permit person
	piano picnic picture piece pigeon pilot pink pioneer pistol planet plastic plate pledge plug
	poem polar pond pony portion potato pottery powder prairie praise prefer prize problem profit
	proof public pudding pulse pumpkin pupil puppy purple puzzle pyramid quality quantum quarter
	question quick quilt rabbit raccoon radar radio rail rain ranch rapid raven razor ready reason
	rebel recipe record reform region remain repair rescue ribbon rice ridge rifle ring ritual rival
	river road robot rocket romance roof rookie rose rotate rough round royal rubber rug saddle
	sadness sail salad salmon salon salt satoshi sauce scale scatter school science scout screen
	script sea season second seed seminar senior series session settle seven shadow shaft shallow
	shell sheriff shield shine ship shoe short shoulder shrimp sibling side siege silent silk silver
	simple siren sister sketch skill skirt skull slab slender slice slogan small smart smile smoke
	smooth snack snake soap soccer social sock soda solar soldier solid sound soup south space spare
	spatial spice spider spirit sponge spoon sport spray spring square squirrel stable stadium staff
	stage stairs stamp stand start state steak steel stem stereo stick stomach stone stool story
	stove street student stuff style sugar suit summer sunny sunset surface surge swamp swarm sweet
	swift swing symbol syrup table tackle talent tank tape target taxi teach team tenant tennis tent
	text thank theory thing thought thrive thumb thunder ticket tide tiger timber tiny tissue title
	toast tobacco today toddler toilet tomato tongue tool tooth topic tornado tortoise tourist tower
	town trade traffic train travel tray treat tree trend trial tribe trophy truck trumpet tuition
	tumble tuna tunnel turkey turtle twelve twenty twin umbrella uncle under uniform unique unit
	universe upper urban useful usual utility vacuum valley valve vanish vapor various vault velvet
	vendor venture verb vessel veteran vibrant video view village vintage violin virtual visit vital
	vivid voice volcano volume voyage wagon walnut warm warrior water wave wealth weapon weasel
	weather wedding weekend whale wheat wheel whisper width wild window winter wisdom witness wolf
	woman wonder wood wool worth wrap wrist yard year yellow young zebra zero zone
`)

// randomKeySamples is how many keys of each format
// TestValidateSigningKey_randomKeysAreNeverRefused generates.
const randomKeySamples = 200_000

// A false positive stops a production server from starting, which is worse
// than missing a weak key. So: no key from a random source may be refused, in
// any common encoding, with or without a label in front, and no passphrase
// either. Each format has its own seeded generator, which makes the test
// deterministic; the rates the comments in signingkey.go quote are far too
// small to observe here and were computed.
func TestValidateSigningKey_randomKeysAreNeverRefused(t *testing.T) {
	t.Parallel()
	const b64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	type gen func(rng *mathrand.Rand) []byte
	random := func(rng *mathrand.Rand, n int) []byte {
		b := make([]byte, n)
		for i := 0; i < n; i += 8 {
			v := rng.Uint64()
			for j := i; j < n && j < i+8; j++ {
				b[j] = byte(v)
				v >>= 8
			}
		}
		return b
	}
	hexOf := func(n int) gen {
		return func(rng *mathrand.Rand) []byte { return []byte(hex.EncodeToString(random(rng, n))) }
	}
	labelled := func(label string) gen {
		return func(rng *mathrand.Rand) []byte { return []byte(label + "-" + hex.EncodeToString(random(rng, 32))) }
	}
	uuid := func(rng *mathrand.Rand) string {
		b := random(rng, 16)
		b[6] = b[6]&0x0f | 0x40
		b[8] = b[8]&0x3f | 0x80
		h := hex.EncodeToString(b)
		return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
	}
	passphrase := func(words int) gen {
		return func(rng *mathrand.Rand) []byte {
			sep := []string{" ", "-", "_", "."}[rng.IntN(4)]
			for {
				parts := make([]string, words)
				for i := range parts {
					parts[i] = passphraseWords[rng.IntN(len(passphraseWords))]
				}
				// A passphrase shorter than the minimum is refused for its
				// length, which is a documented rule and not a heuristic.
				if p := strings.Join(parts, sep); len(p) >= MinSigningKeyBytes {
					return []byte(p)
				}
			}
		}
	}
	formats := []struct {
		name string
		gen  gen
	}{
		{"hex of 16 bytes", hexOf(16)},
		{"hex of 32 bytes", hexOf(32)},
		{"base64 of 24 bytes", func(rng *mathrand.Rand) []byte {
			return []byte(base64.StdEncoding.EncodeToString(random(rng, 24)))
		}},
		{"base64 of 32 bytes", func(rng *mathrand.Rand) []byte {
			return []byte(base64.StdEncoding.EncodeToString(random(rng, 32)))
		}},
		{"base64url of 32 bytes", func(rng *mathrand.Rand) []byte {
			return []byte(base64.RawURLEncoding.EncodeToString(random(rng, 32)))
		}},
		{"raw 32 bytes", func(rng *mathrand.Rand) []byte { return random(rng, 32) }},
		{"two UUIDv4", func(rng *mathrand.Rand) []byte { return []byte(uuid(rng) + uuid(rng)) }},
		{"two UUIDv4, hyphenated", func(rng *mathrand.Rand) []byte { return []byte(uuid(rng) + "-" + uuid(rng)) }},
		{"production-<64 hex>", labelled("production")},
		{"prod-<64 hex>", labelled("prod")},
		{"staging-<64 hex>", labelled("staging")},
		{"secret-<64 hex>", labelled("secret")},
		{"myapp_production-<64 hex>", labelled("myapp_production")},
		{"40 printable ASCII characters", func(rng *mathrand.Rand) []byte {
			b := random(rng, 80)
			out := make([]byte, 40)
			for i := range out {
				// 16 bits reduced to 95 values: the bias is below 0.15%.
				out[i] = ' ' + byte((uint(b[2*i])<<8|uint(b[2*i+1]))%95)
			}
			if strings.TrimSpace(string(out)) == "" {
				out[0] = 'x'
			}
			return out
		}},
		{"40 base64 characters with symbols", func(rng *mathrand.Rand) []byte {
			b := random(rng, 40)
			for i := range b {
				b[i] = b64[b[i]&63]
			}
			return b
		}},
		{"32 decimal digits", func(rng *mathrand.Rand) []byte {
			b := random(rng, 64)
			out := make([]byte, 32)
			for i := range out {
				out[i] = '0' + byte((uint(b[2*i])<<8|uint(b[2*i+1]))%10)
			}
			return out
		}},
		{"6-word passphrase", passphrase(6)},
		{"8-word passphrase", passphrase(8)},
	}
	for i, f := range formats {
		t.Run(f.name, func(t *testing.T) {
			t.Parallel()
			rng := mathrand.New(mathrand.NewChaCha8([32]byte{1, 2, 3, byte(i)}))
			refused := 0
			for range randomKeySamples {
				key := f.gen(rng)
				if reason := weakSigningKeyReason(key); reason != "" {
					if refused++; refused <= 5 {
						t.Errorf("random key %q refused: %s", key, reason)
					}
				}
			}
			assert.Zero(t, refused, "of %d keys", randomKeySamples)
		})
	}
}

// The word list above must keep the words the property test is about.
func TestPassphraseWords(t *testing.T) {
	for _, w := range []string{"change", "default", "secret", "unchanged", "exchange", "protesting", "testing", "example"} {
		assert.Contains(t, passphraseWords, w)
	}
	listed := 0
	for _, w := range passphraseWords {
		if placeholderWordsIn(w) != "" {
			listed++
		}
	}
	// With a fraction p of the words being placeholder words, a 6-word
	// passphrase is refused only when at least 4 of its words are, which
	// happens with probability of about 15*p^4.
	t.Logf("%d of %d passphrase words are placeholder words", listed, len(passphraseWords))
	assert.GreaterOrEqual(t, listed, 4)
	assert.GreaterOrEqual(t, len(passphraseWords), 1000)
}

func TestValidateSigningKey_rejects(t *testing.T) {
	const sample = "placeholder from the sample configuration"
	const words = "is made of placeholder words such as"
	const unrendered = "never rendered"
	tests := []struct {
		name string
		key  string
		want string
	}{
		{"empty", "", "is blank"},
		{"spaces", "    ", "is blank"},
		{"whitespace as long as a key", strings.Repeat(" \t\n", 20), "is blank"},
		{"31 bytes", randomHexKey(t)[:31], "is 31 bytes; at least 32 are required"},
		{"helloworld", "helloworld", "is 10 bytes"},
		{"changeme", "changeme", "is 8 bytes"},
		{"secret", "secret", "is 6 bytes"},
		{"test", "test", "is 4 bytes"},
		{"password", "password", "is 8 bytes"},
		{"label and a short random value", "production-7f3a9c1e5b2d8f4a", "is 27 bytes"},
		{"unrendered variable, short", "${AUTH_SIGNING_KEY}", "is 19 bytes"},

		// The sample keys prefab itself has shipped are long enough but public.
		{"sample csrf key", "dev-only-csrf-key-replace-with-32-random-bytes", sample},
		{"sample auth key", "dev-only-auth-key-replace-with-32-random-bytes", sample},
		{"sample magiclink key", "dev-only-magiclink-key-replace-with-32-random-bytes", sample},
		{"sample key, upper case", "DEV-ONLY-AUTH-KEY-REPLACE-WITH-32-RANDOM-BYTES", sample},
		{"sample key, leading space", "  dev-only-auth-key-replace-with-32-random-bytes", sample},
		{"sample key, mixed case", "Dev-Only-auth-key-replace-with-32-random-bytes", sample},
		// A value passed through `docker --env-file` keeps its quotes.
		{"sample key, quoted", `"dev-only-auth-key-replace-with-32-random-bytes"`, sample},
		{"sample key, single quoted", "'dev-only-auth-key-replace-with-32-random-bytes'", sample},
		{"sample key, leading tab", "\tdev-only-auth-key-replace-with-32-random-bytes", sample},
		{"oauthserver example key", "demo-consent-signing-key-change-me", sample},
		// Variations on them are made of the same words.
		{"sample key, prefixed", "xdev-only-auth-key-replace-with-32-random-bytes", words},
		{"sample key, edited", "dev-only-auth-key-replace-with-64-random-bytes", words},
		{"dev-only and words", "dev-only-signing-key-for-my-app-change-me", words},

		// Placeholder words padded or repeated out to length.
		{"helloworld repeated", strings.Repeat("helloworld", 4), words},
		{"helloworld padded", "helloworldhelloworldhelloworld!!", words},
		{"hello-world", "hello-world-hello-world-hello-world", words},
		{"changeme with separators", "changeme-changeme-changeme-changeme", `such as "changeme"`},
		{"change-me with separators", "change-me-change-me-change-me-change-me", words},
		{"mixed case secret", "Secret_SECRET_secret_Secret_SECRET_secret", `such as "secret"`},
		{"mixed weak words", "my-secret-key-for-testing-change-me!!", words},
		{"weak words only", "test-secret-key-password-changeme-123", `such as "test"`},
		{"password and test", "password.password.test.test.password", `such as "password"`},
		{"jwt.io sample", "your-256-bit-secret-your-256-bit-secret", words},
		{"jwt.io sample, no separators", "your256bitsecretyour256bitsecret", words},
		{"only filler words", "my-jwt-token-key-for-the-demo-app-1234", words},
		{"one word repeated", strings.Repeat("letmein-", 5), words},
		{"sentence with secret", "this-is-a-secret-key-for-my-application", words},
		{"camel case", "ThisIsNotASecureKeyPleaseChangeIt", words},
		{"v0.6 docs sample", "use-a-strong-random-key-here-please", words},
		{"replace", "replace-with-32-random-bytes-please", words},
		{"change this", "please-change-this-key-in-production", words},
		{"insecure default", "insecure-default-key-do-not-use-in-prod", words},
		{"signing key spelled out", "cookie-test-signing-key-32-bytes!", words},
		{"test key with padding", "test-signing-key-32-bytes-long!!!", words},
		{"keyboard rows", "qwertyuiopasdfghjklzxcvbnm123456", words},
		{"label and a few characters", "secret-secret-secret-secret-7f3a9c1e5b2", words},
		{"quoted", `"changeme-changeme-changeme-changeme"`, words},
		{"undefined", "undefinedundefinedundefinedundefined", `such as "undefined"`},
		{"null", "null null null null null null null null", `such as "null"`},

		// Values that were never rendered: the key is, or starts with, a
		// placeholder and little else follows.
		{"unrendered shell variable", "${AUTH_SIGNING_KEY}${AUTH_SIGNING_KEY}", unrendered},
		{"unrendered shell variable, long name", "${K_7f3a9c1e5b2d8f4a6c0e9b1d3f5a7c2e}", unrendered},
		{"unrendered shell default", "${PREFAB_AUTH_SIGNING_KEY:-changeme}", unrendered},
		{"unrendered helm value", "{{ .Values.auth.signingKey | quote }}", unrendered},
		{"unrendered helm value, quoted", `"{{ .Values.auth.signingKey | quote }}"`, unrendered},
		{"unrendered helm value and filler", "{{ .Values.auth.signingKey }}xxxxxxxxx", unrendered},
		{"unevaluated command", "$(openssl rand -hex 32)-not-evaluated", unrendered},
		{"unevaluated command twice", "$(openssl rand -hex 32)$(openssl rand -hex 32)", unrendered},
		{"unrendered erb", "<%= ENV['PREFAB_AUTH_SIGNING_KEY'] %>", unrendered},
		{"angle bracket hint", "<your-32-byte-signing-key-goes-here>", unrendered},
		{"angle bracket hint twice", "<openssl rand -hex 32> <openssl rand -hex 32>", unrendered},
		{"go template no value", "<no value><no value><no value><no value>", unrendered},
		{"windows variable", "%PREFAB_AUTH_SIGNING_KEY_PRODUCTION%", unrendered},

		// Filler that is long enough but has no entropy.
		{"one repeated character", strings.Repeat("a", 64), "is not random"},
		{"NUL bytes", strings.Repeat("\x00", 32), "is not random"},
		{"abc repeated", strings.Repeat("abd", 16), "is not random"},
		{"mostly one character", strings.Repeat("a", 31) + "b", "is not random"},
		{"spaces then a character", strings.Repeat(" ", 31) + "x", "is not random"},
		{"mostly one byte, nine distinct", strings.Repeat("\x00", 24) + "\x01\x02\x03\x04\x05\x06\x07\x08", "more than half of it is one repeated byte"},
		{"mostly one character, many distinct", strings.Repeat("z", 20) + "7f3a9c1e5b2d", "more than half of it is one repeated byte"},
		{"hex alphabet twice", "0123456789abcdef0123456789abcdef", "short sequence repeated"},
		{"alphabet with a partial repeat", "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabc", "short sequence repeated"},
		{"words repeated", "goodbyuniversegoodbyuniversegoodby", "short sequence repeated"},
		{"spaced repeat", "abcdefgh abcdefgh abcdefgh abcdefg", "short sequence repeated"},
		{"phrase repeated", "correct horse battery staple correct horse battery staple", "short sequence repeated"},
		{"sentence repeated", "your-strong-secret-key-your-strong-secret-key", words},
		{"decimal digits repeated", strings.Repeat("8392017", 8), "short sequence repeated"},
		{"counting digits repeated", strings.Repeat("1234567", 8), words},
		{"few decimal digits", strings.Repeat("1122334411223344", 2) + "11223344112233", "is not random"},

		// Alphabets and counting sequences.
		{"alphabet then digits", "abcdefghijklmnopqrstuvwxyz123456", "run of consecutive or repeated characters"},
		{"alphabet then all digits", "abcdefghijklmnopqrstuvwxyz0123456789", "run of consecutive or repeated characters"},
		{"digits then alphabet", "0123456789abcdefghijklmnopqrstuv", "run of consecutive or repeated characters"},
		{"upper then lower alphabet", "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef", "run of consecutive or repeated characters"},
		{"doubled hex digits", "00112233445566778899aabbccddeeff", "run of consecutive or repeated characters"},
		{"hex up and down", "0123456789abcdeffedcba9876543210", "run of consecutive or repeated characters"},
		{"hex alphabet twice, last changed", "0123456789abcdef0123456789abcdeX", "run of consecutive or repeated characters"},
		{"descending", "zyxwvutsrqponmlkjihgfedcba987654", "run of consecutive or repeated characters"},
		{"raw counting bytes", "\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f\x20", "run of consecutive or repeated characters"},

		// Decimal digits are not refused as such (a hex key can consist of
		// them), only when they are filler.
		{"zeros", strings.Repeat("0", 32), "is not random"},
		{"counting digits", "12345678901234567890123456789012", "is not random"},
		{"four digits", "83928392238983923928823993283298", "fewer than 5 different byte values"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateSigningKey(testKeySpec, []byte(tt.key))
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.want)
			assert.Equal(t, codes.FailedPrecondition, status.Code(err))

			// The message says what to set and how, and never echoes the key.
			assert.Contains(t, err.Error(), "the widget signing key")
			assert.Contains(t, err.Error(), "auth.magiclink.signingKey")
			assert.Contains(t, err.Error(), "PF__AUTH__MAGICLINK__SIGNING_KEY")
			assert.Contains(t, err.Error(), "widget.WithSigningKey")
			assert.Contains(t, err.Error(), "openssl rand -hex 32")
			if strings.TrimSpace(tt.key) != "" && len(tt.key) > 10 {
				assert.NotContains(t, err.Error(), tt.key, "the key itself must not appear in the error")
			}
		})
	}
}

// A placeholder word matches a whole run of letters and digits, or several
// words written together, and never part of a longer word.
func TestPlaceholderWordsIn(t *testing.T) {
	for run, want := range map[string]string{
		"secret":           "secret",
		"changeme":         "changeme",
		"mysecretkey":      "my",
		"your256bitsecret": "your",
		"testtesttest":     "test",
		"a":                "a",
		"":                 "",
		"exchange":         "",
		"unchanged":        "",
		"protesting":       "",
		"testing":          "",
		"production":       "",
		"staging":          "",
		"development":      "",
		"secretx":          "",
		"xsecret":          "",
		"7f3a9c1e5b2d8f4a": "",
		"deadbeefcafe":     "",
	} {
		assert.Equal(t, want, placeholderWordsIn(run), run)
	}
	for _, w := range placeholderWords {
		assert.Equal(t, strings.ToLower(w), w, "placeholder words are matched lower case")
		for _, env := range []string{"production", "prod", "staging", "stage", "development", "testing", "local", "live"} {
			assert.NotEqual(t, env, w, "environment names must not be placeholder words")
		}
	}
}

func TestKeyMaterial(t *testing.T) {
	for key, want := range map[string]int{
		"changeme-changeme":                   0,
		"my-secret-key-for-testing-change-me": 7,
		"secret_7f3a9c1e5b2d8f4a":             16,
		"PleaseChangeIt":                      0,
		"exchange protesting":                 18,
		"a+b/c=":                              5,
		"":                                    0,
	} {
		got, _ := keyMaterial(key)
		assert.Equal(t, want, got, key)
	}
}

func TestEnvVarForConfigKey(t *testing.T) {
	assert.Equal(t, "PF__SERVER__CSRF_SIGNING_KEY", envVarForConfigKey("server.csrfSigningKey"))
	assert.Equal(t, "PF__AUTH__SIGNING_KEY", envVarForConfigKey("auth.signingKey"))
	assert.Equal(t, "PF__AUTH__MAGICLINK__SIGNING_KEY", envVarForConfigKey("auth.magiclink.signingKey"))
}

func TestIsBlankSigningKey(t *testing.T) {
	for _, k := range []string{"", " ", "\t", "\n", " \r\n "} {
		assert.True(t, IsBlankSigningKey(k), "%q", k)
	}
	for _, k := range []string{"a", " a ", "0"} {
		assert.False(t, IsBlankSigningKey(k), "%q", k)
	}
}

func TestWarnIfWeakSigningKey_deprecatedStillWarns(t *testing.T) {
	out := captureLog(t, func() { WarnIfWeakSigningKey("CSRF", "server.csrfSigningKey", []byte("short")) })
	assert.Contains(t, out, "is 5 bytes")
	assert.Contains(t, out, "server.csrfSigningKey")
	assert.Empty(t, captureLog(t, func() {
		WarnIfWeakSigningKey("CSRF", "server.csrfSigningKey", []byte(randomHexKey(t)))
	}))
}

// A key that is not set is an error. There is no generated or built-in key
// unless the application asked for one.
func TestResolveSigningKey_unsetIsAnError(t *testing.T) {
	noSigningKeyConfig(t)

	for _, key := range [][]byte{nil, {}} {
		got, err := ResolveSigningKey(t.Context(), testKeySpec, key, false)
		require.Error(t, err)
		assert.Nil(t, got)
		assert.Contains(t, err.Error(), "the widget signing key is not set")
		assert.Contains(t, err.Error(), "auth.magiclink.signingKey")
		assert.Contains(t, err.Error(), "PF__AUTH__MAGICLINK__SIGNING_KEY")
		assert.Contains(t, err.Error(), "widget.WithSigningKey")
		assert.Contains(t, err.Error(), "openssl rand -hex 32")
		assert.Contains(t, err.Error(), "prefab.WithEphemeralSigningKeys()")
		assert.Contains(t, err.Error(), "server.ephemeralSigningKeys")
	}
}

func TestResolveSigningKey_validKeyIsReturnedUnchanged(t *testing.T) {
	noSigningKeyConfig(t)
	key := []byte(randomHexKey(t))

	for _, ctx := range []context.Context{t.Context(), ContextWithEphemeralSigningKeys(t.Context())} {
		var got []byte
		out := captureLog(t, func() {
			var err error
			got, err = ResolveSigningKey(ctx, testKeySpec, key, true)
			require.NoError(t, err)
		})
		assert.Equal(t, key, got)
		assert.Empty(t, out, "a configured key is never replaced and needs no warning")
	}
}

func TestResolveSigningKey_ephemeral(t *testing.T) {
	noSigningKeyConfig(t)

	resolve := func(ctx context.Context) []byte {
		rec := logtest.New()
		got, err := ResolveSigningKey(logging.With(ctx, rec.Logger()), testKeySpec, nil, false)
		require.NoError(t, err)

		// One line, at warning level, through the structured logger.
		require.Len(t, rec.Entries(), 1, rec.String())
		warnings := rec.Level("warn")
		require.Len(t, warnings, 1, rec.String())
		assert.Contains(t, warnings[0], "randomly generated widget signing key")
		assert.Contains(t, warnings[0], "will not survive a restart")
		assert.Contains(t, warnings[0], "will not work across instances")
		assert.Contains(t, warnings[0], "configKey=auth.magiclink.signingKey")
		assert.Contains(t, warnings[0], "envVar=PF__AUTH__MAGICLINK__SIGNING_KEY")
		return got
	}

	t.Run("context opt-in", func(t *testing.T) {
		ctx := ContextWithEphemeralSigningKeys(t.Context())
		a, b := resolve(ctx), resolve(ctx)
		assert.Len(t, a, MinSigningKeyBytes)
		assert.NotEqual(t, a, b, "each key is generated independently")
		assert.NoError(t, ValidateSigningKey(testKeySpec, a))
	})

	t.Run("config opt-in", func(t *testing.T) {
		setConfigForTest(t, ephemeralSigningKeysConfigKey, true)
		assert.Len(t, resolve(t.Context()), MinSigningKeyBytes)
	})

	t.Run("works without a logger in the context", func(t *testing.T) {
		key, err := ResolveSigningKey(ContextWithEphemeralSigningKeys(t.Context()), testKeySpec, nil, false)
		require.NoError(t, err)
		assert.Len(t, key, MinSigningKeyBytes)
	})
}

// The opt-in is for a developer's machine. Anywhere else it is an error, so it
// cannot be left on in a deployed environment.
func TestEphemeralSigningKeys_refusedOffLoopback(t *testing.T) {
	loopback := []string{
		"http://localhost:8000", "http://localhost", "https://localhost:8443", "http://127.0.0.1:8000",
		"http://127.8.9.10", "http://[::1]:8000", "http://app.localhost:3000", " http://LOCALHOST:8000 ",
	}
	deployed := []string{
		"https://app.example.com", "http://app.example.com", "http://10.0.0.5:8000", "http://0.0.0.0:8000",
		"http://192.168.1.10", "https://localhost.example.com", "http://notlocalhost", "localhost:8000",
		"//localhost", "ftp://localhost", "", "http://", "http://127.1", "http://[::]:8000",
	}

	t.Run("ResolveSigningKey", func(t *testing.T) {
		noSigningKeyConfig(t)
		ctx := ContextWithEphemeralSigningKeys(t.Context())
		for _, address := range loopback {
			setConfigForTest(t, "address", address)
			key, err := ResolveSigningKey(ctx, testKeySpec, nil, false)
			require.NoError(t, err, address)
			assert.Len(t, key, MinSigningKeyBytes, address)
		}
		for _, address := range deployed {
			setConfigForTest(t, "address", address)
			key, err := ResolveSigningKey(ctx, testKeySpec, nil, false)
			require.Error(t, err, address)
			assert.Nil(t, key, address)
			assert.Equal(t, codes.FailedPrecondition, status.Code(err))
			assert.Contains(t, err.Error(), "not a loopback address")
			assert.Contains(t, err.Error(), "auth.magiclink.signingKey", "names the key to set")
			assert.Contains(t, err.Error(), "PF__AUTH__MAGICLINK__SIGNING_KEY")
			assert.Contains(t, err.Error(), "server.ephemeralSigningKeys")

			// A key that is set is still accepted: the refusal is about generating one.
			good := []byte(randomHexKey(t))
			got, err := ResolveSigningKey(ctx, testKeySpec, good, true)
			require.NoError(t, err, address)
			assert.Equal(t, good, got)
		}
	})

	t.Run("New", func(t *testing.T) {
		for name, viaOption := range map[string]bool{"option": true, "config": false} {
			t.Run(name, func(t *testing.T) {
				noSigningKeyConfig(t)
				var opts []ServerOption
				if viaOption {
					opts = append(opts, WithEphemeralSigningKeys())
				} else {
					setConfigForTest(t, ephemeralSigningKeysConfigKey, true)
				}
				for _, address := range loopback {
					setConfigForTest(t, "address", address)
					assert.NotPanics(t, func() { New(opts...) }, address)
				}
				for _, address := range deployed {
					setConfigForTest(t, "address", address)
					msg := panicMessage(t, func() { New(opts...) })
					assert.Contains(t, msg, "not a loopback address", address)
					for _, key := range []string{
						"server.csrfSigningKey", "PF__SERVER__CSRF_SIGNING_KEY",
						"auth.signingKey", "PF__AUTH__SIGNING_KEY",
						"auth.magiclink.signingKey", "PF__AUTH__MAGICLINK__SIGNING_KEY",
						"server.ephemeralSigningKeys", "prefab.WithEphemeralSigningKeys()",
					} {
						assert.Contains(t, msg, key, address)
					}

					// Also with every key the server itself needs set: an unused
					// opt-in must not survive in a deployed configuration either.
					withKey := append([]ServerOption{WithCSRFSigningKey(randomHexKey(t))}, opts...)
					msg = panicMessage(t, func() { New(withKey...) })
					assert.Contains(t, msg, "not a loopback address", address)
				}
			})
		}
	})

	t.Run("no opt-in, no refusal", func(t *testing.T) {
		noSigningKeyConfig(t)
		setConfigForTest(t, "address", "https://app.example.com")
		assert.NotPanics(t, func() { New() })
		assert.NotPanics(t, func() { New(WithCSRFSigningKey(randomHexKey(t))) })
	})
}

// A server without a CSRF signing key starts, with signed tokens off. That
// breaks plain HTML form posts, so it is a warning and says so.
func TestNew_warnsWhenSignedCSRFTokensAreDisabled(t *testing.T) {
	noSigningKeyConfig(t)

	rec := logtest.New()
	New(WithLogger(rec.Logger()))
	var found []string
	for _, w := range rec.Level("warn") {
		if strings.Contains(w, "Signed CSRF tokens are disabled") {
			found = append(found, w)
		}
	}
	require.Len(t, found, 1, rec.String())
	assert.Contains(t, found[0], "server.csrfSigningKey")
	assert.Contains(t, found[0], "PF__SERVER__CSRF_SIGNING_KEY")
	assert.Contains(t, found[0], "form posts need a signing key")
	assert.Contains(t, found[0], "X-CSRF-Protection")

	for name, opt := range map[string]ServerOption{
		"key":       WithCSRFSigningKey(randomHexKey(t)),
		"ephemeral": WithEphemeralSigningKeys(),
	} {
		rec = logtest.New()
		New(WithLogger(rec.Logger()), opt)
		assert.NotContains(t, rec.String(), "Signed CSRF tokens are disabled", name)
	}
}

// The opt-in fills in keys that are missing. It never makes a key that was
// supplied but is unusable acceptable.
func TestResolveSigningKey_ephemeralDoesNotExcuseBadKeys(t *testing.T) {
	noSigningKeyConfig(t)
	ctx := ContextWithEphemeralSigningKeys(t.Context())

	for name, tt := range map[string]struct {
		key   string
		isSet bool
	}{
		"set but empty":            {"", true},
		"set but whitespace":       {"   ", true},
		"whitespace, not flagged":  {"   ", false},
		"short":                    {"short-key", true},
		"short, not flagged":       {"short-key", false},
		"sample placeholder":       {"dev-only-auth-key-replace-with-32-random-bytes", true},
		"well-known":               {strings.Repeat("changeme", 5), true},
		"well-known, not flagged":  {strings.Repeat("changeme", 5), false},
		"filler":                   {strings.Repeat("x", 40), true},
		"sample placeholder upper": {"DEV-ONLY-AUTH-KEY-REPLACE-WITH-32-RANDOM-BYTES", true},
	} {
		got, err := ResolveSigningKey(ctx, testKeySpec, []byte(tt.key), tt.isSet)
		require.Error(t, err, name)
		assert.Nil(t, got, name)
	}
}

func TestEphemeralSigningKeysEnabled(t *testing.T) {
	noSigningKeyConfig(t)
	assert.False(t, EphemeralSigningKeysEnabled(t.Context()))
	assert.True(t, EphemeralSigningKeysEnabled(ContextWithEphemeralSigningKeys(t.Context())))

	setConfigForTest(t, ephemeralSigningKeysConfigKey, true)
	assert.True(t, EphemeralSigningKeysEnabled(t.Context()))
}

func panicMessage(t *testing.T, fn func()) (msg string) {
	t.Helper()
	defer func() {
		r := recover()
		require.NotNil(t, r, "expected a panic")
		s, ok := r.(string)
		require.True(t, ok, "panic value should be a string, got %T", r)
		msg = s
	}()
	fn()
	return ""
}

// The server refuses to build with a CSRF key that was supplied but is weak,
// whether it came from config or from an option.
func TestNew_refusesWeakCSRFSigningKey(t *testing.T) {
	weak := map[string]string{
		"empty":       "",
		"blank":       "   ",
		"short":       "helloworld",
		"placeholder": "dev-only-csrf-key-replace-with-32-random-bytes",
		"well-known":  strings.Repeat("changeme", 4),
		"filler":      strings.Repeat("0", 64),
	}
	for _, ephemeral := range []bool{false, true} {
		for name, key := range weak {
			t.Run(name, func(t *testing.T) {
				noSigningKeyConfig(t)
				setConfigForTest(t, ephemeralSigningKeysConfigKey, ephemeral)

				for optName, opt := range map[string]func(string) ServerOption{
					"WithCSRFSigningKey":            WithCSRFSigningKey,
					"WithCRSFSigningKey deprecated": WithCRSFSigningKey,
				} {
					msg := panicMessage(t, func() { New(opt(key)) })
					assert.Contains(t, msg, "the CSRF signing key", optName)
					assert.Contains(t, msg, "server.csrfSigningKey", optName)
					assert.Contains(t, msg, "PF__SERVER__CSRF_SIGNING_KEY", optName)
					assert.Contains(t, msg, "prefab.WithCSRFSigningKey", optName)
				}

				// The same value from config (an environment variable that is set
				// but empty shows up as a key that exists with an empty value).
				setConfigForTest(t, "server.csrfSigningKey", key)
				msg := panicMessage(t, func() { New() })
				assert.Contains(t, msg, "the CSRF signing key")

				// A weak option is not rescued by a good configured key.
				setConfigForTest(t, "server.csrfSigningKey", randomHexKey(t))
				panicMessage(t, func() { New(WithCSRFSigningKey(key)) })
			})
		}
	}
}

func TestNewBuilder_csrfSigningKey(t *testing.T) {
	t.Run("from config", func(t *testing.T) {
		noSigningKeyConfig(t)
		key := randomHexKey(t)
		setConfigForTest(t, "server.csrfSigningKey", key)
		assert.Equal(t, []byte(key), newBuilder().firstCSRFKey())
	})

	t.Run("option overrides config", func(t *testing.T) {
		noSigningKeyConfig(t)
		setConfigForTest(t, "server.csrfSigningKey", randomHexKey(t))
		key := randomHexKey(t)
		assert.Equal(t, []byte(key), newBuilder(WithCSRFSigningKey(key)).firstCSRFKey())
	})

	// No key and no opt-in: there is no generated key. Signed tokens are off.
	t.Run("unset means no key at all", func(t *testing.T) {
		noSigningKeyConfig(t)
		out := captureLog(t, func() {
			assert.Nil(t, newBuilder().firstCSRFKey())
		})
		assert.NotContains(t, out, "randomly generated")
	})

	t.Run("ephemeral option", func(t *testing.T) {
		noSigningKeyConfig(t)
		a := newBuilder(WithEphemeralSigningKeys()).firstCSRFKey()
		b := newBuilder(WithEphemeralSigningKeys()).firstCSRFKey()
		assert.Len(t, a, MinSigningKeyBytes)
		assert.NotEqual(t, a, b)

		// The server says so once, as a warning, through its own logger.
		rec := logtest.New()
		New(WithLogger(rec.Logger()), WithEphemeralSigningKeys())
		var found []string
		for _, w := range rec.Level("warn") {
			if strings.Contains(w, "randomly generated") {
				found = append(found, w)
			}
		}
		require.Len(t, found, 1, rec.String())
		assert.Contains(t, found[0], "randomly generated CSRF signing key")
		assert.Contains(t, found[0], "will not survive a restart")
		assert.Contains(t, found[0], "configKey=server.csrfSigningKey")
	})

	t.Run("ephemeral config key", func(t *testing.T) {
		noSigningKeyConfig(t)
		setConfigForTest(t, ephemeralSigningKeysConfigKey, true)
		assert.Len(t, newBuilder().firstCSRFKey(), MinSigningKeyBytes)
	})

	t.Run("ephemeral keeps a configured key", func(t *testing.T) {
		noSigningKeyConfig(t)
		key := randomHexKey(t)
		assert.Equal(t, []byte(key), newBuilder(WithEphemeralSigningKeys(), WithCSRFSigningKey(key)).firstCSRFKey())
		assert.Equal(t, []byte(key), newBuilder(WithCSRFSigningKey(key), WithEphemeralSigningKeys()).firstCSRFKey())
	})
}

type ephemeralProbePlugin struct {
	enabled bool
}

func (p *ephemeralProbePlugin) Name() string { return "ephemeral-probe" }
func (p *ephemeralProbePlugin) Init(ctx context.Context, _ *Registry) error {
	p.enabled = EphemeralSigningKeysEnabled(ctx)
	return nil
}

// Plugins learn about the opt-in from the context passed to Init, regardless
// of the order the options were given in.
func TestWithEphemeralSigningKeys_reachesPluginInit(t *testing.T) {
	noSigningKeyConfig(t)

	off := &ephemeralProbePlugin{}
	s := New(WithPlugin(off))
	require.NoError(t, s.plugins.Init(s.baseContext))
	assert.False(t, off.enabled)

	before, after := &ephemeralProbePlugin{}, &ephemeralProbePlugin{}
	s = New(WithPlugin(before), WithEphemeralSigningKeys())
	require.NoError(t, s.plugins.Init(s.baseContext))
	assert.True(t, before.enabled)

	s = New(WithEphemeralSigningKeys(), WithPlugin(after))
	require.NoError(t, s.plugins.Init(s.baseContext))
	assert.True(t, after.enabled)
}

// With an empty key anyone can compute a valid MAC, so verification must fail
// even for a token that was "correctly" signed with it.
func TestVerifyCSRFToken_rejectsEmptyKey(t *testing.T) {
	for _, key := range [][]byte{nil, {}} {
		token := GenerateCSRFToken(key)
		err := VerifyCSRFToken(token, key)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "signed tokens are disabled")
		assert.Contains(t, err.Error(), "server.csrfSigningKey")
	}

	// Control: a real key round-trips.
	key := []byte(randomHexKey(t))
	require.NoError(t, VerifyCSRFToken(GenerateCSRFToken(key), key))
}

// A server with no CSRF signing key issues no token and sets no cookie.
func TestSendCSRFToken_noKeyIssuesNothing(t *testing.T) {
	for _, key := range [][]byte{nil, {}} {
		// A context that did not go through the gRPC stack makes SendCSRFToken
		// panic when it tries to set the cookie, so this also proves it did not.
		assert.Empty(t, SendCSRFToken(t.Context(), key))
	}
	resp, err := (&meta{}).ClientConfig(t.Context(), &ClientConfigRequest{})
	require.NoError(t, err)
	assert.Empty(t, resp.CsrfToken)
}

// Without a key the interceptor still enforces CSRF: the header passes and
// every token is rejected, including one an attacker signs with an empty key
// and submits as both the cookie and the parameter.
func TestCSRFInterceptor_noKeyFailsClosed(t *testing.T) {
	noSigningKeyConfig(t)
	interceptor := csrfInterceptor(newBuilder().firstCSRFKey())
	// Any registered method without a csrf_mode option, so the default ("auto")
	// applies; the reflection service is linked in by builder.go.
	info := &grpc.UnaryServerInfo{FullMethod: "/grpc.reflection.v1.ServerReflection/ServerReflectionInfo"}
	called := false
	var handler grpc.UnaryHandler = func(context.Context, any) (any, error) {
		called = true
		return "ok", nil
	}

	post := func(header, param, cookie string) error {
		ctx := createContextWithCSRF(t, header, param, cookie)
		md, _ := metadata.FromIncomingContext(ctx)
		md.Set(serverutil.MetadataHTTPPrefix+"method", "POST")
		ctx = logging.With(metadata.NewIncomingContext(ctx, md), logging.NewDevLogger())
		called = false
		_, err := interceptor(ctx, nil, info, handler)
		return err
	}

	require.NoError(t, post("1", "", ""))
	assert.True(t, called)

	for name, forged := range map[string]string{
		"signed with empty key": GenerateCSRFToken(nil),
		"signed with a guess":   GenerateCSRFToken([]byte("helloworld")),
		"garbage":               "abc_def",
	} {
		err := post("", forged, forged)
		require.Error(t, err, name)
		assert.Equal(t, codes.FailedPrecondition, status.Code(err), name)
		assert.False(t, called, name)
	}

	err := post("", "", "")
	require.Error(t, err)
	assert.False(t, called)
}
