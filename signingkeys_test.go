package prefab

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dpup/prefab/internal/logtest"
	"github.com/dpup/prefab/logging"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func keyList(keys ...string) [][]byte {
	out := make([][]byte, len(keys))
	for i, k := range keys {
		out[i] = []byte(k)
	}
	return out
}

// freshKeySpec returns a spec for a signing key in a namespace nothing else
// uses, with its list key registered the way a plugin registers it, and the
// environment variables that map to the two keys.
func freshKeySpec() (spec SigningKeySpec, env, envList string) {
	ns, envPrefix := freshNamespace()
	spec = SigningKeySpec{Name: "widget", ConfigKey: ns + ".signingKey", Option: "widget.WithSigningKeys"}
	RegisterConfigKeys(
		ConfigKeyInfo{Key: spec.ConfigKey, Type: "string", Secret: true},
		ConfigKeyInfo{Key: spec.SigningKeysConfigKey(), Type: "[]string", Secret: true},
	)
	return spec, envPrefix + "SIGNING_KEY", envPrefix + "SIGNING_KEYS"
}

func TestSigningKeysConfigKey(t *testing.T) {
	spec := SigningKeySpec{ConfigKey: "auth.signingKey"}
	assert.Equal(t, "auth.signingKeys", spec.SigningKeysConfigKey())
	assert.Equal(t, "PF__AUTH__SIGNING_KEYS", envVarForConfigKey(spec.SigningKeysConfigKey()))
}

func TestValidateSigningKeys(t *testing.T) {
	a, b, c := randomHexKey(t), randomHexKey(t), randomHexKey(t)

	require.NoError(t, ValidateSigningKeys(testKeySpec, keyList(a)))
	require.NoError(t, ValidateSigningKeys(testKeySpec, keyList(a, b)))
	require.NoError(t, ValidateSigningKeys(testKeySpec, keyList(a, b, c)))

	t.Run("one key is ValidateSigningKey", func(t *testing.T) {
		for _, key := range []string{"", " ", "short", strings.Repeat("k", 40), "dev-only-auth-key-replace-with-32-random-bytes", a} {
			want := ValidateSigningKey(testKeySpec, []byte(key))
			got := ValidateSigningKeys(testKeySpec, keyList(key))
			if want == nil {
				require.NoError(t, got)
				continue
			}
			require.EqualError(t, got, want.Error())
		}
	})

	t.Run("empty list", func(t *testing.T) {
		for _, keys := range [][][]byte{nil, {}} {
			err := ValidateSigningKeys(testKeySpec, keys)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "the widget signing key list is empty")
			assert.Contains(t, err.Error(), "auth.magiclink.signingKeys")
			assert.Contains(t, err.Error(), "PF__AUTH__MAGICLINK__SIGNING_KEYS")
		}
	})

	t.Run("every entry is validated, wherever it is", func(t *testing.T) {
		weak := map[string]string{
			"empty":       "",
			"blank":       " \t",
			"short":       "helloworld",
			"31 bytes":    a[:31],
			"sample":      "dev-only-auth-key-replace-with-32-random-bytes",
			"placeholder": "changeme-changeme-changeme-changeme",
			"unrendered":  "${AUTH_SIGNING_KEY_PREVIOUS}",
			"filler":      strings.Repeat("k", 40),
		}
		for name, bad := range weak {
			for pos := range 3 {
				keys := []string{a, b}
				keys = append(keys[:pos], append([]string{bad}, keys[pos:]...)...)
				err := ValidateSigningKeys(testKeySpec, keyList(keys...))
				require.Error(t, err, "%s at %d", name, pos)
				assert.Contains(t, err.Error(), fmt.Sprintf("key %d of 3 in the widget signing key list", pos+1))
				assert.NotContains(t, err.Error(), a)
				assert.NotContains(t, err.Error(), b)
				if len(bad) > 10 {
					assert.NotContains(t, err.Error(), bad)
				}
			}
		}
	})

	t.Run("duplicates", func(t *testing.T) {
		long := a + c // 128 bytes: HMAC hashes it first
		digest := sha256.Sum256([]byte(long))
		for name, keys := range map[string][][]byte{
			"adjacent":             keyList(a, a),
			"apart":                keyList(a, b, a),
			"trailing NUL":         {[]byte(a[:48]), append([]byte(a[:48]), 0)},
			"long key, its digest": {[]byte(long), digest[:], []byte(b)},
		} {
			err := ValidateSigningKeys(testKeySpec, keys)
			require.Error(t, err, name)
			assert.Contains(t, err.Error(), "are the same key", name)
			assert.NotContains(t, err.Error(), a, name)
		}
		// Differing in one byte is a different key.
		require.NoError(t, ValidateSigningKeys(testKeySpec, keyList(a, a+"0")))
	})

	t.Run("too many", func(t *testing.T) {
		var keys []string
		for range MaxSigningKeys {
			keys = append(keys, randomHexKey(t))
		}
		require.NoError(t, ValidateSigningKeys(testKeySpec, keyList(keys...)))
		keys = append(keys, randomHexKey(t))
		err := ValidateSigningKeys(testKeySpec, keyList(keys...))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "has 9 keys; at most 8 are allowed")
	})
}

func TestResolveSigningKeys(t *testing.T) {
	noSigningKeyConfig(t)
	a, b := randomHexKey(t), randomHexKey(t)

	t.Run("configured keys are returned in order, never replaced", func(t *testing.T) {
		for _, ctx := range []context.Context{t.Context(), ContextWithEphemeralSigningKeys(t.Context())} {
			rec := logtest.New()
			in := keyList(a, b)
			got, err := ResolveSigningKeys(logging.With(ctx, rec.Logger()), testKeySpec, in, true)
			require.NoError(t, err)
			assert.Equal(t, keyList(a, b), got)
			assert.Empty(t, rec.Entries())
			// The result does not alias the input.
			in[0][0] ^= 0xff
			assert.Equal(t, keyList(a, b), got)
		}
	})

	t.Run("a single key gives the same answer as ResolveSigningKey", func(t *testing.T) {
		got, err := ResolveSigningKeys(t.Context(), testKeySpec, keyList(a), true)
		require.NoError(t, err)
		assert.Equal(t, keyList(a), got)

		_, want := ResolveSigningKey(t.Context(), testKeySpec, []byte("short"), true)
		_, err = ResolveSigningKeys(t.Context(), testKeySpec, keyList("short"), true)
		require.EqualError(t, err, want.Error())
	})

	t.Run("unset is an error", func(t *testing.T) {
		_, want := ResolveSigningKey(t.Context(), testKeySpec, nil, false)
		for _, keys := range [][][]byte{nil, {}} {
			got, err := ResolveSigningKeys(t.Context(), testKeySpec, keys, false)
			require.EqualError(t, err, want.Error())
			assert.Nil(t, got)
		}
	})

	t.Run("set but empty is an error, with or without the ephemeral opt-in", func(t *testing.T) {
		for _, ctx := range []context.Context{t.Context(), ContextWithEphemeralSigningKeys(t.Context())} {
			for _, keys := range [][][]byte{nil, {}} {
				_, err := ResolveSigningKeys(ctx, testKeySpec, keys, true)
				require.ErrorContains(t, err, "signing key list is empty")
			}
			_, err := ResolveSigningKeys(ctx, testKeySpec, keyList(a, ""), true)
			require.ErrorContains(t, err, "key 2 of 2 in the widget signing key list is blank")
			_, err = ResolveSigningKeys(ctx, testKeySpec, keyList(a, a), true)
			require.ErrorContains(t, err, "are the same key")
		}
	})

	t.Run("ephemeral mode generates exactly one key", func(t *testing.T) {
		rec := logtest.New()
		ctx := logging.With(ContextWithEphemeralSigningKeys(t.Context()), rec.Logger())
		got, err := ResolveSigningKeys(ctx, testKeySpec, nil, false)
		require.NoError(t, err)
		require.Len(t, got, 1)
		assert.Len(t, got[0], MinSigningKeyBytes)
		require.Len(t, rec.Level("warn"), 1, rec.String())
		assert.Contains(t, rec.Level("warn")[0], "randomly generated widget signing key")
	})
}

func TestConfigSigningKeys_unset(t *testing.T) {
	useEmptyConfig(t)
	spec, _, _ := freshKeySpec()
	keys, isSet, err := ConfigSigningKeys(spec)
	require.NoError(t, err)
	assert.False(t, isSet)
	assert.Nil(t, keys)
}

// A single string is one key, whatever it contains: this is every
// configuration written before key lists existed.
func TestConfigSigningKeys_singleString(t *testing.T) {
	a, b := randomHexKey(t), randomHexKey(t)
	for name, value := range map[string]string{
		"hex":                    a,
		"with a comma":           a + "," + b,
		"with commas and spaces": " " + a + " , " + b + " ",
		"looks like a JSON list": `["` + a + `","` + b + `"]`,
		"looks like a YAML list": "[" + a + ", " + b + "]",
		"empty":                  "",
	} {
		t.Run(name+" from a config source", func(t *testing.T) {
			useEmptyConfig(t)
			spec, _, _ := freshKeySpec()
			require.NoError(t, Config.Set(spec.ConfigKey, value))
			keys, isSet, err := ConfigSigningKeys(spec)
			require.NoError(t, err)
			assert.True(t, isSet)
			assert.Equal(t, keyList(value), keys)
		})
		t.Run(name+" from the environment", func(t *testing.T) {
			useEmptyConfig(t)
			spec, env, _ := freshKeySpec()
			t.Setenv(env, value)
			require.NoError(t, loadEnvConfig())
			keys, isSet, err := ConfigSigningKeys(spec)
			require.NoError(t, err)
			assert.True(t, isSet)
			assert.Equal(t, keyList(value), keys)
		})
	}
}

func TestConfigSigningKeys_listInConfigFile(t *testing.T) {
	a, b := randomHexKey(t), randomHexKey(t)
	load := func(t *testing.T, yaml string) SigningKeySpec {
		t.Helper()
		useEmptyConfig(t)
		spec, _, _ := freshKeySpec()
		ns := strings.TrimSuffix(spec.ConfigKey, ".signingKey")
		path := filepath.Join(t.TempDir(), "app.yaml")
		require.NoError(t, os.WriteFile(path, []byte(ns+":\n"+yaml), 0o600))
		LoadConfigFile(path)
		return spec
	}

	t.Run("string", func(t *testing.T) {
		spec := load(t, "  signingKey: "+a+"\n")
		keys, isSet, err := ConfigSigningKeys(spec)
		require.NoError(t, err)
		assert.True(t, isSet)
		assert.Equal(t, keyList(a), keys)
	})

	// v0.7.0 reads a list under the single key as one string ("[a b]") and
	// starts with it, so a list there would put instances of the two versions
	// on different keys without an error from either. The list form lives
	// under the plural key only, and a list under the single key is refused.
	t.Run("a list or a map under the single key is refused, naming the list key", func(t *testing.T) {
		for _, yaml := range []string{
			"  signingKey:\n    - " + a + "\n    - " + b + "\n",
			"  signingKey: [" + b + ", " + a + "]\n",
			"  signingKey: [" + a + "]\n",
			"  signingKey: []\n",
			"  signingKey:\n    - \"\"\n    - " + a + "\n",
			"  signingKey:\n    - 12345678901234567890123456789012\n",
			"  signingKey:\n    current: " + a + "\n    previous: " + b + "\n",
		} {
			spec := load(t, yaml)
			keys, isSet, err := ConfigSigningKeys(spec)
			require.Error(t, err, yaml)
			assert.True(t, isSet, yaml)
			assert.Empty(t, keys, yaml)
			assert.Contains(t, err.Error(), spec.ConfigKey+" must be a single string", yaml)
			assert.Contains(t, err.Error(), "For a list of keys use "+spec.SigningKeysConfigKey(), yaml)
			assert.Contains(t, err.Error(), envVarForConfigKey(spec.SigningKeysConfigKey()), yaml)
			assert.NotContains(t, err.Error(), a, yaml)
			assert.NotContains(t, err.Error(), b, yaml)
		}
	})

	t.Run("another scalar under the single key is its string form, as before", func(t *testing.T) {
		spec := load(t, "  signingKey: true\n")
		keys, isSet, err := ConfigSigningKeys(spec)
		require.NoError(t, err)
		assert.True(t, isSet)
		assert.Equal(t, keyList("true"), keys)
	})

	t.Run("block list under the list key", func(t *testing.T) {
		spec := load(t, "  signingKeys:\n    - "+a+"\n    - "+b+"\n")
		keys, isSet, err := ConfigSigningKeys(spec)
		require.NoError(t, err)
		assert.True(t, isSet)
		assert.Equal(t, keyList(a, b), keys)
	})

	t.Run("flow list, order kept", func(t *testing.T) {
		spec := load(t, "  signingKeys: ["+b+", "+a+"]\n")
		keys, _, err := ConfigSigningKeys(spec)
		require.NoError(t, err)
		assert.Equal(t, keyList(b, a), keys)
	})

	t.Run("a comma inside a list item is part of that key", func(t *testing.T) {
		spec := load(t, "  signingKeys:\n    - \""+a+","+b+"\"\n")
		keys, _, err := ConfigSigningKeys(spec)
		require.NoError(t, err)
		assert.Equal(t, keyList(a+","+b), keys)
	})

	t.Run("empty list is set, and empty", func(t *testing.T) {
		spec := load(t, "  signingKeys: []\n")
		keys, isSet, err := ConfigSigningKeys(spec)
		require.NoError(t, err)
		assert.True(t, isSet)
		assert.Empty(t, keys)
		_, err = ResolveSigningKeys(ContextWithEphemeralSigningKeys(t.Context()), spec, keys, isSet)
		require.ErrorContains(t, err, "signing key list is empty")
	})

	t.Run("empty and null items are kept, to be refused", func(t *testing.T) {
		spec := load(t, "  signingKeys:\n    - \"\"\n    - "+a+"\n")
		keys, isSet, err := ConfigSigningKeys(spec)
		require.NoError(t, err)
		assert.Equal(t, keyList("", a), keys)
		_, err = ResolveSigningKeys(t.Context(), spec, keys, isSet)
		require.ErrorContains(t, err, "key 1 of 2 in the widget signing key list is blank")

		spec = load(t, "  signingKeys:\n    -\n    - "+a+"\n")
		_, _, err = ConfigSigningKeys(spec)
		require.ErrorContains(t, err, "must be a list of strings")
	})

	t.Run("items that are not strings", func(t *testing.T) {
		for _, yaml := range []string{
			"  signingKeys:\n    - 12345678901234567890123456789012\n    - " + a + "\n",
			"  signingKeys:\n    - [" + a + "]\n",
			"  signingKeys:\n    - key: " + a + "\n",
			"  signingKeys: 42\n",
			"  signingKeys:\n    current: " + a + "\n",
		} {
			spec := load(t, yaml)
			_, isSet, err := ConfigSigningKeys(spec)
			require.Error(t, err, yaml)
			assert.True(t, isSet)
			assert.Contains(t, err.Error(), spec.SigningKeysConfigKey()+" must be a list of strings")
			assert.NotContains(t, err.Error(), a)
		}
	})

	t.Run("the list key in a file: a list, or a comma-separated string", func(t *testing.T) {
		spec := load(t, "  signingKeys: ["+a+", "+b+"]\n")
		keys, isSet, err := ConfigSigningKeys(spec)
		require.NoError(t, err)
		assert.True(t, isSet)
		assert.Equal(t, keyList(a, b), keys)

		spec = load(t, "  signingKeys: \""+a+", "+b+"\"\n")
		keys, _, err = ConfigSigningKeys(spec)
		require.NoError(t, err)
		assert.Equal(t, keyList(a, b), keys)
	})

	t.Run("both keys set", func(t *testing.T) {
		spec := load(t, "  signingKey: "+a+"\n  signingKeys: ["+b+"]\n")
		_, isSet, err := ConfigSigningKeys(spec)
		require.Error(t, err)
		assert.True(t, isSet)
		assert.Contains(t, err.Error(), "both "+spec.ConfigKey)
		assert.Contains(t, err.Error(), "Set only one of them")
		assert.NotContains(t, err.Error(), a)
		assert.NotContains(t, err.Error(), b)
	})
}

func TestConfigSigningKeys_listFromEnvironment(t *testing.T) {
	a, b, c := randomHexKey(t), randomHexKey(t), randomHexKey(t)
	fromEnv := func(t *testing.T, value string) (SigningKeySpec, [][]byte, bool, error) {
		t.Helper()
		useEmptyConfig(t)
		spec, _, envList := freshKeySpec()
		t.Setenv(envList, value)
		require.NoError(t, loadEnvConfig())
		keys, isSet, err := ConfigSigningKeys(spec)
		return spec, keys, isSet, err
	}

	for value, want := range map[string][][]byte{
		a:                          keyList(a),
		a + "," + b:                keyList(a, b),
		b + "," + a:                keyList(b, a),
		" " + a + " ,\t" + b + " ": keyList(a, b),
		a + "," + b + "," + c:      keyList(a, b, c),
	} {
		_, keys, isSet, err := fromEnv(t, value)
		require.NoError(t, err)
		assert.True(t, isSet)
		assert.Equal(t, want, keys, value)
	}

	// Empty items are what an unset variable in "${NEW},${OLD}" leaves
	// behind. They are kept, so that the list is refused instead of
	// shortened: dropping one would promote the next key to signing key.
	for value, wantErr := range map[string]string{
		"," + a:            "key 1 of 2 in the widget signing key list is blank",
		a + ",":            "key 2 of 2 in the widget signing key list is blank",
		a + ",," + b:       "key 2 of 3 in the widget signing key list is blank",
		a + ", ," + b:      "key 2 of 3 in the widget signing key list is blank",
		",":                "key 1 of 2 in the widget signing key list is blank",
		"":                 "signing key list is empty",
		"  ":               "signing key list is empty",
		a + "," + a:        "are the same key",
		a + ",short":       "key 2 of 2 in the widget signing key list is 5 bytes",
		a[:20] + "," + a:   "key 1 of 2 in the widget signing key list is 20 bytes",
		a + ",${PREVIOUS}": "key 2 of 2 in the widget signing key list",
	} {
		spec, keys, isSet, err := fromEnv(t, value)
		require.NoError(t, err, value)
		assert.True(t, isSet, value)
		for _, ctx := range []context.Context{t.Context(), ContextWithEphemeralSigningKeys(t.Context())} {
			_, err = ResolveSigningKeys(ctx, spec, keys, isSet)
			require.ErrorContains(t, err, wantErr, value)
			assert.NotContains(t, err.Error(), a)
		}
	}

	t.Run("key registered after the environment was loaded, as plugins do", func(t *testing.T) {
		useEmptyConfig(t)
		ns, envPrefix := freshNamespace()
		t.Setenv(envPrefix+"SIGNING_KEYS", a+",,"+b)
		require.NoError(t, loadEnvConfig())
		spec := SigningKeySpec{Name: "widget", ConfigKey: ns + ".signingKey"}
		RegisterConfigKey(ConfigKeyInfo{Key: spec.SigningKeysConfigKey(), Type: "[]string", Secret: true})
		keys, _, err := ConfigSigningKeys(spec)
		require.NoError(t, err)
		assert.Equal(t, keyList(a, "", b), keys)
	})

	t.Run("list key that was never registered still reads as a list", func(t *testing.T) {
		useEmptyConfig(t)
		ns, envPrefix := freshNamespace()
		t.Setenv(envPrefix+"SIGNING_KEYS", a+","+b)
		require.NoError(t, loadEnvConfig())
		keys, _, err := ConfigSigningKeys(SigningKeySpec{Name: "widget", ConfigKey: ns + ".signingKey"})
		require.NoError(t, err)
		assert.Equal(t, keyList(a, b), keys)
	})

	t.Run("a later source that overrides the environment is read as it is", func(t *testing.T) {
		useEmptyConfig(t)
		spec, _, envList := freshKeySpec()
		t.Setenv(envList, a+",,"+b)
		require.NoError(t, loadEnvConfig())
		require.NoError(t, Config.Set(spec.SigningKeysConfigKey(), []string{c}))
		keys, _, err := ConfigSigningKeys(spec)
		require.NoError(t, err)
		assert.Equal(t, keyList(c), keys)
	})

	t.Run("both variables set", func(t *testing.T) {
		useEmptyConfig(t)
		spec, env, envList := freshKeySpec()
		t.Setenv(env, a)
		t.Setenv(envList, b+","+a)
		require.NoError(t, loadEnvConfig())
		_, isSet, err := ConfigSigningKeys(spec)
		require.Error(t, err)
		assert.True(t, isSet)
		assert.Contains(t, err.Error(), env)
		assert.Contains(t, err.Error(), envList)
	})
}

// "<new>,<old>" in the single key is one key, as it has always been, but it
// is almost certainly a rotation that did not happen: say so, without the key.
func TestResolveSigningKeys_warnsAboutACommaSeparatedSingleKey(t *testing.T) {
	a, b, c := randomHexKey(t), randomHexKey(t), randomHexKey(t)
	spec, _, _ := freshKeySpec()

	warnings := func(t *testing.T, keys ...string) []string {
		t.Helper()
		useEmptyConfig(t)
		rec := logtest.New()
		ctx := logging.With(t.Context(), rec.Logger())
		got, err := ResolveSigningKeys(ctx, spec, keyList(keys...), true)
		require.NoError(t, err)
		assert.Equal(t, keyList(keys...), got, "the keys are used exactly as given")
		for _, line := range rec.Entries() {
			for _, key := range []string{a, b, c} {
				assert.NotContains(t, fmt.Sprint(line), key, "key material is never logged")
			}
		}
		require.Len(t, rec.Entries(), len(rec.Level("warn")), rec.String())
		return rec.Level("warn")
	}

	t.Run("every part would be a key", func(t *testing.T) {
		for _, key := range []string{a + "," + b, a + ", " + b, a + "," + b + "," + c} {
			got := warnings(t, key)
			require.Len(t, got, 1)
			assert.Contains(t, got[0], "contains a comma")
			assert.Contains(t, got[0], "used as ONE key")
			assert.Contains(t, got[0], spec.SigningKeysConfigKey())
			assert.Contains(t, got[0], envVarForConfigKey(spec.SigningKeysConfigKey()))
		}
	})

	t.Run("no warning", func(t *testing.T) {
		for name, keys := range map[string][]string{
			"no comma":                      {a},
			"a part too short to be a key":  {a + ",tail"},
			"an empty part":                 {a + ","},
			"a comma in a password":         {a[:20] + "," + a[20:]},
			"a real list":                   {a, b},
			"a list whose item has a comma": {a + "," + b, c},
		} {
			assert.Empty(t, warnings(t, keys...), name)
		}
	})

	t.Run("ResolveSigningKey warns as well", func(t *testing.T) {
		useEmptyConfig(t)
		rec := logtest.New()
		key := []byte(a + "," + b)
		got, err := ResolveSigningKey(logging.With(t.Context(), rec.Logger()), spec, key, true)
		require.NoError(t, err)
		assert.Equal(t, key, got)
		require.Len(t, rec.Level("warn"), 1, rec.String())
		assert.NotContains(t, rec.String(), a)
		assert.Contains(t, rec.String(), spec.SigningKeysConfigKey())
	})
}

// firstCSRFKey returns the key the builder signs CSRF tokens with, or nil.
func (b *builder) firstCSRFKey() []byte {
	if len(b.csrfSigningKeys) == 0 {
		return nil
	}
	return b.csrfSigningKeys[0]
}
