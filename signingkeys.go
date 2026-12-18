package prefab

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/dpup/prefab/errors"
	"github.com/dpup/prefab/internal/config"
	"github.com/dpup/prefab/internal/keyring"
	"github.com/dpup/prefab/logging"
	"google.golang.org/grpc/codes"
)

// MaxSigningKeys is the most keys a signing key list may hold. Rotating a key
// needs two (the new key and the one being retired) and an emergency rotation
// in the middle of a planned one three. The limit bounds what a request can
// cost: a token without a key ID, and every CSRF or consent token, is checked
// against each configured key in turn.
const MaxSigningKeys = 8

// SigningKeysConfigKey returns the config key that holds a signing key list
// in a form that an environment variable can supply: spec.ConfigKey with an
// "s" appended, so "auth.signingKeys" (PF__AUTH__SIGNING_KEYS) for
// "auth.signingKey". See ConfigSigningKeys.
func (s SigningKeySpec) SigningKeysConfigKey() string {
	return s.ConfigKey + "s"
}

// howToSetList describes where a list of keys comes from.
func (s SigningKeySpec) howToSetList() string {
	plural := s.SigningKeysConfigKey()
	return fmt.Sprintf("Set %s (environment variable %s) to a single key, or %s (environment variable %s, "+
		"comma-separated) to a list of keys. The first key of a list signs and every key verifies; use at least %d "+
		"random bytes for each, for example the output of `openssl rand -hex 32`.",
		s.ConfigKey, envVarForConfigKey(s.ConfigKey), plural, envVarForConfigKey(plural), MinSigningKeyBytes)
}

// ConfigSigningKeys reads a signing key, or a list of them, from the
// configuration. The first key of a list signs and every key verifies, which
// is what lets a key be rotated without invalidating what the previous key
// signed.
//
// Two config keys are read, of which only one may be set:
//
//   - spec.ConfigKey ("auth.signingKey", PF__AUTH__SIGNING_KEY): one key, a
//     single string, exactly as before key lists existed. A comma in it is
//     part of the key. A list here is an error: a version of prefab that
//     predates key lists would read such a value as one meaningless string and
//     start with it, so the list form has a key of its own, which those
//     versions do not read at all.
//   - spec.SigningKeysConfigKey() ("auth.signingKeys",
//     PF__AUTH__SIGNING_KEYS): a list of strings, or a comma-separated string,
//     which is the form for the environment ("<new key>,<old key>"). Keys
//     given comma-separated cannot contain commas or surrounding whitespace;
//     hex and base64 keys never do. The owner of the key must register this
//     config key with type "[]string".
//
// isSet reports that either key is present at all, including present but
// empty. keys are returned as configured: nothing is validated here, and an
// empty item is kept so that ResolveSigningKeys can refuse it (an empty item
// usually means a secret failed to render, and dropping it would silently
// promote the next key to signing key). Pass both results to
// ResolveSigningKeys.
//
// An error is returned when both config keys are set, since it would not be
// clear which key signs, when the single key holds a list, or when the list
// key holds something other than strings. Errors name the config key and
// never contain a key.
func ConfigSigningKeys(spec SigningKeySpec) (keys [][]byte, isSet bool, err error) {
	single, plural := spec.ConfigKey, spec.SigningKeysConfigKey()
	hasSingle, hasPlural := Config.Exists(single), Config.Exists(plural)
	switch {
	case hasSingle && hasPlural:
		return nil, true, errors.Codef(codes.FailedPrecondition,
			"prefab: both %s (%s) and %s (%s) are set. Set only one of them: the %s signing key cannot come from both",
			single, envVarForConfigKey(single), plural, envVarForConfigKey(plural), spec.Name)
	case hasPlural:
		keys, err = signingKeyListFromConfig(spec, plural, true)
		return keys, true, err
	case hasSingle:
		keys, err = signingKeyListFromConfig(spec, single, false)
		return keys, true, err
	}
	return nil, false, nil
}

// signingKeyListFromConfig reads one of the two config keys of a signing
// key: the list key (isList), or the key that holds a single key.
func signingKeyListFromConfig(spec SigningKeySpec, key string, isList bool) ([][]byte, error) {
	if !isList {
		switch Config.Get(key).(type) {
		case string:
		case []string, []any, map[string]any:
			plural := spec.SigningKeysConfigKey()
			return nil, errors.Codef(codes.FailedPrecondition,
				"prefab: %s must be a single string (the %s signing key), not a list or a map. "+
					"For a list of keys use %s (environment variable %s) instead. %s",
				key, spec.Name, plural, envVarForConfigKey(plural), spec.howToSetList())
		default:
			// Any other scalar (a number or boolean from an unquoted YAML
			// value) reads as it always has: as its string form, which is
			// then validated.
		}
		return [][]byte{[]byte(Config.String(key))}, nil
	}

	notStrings := func() error {
		return errors.Codef(codes.FailedPrecondition,
			"prefab: %s must be a list of strings or a comma-separated string (the %s signing keys). "+
				"Quote keys that consist of digits. %s",
			key, spec.Name, spec.howToSetList())
	}
	var items []string
	switch v := Config.Get(key).(type) {
	case string:
		items = splitSigningKeyList(v)
	case []string:
		items = v
		// A list that the environment handling made out of a comma-separated
		// variable has lost its empty items. Read the variable again, so that
		// "<new>,,<old>" and ",<old>" are refused and not shortened.
		if raw, ok := envListSource(key, v); ok {
			items = splitSigningKeyList(raw)
		}
	case []any:
		for _, item := range v {
			s, ok := item.(string)
			if !ok {
				return nil, notStrings()
			}
			items = append(items, s)
		}
	default:
		return nil, notStrings()
	}
	keys := make([][]byte, len(items))
	for i, item := range items {
		keys[i] = []byte(item)
	}
	return keys, nil
}

// splitSigningKeyList splits a comma-separated list of keys. Whitespace
// around an item is not part of it. Unlike config.SplitList, empty items are
// kept; a value that is entirely blank is an empty list.
func splitSigningKeyList(value string) []string {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	parts := strings.Split(value, ",")
	for i, p := range parts {
		parts[i] = strings.TrimSpace(p)
	}
	return parts
}

// envListSource returns the raw environment value that the list `current` of
// a list key was made from, if that is where it came from.
func envListSource(key string, current []string) (string, bool) {
	envValuesMu.Lock()
	raw, ok := envValues[key]
	envValuesMu.Unlock()
	if !ok || !slices.Equal(config.SplitList(raw), current) {
		return "", false
	}
	return raw, true
}

// ResolveSigningKeys is ResolveSigningKey for a key that may be a list: it
// returns the keys a component should use, or an error that should stop the
// server from starting. The first key signs; every key verifies. Call it from
// a plugin's Init with the context Init received.
//
// keys are the configured values and isSet says whether any were supplied at
// all, by a config source (see ConfigSigningKeys) or by an option:
//
//   - Keys that were supplied must each pass ValidateSigningKey. It is also an
//     error for the list to be empty, to hold more than MaxSigningKeys keys, or
//     to hold the same key twice (two keys that sign identically with
//     HMAC-SHA256 count as the same key). These apply whether or not ephemeral
//     keys are enabled.
//   - When no key was supplied the result is that of ResolveSigningKey: an
//     error, or with the ephemeral opt-in (WithEphemeralSigningKeys) a list of
//     one random key for this process, with a warning logged.
//
// A single key behaves exactly as it does with ResolveSigningKey. Errors
// name the config keys and the entry at fault, never a key.
func ResolveSigningKeys(ctx context.Context, spec SigningKeySpec, keys [][]byte, isSet bool) ([][]byte, error) {
	resolved, ephemeral, err := resolveSigningKeys(ctx, spec, keys, isSet)
	if err != nil {
		return nil, err
	}
	if ephemeral {
		warnEphemeralSigningKey(ctx, spec)
	} else {
		warnCommaSeparatedSigningKey(ctx, spec, resolved)
	}
	return resolved, nil
}

// resolveSigningKeys is ResolveSigningKeys without the log line. ephemeral
// reports that the returned key was generated.
func resolveSigningKeys(ctx context.Context, spec SigningKeySpec, keys [][]byte, isSet bool) (resolved [][]byte, ephemeral bool, err error) {
	if !isSet && len(keys) == 0 {
		key, ephemeral, err := resolveSigningKey(ctx, spec, nil, false)
		if err != nil {
			return nil, false, err
		}
		return [][]byte{key}, ephemeral, nil
	}
	if err := ValidateSigningKeys(spec, keys); err != nil {
		return nil, false, err
	}
	resolved = make([][]byte, len(keys))
	for i, key := range keys {
		resolved[i] = slices.Clone(key)
	}
	return resolved, false, nil
}

// ValidateSigningKeys reports whether keys are acceptable as a signing key
// list: at least one and at most MaxSigningKeys keys, each of which passes
// ValidateSigningKey, and no key listed twice. Two keys that sign identically
// with HMAC-SHA256 (a key and the same key followed by NUL bytes, or a key
// longer than 64 bytes and its SHA-256 digest) count as the same key.
//
// A list of one key gives the same result, and the same error, as
// ValidateSigningKey. For a longer list the error says which entry is at
// fault. It never contains a key.
func ValidateSigningKeys(spec SigningKeySpec, keys [][]byte) error {
	switch {
	case len(keys) == 0:
		return errors.Codef(codes.FailedPrecondition,
			"prefab: the %s signing key list is empty. %s", spec.Name, spec.howToSetList())
	case len(keys) == 1:
		return ValidateSigningKey(spec, keys[0])
	case len(keys) > MaxSigningKeys:
		return errors.Codef(codes.FailedPrecondition,
			"prefab: the %s signing key list has %d keys; at most %d are allowed. A rotation needs two: the new key "+
				"and the one being retired. Remove the keys that are no longer needed. %s",
			spec.Name, len(keys), MaxSigningKeys, spec.howToSetList())
	}
	for i, key := range keys {
		if reason := weakSigningKeyReason(key); reason != "" {
			return errors.Codef(codes.FailedPrecondition, "prefab: key %d of %d in the %s signing key list %s. %s",
				i+1, len(keys), spec.Name, reason, spec.howToSetList())
		}
		for j := range i {
			if keyring.Equivalent(keys[j], key) {
				return errors.Codef(codes.FailedPrecondition,
					"prefab: keys %d and %d in the %s signing key list are the same key. List each key once. %s",
					j+1, i+1, spec.Name, spec.howToSetList())
			}
		}
	}
	return nil
}

// looksLikeSigningKeyList reports whether a single signing key reads like a
// comma-separated list of keys: it contains a comma, and every part between
// commas would be accepted as a key by itself.
//
// Such a value is one key, and stays one: PF__AUTH__SIGNING_KEY has always
// been a single string in which a comma is part of the key. But someone who
// wrote "<new>,<old>" there meant a rotation and did not get one, which is
// worth a warning (see warnCommaSeparatedSigningKey).
func looksLikeSigningKeyList(spec SigningKeySpec, key []byte) bool {
	if !strings.Contains(string(key), ",") {
		return false
	}
	for _, part := range strings.Split(string(key), ",") {
		if ValidateSigningKey(spec, []byte(strings.TrimSpace(part))) != nil {
			return false
		}
	}
	return true
}

// warnCommaSeparatedSigningKey logs a warning when keys is a single key that
// looks like a comma-separated list. The key is never logged.
func warnCommaSeparatedSigningKey(ctx context.Context, spec SigningKeySpec, keys [][]byte) {
	if len(keys) != 1 || !looksLikeSigningKeyList(spec, keys[0]) {
		return
	}
	plural := spec.SigningKeysConfigKey()
	logging.Warnw(logging.EnsureLogger(ctx),
		"⚠️  The "+spec.Name+" signing key contains a comma, and each comma-separated part would be a valid key "+
			"by itself. It is used as ONE key, commas included: "+spec.ConfigKey+" is always a single key. If a "+
			"list of keys was intended (to rotate the key), set "+plural+" ("+envVarForConfigKey(plural)+
			") instead and unset "+spec.ConfigKey+".",
		"configKey", spec.ConfigKey, "envVar", envVarForConfigKey(spec.ConfigKey),
		"listConfigKey", plural, "listEnvVar", envVarForConfigKey(plural))
}
