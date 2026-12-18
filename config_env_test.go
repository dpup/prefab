package prefab

import (
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/dpup/prefab/internal/config"
	"github.com/knadh/koanf/providers/env"
	"github.com/knadh/koanf/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// useEmptyConfig swaps the global Config for an empty one and forgets
// previously loaded environment values, for the duration of the test.
func useEmptyConfig(t *testing.T) {
	t.Helper()
	origConfig := Config
	envValuesMu.Lock()
	origEnv := envValues
	envValues = map[string]string{}
	envValuesMu.Unlock()
	Config = koanf.New(".")
	t.Cleanup(func() {
		Config = origConfig
		envValuesMu.Lock()
		envValues = origEnv
		envValuesMu.Unlock()
	})
}

// freshNamespaces counts the namespaces handed out by freshNamespace.
var freshNamespaces atomic.Int64

// freshNamespace returns a config namespace in which no key has been
// registered, and the prefix of the environment variables that map to it.
//
// Registered keys and deprecated aliases live in a process-wide registry that
// has no way to remove an entry. A test that checks what happens before a key
// is registered therefore needs names of its own each time it runs, or it
// passes once and fails on the second run of `go test -count=2`.
func freshNamespace() (ns, envPrefix string) {
	n := freshNamespaces.Add(1)
	return fmt.Sprintf("envlisttest%d", n), fmt.Sprintf("PF__ENVLISTTEST%d__", n)
}

func TestEnvList_CoreKeysAreSplit(t *testing.T) {
	useEmptyConfig(t)
	t.Setenv("PF__SERVER__SECURITY__CORS_ORIGINS", "https://a.example.com,https://b.example.com")
	t.Setenv("PF__SERVER__SECURITY__CORS_ALLOW_HEADERS", " x-one , x-two ,, ")
	t.Setenv("PF__SERVER__INCOMING_HEADERS", "x-tenant")
	require.NoError(t, loadEnvConfig())

	assert.Equal(t, []string{"https://a.example.com", "https://b.example.com"}, ConfigStrings("server.security.corsOrigins"))
	assert.Equal(t, []string{"x-one", "x-two"}, ConfigStrings("server.security.corsAllowHeaders"))
	assert.Equal(t, []string{"x-tenant"}, ConfigStrings("server.incomingHeaders"))
}

func TestEnvList_OtherTypesAreNeverSplit(t *testing.T) {
	useEmptyConfig(t)
	t.Setenv("PF__SERVER__CSRF_SIGNING_KEY", "a,b,c")
	t.Setenv("PF__NAME", "Acme, Inc.")
	t.Setenv("PF__SERVER__SECURITY__CORS_MAX_AGE", "1h")
	t.Setenv("PF__ENVLISTTEST__UNREGISTERED", "a,b")
	require.NoError(t, loadEnvConfig())

	assert.Equal(t, "a,b,c", ConfigString("server.csrfSigningKey"))
	assert.Empty(t, ConfigStrings("server.csrfSigningKey"))
	assert.Equal(t, "Acme, Inc.", ConfigString("name"))
	assert.Equal(t, "1h", ConfigString("server.security.corsMaxAge"))
	assert.Equal(t, "a,b", ConfigString("envlisttest.unregistered"))
	assert.Empty(t, ConfigStrings("envlisttest.unregistered"))
}

// Plugins register their keys in init(), after this package has loaded the
// environment.
func TestEnvList_KeyRegisteredAfterEnvIsLoaded(t *testing.T) {
	useEmptyConfig(t)
	ns, env := freshNamespace()
	lateList, lateString, lateMany := ns+".lateList", ns+".lateString", ns+".lateMany"
	t.Setenv(env+"LATE_LIST", "one, two")
	t.Setenv(env+"LATE_STRING", "one, two")
	t.Setenv(env+"LATE_MANY", "x,y")
	require.NoError(t, loadEnvConfig())

	// Not registered yet: still the raw string.
	assert.Equal(t, "one, two", ConfigString(lateList))
	assert.Empty(t, ConfigStrings(lateList))

	RegisterConfigKey(ConfigKeyInfo{Key: lateList, Type: "[]string"})
	RegisterConfigKey(ConfigKeyInfo{Key: lateString, Type: "string"})
	RegisterConfigKeys(ConfigKeyInfo{Key: lateMany, Type: "[]string"})

	assert.Equal(t, []string{"one", "two"}, ConfigStrings(lateList))
	assert.Equal(t, "one, two", ConfigString(lateString))
	assert.Equal(t, []string{"x", "y"}, ConfigStrings(lateMany))

	// Registering again is harmless.
	RegisterConfigKey(ConfigKeyInfo{Key: lateList, Type: "[]string"})
	assert.Equal(t, []string{"one", "two"}, ConfigStrings(lateList))

	// Defaults do not replace a value that came from the environment.
	config.RegisterConfigKey(ConfigKeyInfo{Key: lateList, Type: "[]string", Default: []string{"default"}})
	for key, val := range config.DefaultConfigs() {
		if !Config.Exists(key) {
			require.NoError(t, Config.Set(key, val))
		}
	}
	assert.Equal(t, []string{"one", "two"}, ConfigStrings(lateList))
}

func TestEnvList_EmptyValueGivesEmptyList(t *testing.T) {
	useEmptyConfig(t)
	require.NoError(t, Config.Set("server.security.corsOrigins", []string{"https://from-yaml.example.com"}))
	t.Setenv("PF__SERVER__SECURITY__CORS_ORIGINS", "")
	t.Setenv("PF__SERVER__INCOMING_HEADERS", " , ,")
	require.NoError(t, loadEnvConfig())

	assert.Empty(t, ConfigStrings("server.security.corsOrigins"))
	assert.Equal(t, []string{}, Config.Get("server.security.corsOrigins"), "an empty list, not an empty string")
	assert.Empty(t, ConfigStrings("server.incomingHeaders"))
}

// Sources loaded after the environment win, as before. Registering a key
// afterwards must not bring the environment value back.
func TestEnvList_LaterSourcesAreNotOverwritten(t *testing.T) {
	useEmptyConfig(t)
	t.Setenv("PF__ENVLISTTEST__OVERRIDDEN", "env-a,env-b")
	t.Setenv("PF__ENVLISTTEST__OVERRIDDEN_STRING", "env-a,env-b")
	require.NoError(t, loadEnvConfig())

	LoadConfigDefaults(map[string]any{
		"envlisttest.overridden":       []string{"from-app"},
		"envlisttest.overriddenString": "replaced,by-app",
	})
	RegisterConfigKey(ConfigKeyInfo{Key: "envlisttest.overridden", Type: "[]string"})
	RegisterConfigKey(ConfigKeyInfo{Key: "envlisttest.overriddenString", Type: "[]string"})

	assert.Equal(t, []string{"from-app"}, ConfigStrings("envlisttest.overridden"))
	assert.Equal(t, "replaced,by-app", ConfigString("envlisttest.overriddenString"),
		"a string from another source is not split")
}

func TestEnvList_SplitList(t *testing.T) {
	tests := map[string][]string{
		"":        {},
		" ":       {},
		",":       {},
		"a":       {"a"},
		"a,b":     {"a", "b"},
		" a , b ": {"a", "b"},
		"a,,b,":   {"a", "b"},
		"a b,c":   {"a b", "c"},
		"https://a.example.com:8443,http://localhost:3000": {"https://a.example.com:8443", "http://localhost:3000"},
	}
	for in, want := range tests {
		assert.Equal(t, want, config.SplitList(in), "%q", in)
	}
}

// An application that wants the environment to override its own config file
// reloads the environment after LoadConfigFile. LoadConfigEnv is the supported
// way to do that and keeps lists as lists.
func TestEnvList_LoadConfigEnvAfterFile(t *testing.T) {
	useEmptyConfig(t)
	t.Setenv("PF__SERVER__SECURITY__CORS_ORIGINS", "https://env-a.example.com, https://env-b.example.com")
	t.Setenv("PF__ENVLISTTEST__RELOAD", "p,q")
	t.Setenv("PF__ENVLISTTEST__RELOAD_SECRET", "s3cr,et")
	require.NoError(t, loadEnvConfig())
	RegisterConfigKey(ConfigKeyInfo{Key: "envlisttest.reload", Type: "[]string"})
	RegisterConfigKey(ConfigKeyInfo{Key: "envlisttest.reloadSecret", Type: "string"})

	path := filepath.Join(t.TempDir(), "app.yaml")
	require.NoError(t, os.WriteFile(path, []byte(`
envlisttest:
  reload: [from-file]
  reloadSecret: from-file
  fileOnly: [kept]
server:
  security:
    corsOrigins: [https://file.example.com]
`), 0o600))
	LoadConfigFile(path)

	// The file was loaded after the environment, so it wins.
	assert.Equal(t, []string{"from-file"}, ConfigStrings("envlisttest.reload"))
	assert.Equal(t, []string{"https://file.example.com"}, ConfigStrings("server.security.corsOrigins"))

	LoadConfigEnv()

	assert.Equal(t, []string{"p", "q"}, ConfigStrings("envlisttest.reload"))
	assert.Equal(t, []string{"https://env-a.example.com", "https://env-b.example.com"}, ConfigStrings("server.security.corsOrigins"))
	assert.Equal(t, "s3cr,et", ConfigString("envlisttest.reloadSecret"), "other types are still never split")
	assert.Equal(t, []string{"kept"}, ConfigStrings("envlisttest.fileOnly"), "keys without an environment variable keep the file value")

	// The environment may have changed since it was first read.
	t.Setenv("PF__ENVLISTTEST__RELOAD", "r")
	LoadConfigEnv()
	assert.Equal(t, []string{"r"}, ConfigStrings("envlisttest.reload"))
}

// The same pattern written with koanf's env provider puts the raw strings back
// into Config. Building the server (and registering a key) repairs the lists.
func TestEnvList_RawProviderReloadIsRepaired(t *testing.T) {
	useEmptyConfig(t)
	t.Setenv("PF__SERVER__SECURITY__CORS_ORIGINS", "https://env-a.example.com,https://env-b.example.com")
	t.Setenv("PF__ENVLISTTEST__RAW_RELOAD", "p,q")
	t.Setenv("PF__SERVER__CSRF_SIGNING_KEY", "7f3a9c1e5b2d,4068a1c3e5f7,092b4d6f8a0c,2e4f6b8d0a1c")
	require.NoError(t, loadEnvConfig())
	RegisterConfigKey(ConfigKeyInfo{Key: "envlisttest.rawReload", Type: "[]string"})

	LoadConfigDefaults(map[string]any{
		"envlisttest.rawReload":       []string{"from-app"},
		"server.security.corsOrigins": []string{"https://app.example.com"},
	})
	require.NoError(t, Config.Load(env.Provider("PF__", ".", config.TransformEnv), nil))

	// This is the reported problem: the lists read as empty.
	require.Empty(t, ConfigStrings("envlisttest.rawReload"))
	require.Empty(t, ConfigStrings("server.security.corsOrigins"))

	New()

	assert.Equal(t, []string{"p", "q"}, ConfigStrings("envlisttest.rawReload"))
	assert.Equal(t, []string{"https://env-a.example.com", "https://env-b.example.com"}, ConfigStrings("server.security.corsOrigins"))
	assert.Equal(t, "7f3a9c1e5b2d,4068a1c3e5f7,092b4d6f8a0c,2e4f6b8d0a1c", ConfigString("server.csrfSigningKey"))

	// Registering any key has the same effect, for code that reads config
	// before the server is built.
	require.NoError(t, Config.Load(env.Provider("PF__", ".", config.TransformEnv), nil))
	require.Empty(t, ConfigStrings("envlisttest.rawReload"))
	RegisterConfigKey(ConfigKeyInfo{Key: "envlisttest.unrelated", Type: "string"})
	assert.Equal(t, []string{"p", "q"}, ConfigStrings("envlisttest.rawReload"))
}

func TestEnvList_TypeIsMatchedCaseInsensitively(t *testing.T) {
	useEmptyConfig(t)
	t.Setenv("PF__ENVLISTTEST__CASE_A", "p,q")
	t.Setenv("PF__ENVLISTTEST__CASE_B", "p,q")
	t.Setenv("PF__ENVLISTTEST__CASE_C", "p,q")
	t.Setenv("PF__ENVLISTTEST__CASE_D", "p,q")
	require.NoError(t, loadEnvConfig())

	RegisterConfigKey(ConfigKeyInfo{Key: "envlisttest.caseA", Type: "[]String"})
	RegisterConfigKey(ConfigKeyInfo{Key: "envlisttest.caseB", Type: " []STRING "})
	RegisterConfigKey(ConfigKeyInfo{Key: "envlisttest.caseC", Type: "String"})
	RegisterConfigKey(ConfigKeyInfo{Key: "envlisttest.caseD", Type: "[]int"})

	assert.Equal(t, []string{"p", "q"}, ConfigStrings("envlisttest.caseA"))
	assert.Equal(t, []string{"p", "q"}, ConfigStrings("envlisttest.caseB"))
	assert.Equal(t, "p,q", Config.Get("envlisttest.caseC"))
	assert.Equal(t, "p,q", Config.Get("envlisttest.caseD"), "only lists of strings are split")
}

func TestEnvList_DeprecatedAliasOfListKey(t *testing.T) {
	useEmptyConfig(t)
	ns, env := freshNamespace()
	key := func(name string) string { return ns + "." + name }
	t.Setenv(env+"OLD_BEFORE", "p,q")
	t.Setenv(env+"OLD_AFTER", "r,s")
	t.Setenv(env+"OLD_STRING", "t,u")
	t.Setenv(env+"OLD_CHAIN", "v,w")
	t.Setenv(env+"LOOP_A", "x,y")
	require.NoError(t, loadEnvConfig())

	// Alias registered after its replacement.
	RegisterConfigKey(ConfigKeyInfo{Key: key("newAfter"), Type: "[]string"})
	RegisterDeprecatedKey(key("oldAfter"), key("newAfter"))
	assert.Equal(t, []string{"r", "s"}, ConfigStrings(key("oldAfter")))

	// Alias registered before its replacement.
	RegisterDeprecatedKey(key("oldBefore"), key("newBefore"))
	assert.Equal(t, "p,q", Config.Get(key("oldBefore")), "the replacement's type is not known yet")
	RegisterConfigKeys(ConfigKeyInfo{Key: key("newBefore"), Type: "[]string"})
	assert.Equal(t, []string{"p", "q"}, ConfigStrings(key("oldBefore")))

	// Alias of an alias.
	RegisterDeprecatedKey(key("oldChain"), key("oldAfter"))
	assert.Equal(t, []string{"v", "w"}, ConfigStrings(key("oldChain")))

	// Alias of a key that is not a list.
	RegisterConfigKey(ConfigKeyInfo{Key: key("newString"), Type: "string"})
	RegisterDeprecatedKey(key("oldString"), key("newString"))
	assert.Equal(t, "t,u", Config.Get(key("oldString")))

	// Aliases that point at each other do not hang and are not split.
	RegisterDeprecatedKey(key("loopA"), key("loopB"))
	RegisterDeprecatedKey(key("loopB"), key("loopA"))
	assert.Equal(t, "x,y", Config.Get(key("loopA")))
}

// A later source that sets a list key to a string identical to the environment
// value cannot be told apart from the environment value. It is split; both
// sources agree on the text, so the result is the list either of them meant.
// This test documents that behaviour.
func TestEnvList_IdenticalStringFromLaterSourceIsSplit(t *testing.T) {
	useEmptyConfig(t)
	t.Setenv("PF__ENVLISTTEST__SAME", "a,b")
	t.Setenv("PF__ENVLISTTEST__DIFFERENT", "a,b")
	require.NoError(t, loadEnvConfig())

	LoadConfigDefaults(map[string]any{
		"envlisttest.same":      "a,b",
		"envlisttest.different": "a, b",
	})
	RegisterConfigKey(ConfigKeyInfo{Key: "envlisttest.same", Type: "[]string"})
	RegisterConfigKey(ConfigKeyInfo{Key: "envlisttest.different", Type: "[]string"})

	assert.Equal(t, []string{"a", "b"}, Config.Get("envlisttest.same"))
	assert.Equal(t, "a, b", Config.Get("envlisttest.different"), "any other string from a later source is left alone")
}
