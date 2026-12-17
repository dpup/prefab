package auth_test

import (
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/dpup/prefab"
	"github.com/dpup/prefab/plugins/auth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const envListHelperVar = "PREFAB_TEST_ENV_LIST_HELPER"

// TestEnvListHelper is not a test in its own right. It is run in a child
// process by TestEnvLists so that configuration is loaded from the environment
// during package initialization, in the same order as in a real program: the
// core package reads the environment in init(), and only afterwards does the
// auth plugin register its keys.
func TestEnvListHelper(t *testing.T) {
	if os.Getenv(envListHelperVar) != "1" {
		t.Skip("helper process for TestEnvLists")
	}
	// Read before any server is built, as plugin constructors do.
	out := map[string]any{
		"auth.redirectAllowlist":       prefab.ConfigStrings("auth.redirectAllowlist"),
		"server.security.corsOrigins":  prefab.ConfigStrings("server.security.corsOrigins"),
		"server.incomingHeaders":       prefab.ConfigStrings("server.incomingHeaders"),
		"auth.signingKey":              prefab.ConfigString("auth.signingKey"),
		"auth.signingKey as list":      prefab.ConfigStrings("auth.signingKey"),
		"name":                         prefab.ConfigString("name"),
		"unregistered.list":            prefab.ConfigString("unregistered.list"),
		"unregistered.list as strings": prefab.ConfigStrings("unregistered.list"),
		"plugin constructed":           auth.Plugin() != nil,
	}
	b, err := json.Marshal(out)
	require.NoError(t, err)
	// Printed on its own line between markers so the parent can find it in the
	// test output.
	os.Stdout.WriteString("\n<<<" + string(b) + ">>>\n")
}

func TestEnvLists(t *testing.T) {
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestEnvListHelper$", "-test.v")
	cmd.Env = append(os.Environ(),
		envListHelperVar+"=1",
		"PF__AUTH__REDIRECT_ALLOWLIST=https://a.example.com,https://b.example.com",
		"PF__SERVER__SECURITY__CORS_ORIGINS= https://app.example.com , https://admin.example.com,, ",
		"PF__SERVER__INCOMING_HEADERS=x-tenant",
		// Secrets and other strings may contain commas and must never be split.
		"PF__AUTH__SIGNING_KEY=s3cret,with,commas-and-32-bytes-long!!",
		"PF__NAME=Acme, Inc.",
		"PF__UNREGISTERED__LIST=a,b",
	)
	raw, err := cmd.CombinedOutput()
	require.NoError(t, err, string(raw))

	s := string(raw)
	start, end := strings.Index(s, "<<<"), strings.LastIndex(s, ">>>")
	require.True(t, start >= 0 && end > start, "no result in helper output:\n%s", s)
	var got map[string]any
	require.NoError(t, json.Unmarshal([]byte(s[start+3:end]), &got))

	assert.Equal(t, []any{"https://a.example.com", "https://b.example.com"}, got["auth.redirectAllowlist"],
		"list key registered by a plugin after the environment was loaded")
	assert.Equal(t, []any{"https://app.example.com", "https://admin.example.com"}, got["server.security.corsOrigins"],
		"core list key: items trimmed, empty items dropped, prefab.yaml overridden")
	assert.Equal(t, []any{"x-tenant"}, got["server.incomingHeaders"], "single item")

	assert.Equal(t, "s3cret,with,commas-and-32-bytes-long!!", got["auth.signingKey"], "string keys are never split")
	assert.Empty(t, got["auth.signingKey as list"])
	assert.Equal(t, "Acme, Inc.", got["name"])
	assert.Equal(t, "a,b", got["unregistered.list"], "keys without a registered []string type are left alone")
	assert.Empty(t, got["unregistered.list as strings"])
	assert.Equal(t, true, got["plugin constructed"])
}
