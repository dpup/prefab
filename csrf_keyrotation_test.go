package prefab

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/dpup/prefab/internal/config"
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

// csrfToken070 builds a CSRF token exactly as v0.7.0's generateCSRFToken did:
// "<hex HMAC-SHA256(key, data)>_<hex data>" over 32 random bytes.
func csrfToken070(t *testing.T, key []byte) string {
	t.Helper()
	data := make([]byte, 32)
	_, err := rand.Read(data)
	require.NoError(t, err)
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return hex.EncodeToString(mac.Sum(nil)) + "_" + hex.EncodeToString(data)
}

// verifyCSRFToken070 checks a token exactly as v0.7.0's verifyCSRFToken did.
func verifyCSRFToken070(token string, key []byte) bool {
	parts := strings.SplitN(token, "_", 2)
	if len(key) == 0 || len(parts) != 2 {
		return false
	}
	actual, err := hex.DecodeString(parts[0])
	if err != nil {
		return false
	}
	data, err := hex.DecodeString(parts[1])
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return hmac.Equal(actual, mac.Sum(nil))
}

func noCSRFKeyConfig(t *testing.T) {
	t.Helper()
	noSigningKeyConfig(t)
	setConfigForTest(t, "server.csrfSigningKeys", nil)
}

// The token format did not change: old and new instances accept each
// other's tokens when they share a key.
func TestCSRFToken_wireFormatIsUnchanged(t *testing.T) {
	key := []byte(randomHexKey(t))

	token := GenerateCSRFToken(key)
	assert.Regexp(t, `^[0-9a-f]{64}_[0-9a-f]{64}$`, token)
	assert.True(t, verifyCSRFToken070(token, key), "v0.7.0 accepts a token from the new code")

	legacy := csrfToken070(t, key)
	require.NoError(t, VerifyCSRFToken(legacy, key))
	require.NoError(t, VerifyCSRFTokenWithKeys(legacy, [][]byte{key}))
	require.NoError(t, VerifyCSRFTokenWithKeys(legacy, [][]byte{[]byte(randomHexKey(t)), key}))
}

func TestVerifyCSRFTokenWithKeys(t *testing.T) {
	oldKey, newKey, other := []byte(randomHexKey(t)), []byte(randomHexKey(t)), []byte(randomHexKey(t))
	oldToken, newToken := GenerateCSRFToken(oldKey), GenerateCSRFToken(newKey)

	// The rotation: old, old+new, new+old, new.
	require.NoError(t, VerifyCSRFTokenWithKeys(oldToken, [][]byte{oldKey}))
	require.NoError(t, VerifyCSRFTokenWithKeys(oldToken, [][]byte{oldKey, newKey}))
	require.NoError(t, VerifyCSRFTokenWithKeys(oldToken, [][]byte{newKey, oldKey}))
	require.NoError(t, VerifyCSRFTokenWithKeys(newToken, [][]byte{oldKey, newKey}))
	require.NoError(t, VerifyCSRFTokenWithKeys(newToken, [][]byte{newKey, oldKey}))
	require.NoError(t, VerifyCSRFTokenWithKeys(newToken, [][]byte{newKey}))

	err := VerifyCSRFTokenWithKeys(oldToken, [][]byte{newKey})
	require.Error(t, err, "the old key has been removed")
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
	assert.Contains(t, err.Error(), "signature mismatch")
	require.Error(t, VerifyCSRFTokenWithKeys(GenerateCSRFToken(other), [][]byte{newKey, oldKey}))

	t.Run("no usable key", func(t *testing.T) {
		for _, keys := range [][][]byte{nil, {}, {nil}, {{}}, {nil, {}}} {
			for _, token := range []string{oldToken, GenerateCSRFToken(nil), GenerateCSRFToken([]byte{})} {
				err := VerifyCSRFTokenWithKeys(token, keys)
				require.Error(t, err)
				assert.Contains(t, err.Error(), "signed tokens are disabled")
			}
		}
	})

	t.Run("an empty key in the list verifies nothing", func(t *testing.T) {
		forged := GenerateCSRFToken(nil) // anyone can make this
		for _, keys := range [][][]byte{{oldKey, nil}, {nil, oldKey}, {oldKey, {}, newKey}} {
			require.Error(t, VerifyCSRFTokenWithKeys(forged, keys))
			require.NoError(t, VerifyCSRFTokenWithKeys(oldToken, keys), "the real key in the list still does")
		}
	})

	t.Run("malformed tokens", func(t *testing.T) {
		mac, data, _ := strings.Cut(oldToken, "_")
		for _, token := range []string{
			"", "_", "abc", "abc_def", mac, mac + "_", "_" + data, data + "_" + mac,
			mac[:62] + "_" + data, mac + "00_" + data, mac + "_" + data + "00",
			strings.ToUpper(mac[:2]) + mac[2:] + "x_" + data,
			mac + "_" + data + "_" + data,
			strings.Repeat("a", 1<<20) + "_" + data,
			mac + "_" + strings.Repeat("a", 1<<20),
			// The MAC under one key with the data of a token from another.
			strings.SplitN(newToken, "_", 2)[0] + "_" + data,
		} {
			require.Error(t, VerifyCSRFTokenWithKeys(token, [][]byte{newKey, oldKey}), "%.80q", token)
		}
	})
}

func csrfRequestCtx(t *testing.T, cookieToken string) (context.Context, *mockServerTransportStream) {
	t.Helper()
	transport := &mockServerTransportStream{}
	ctx := grpc.NewContextWithServerTransportStream(t.Context(), transport)
	if cookieToken != "" {
		cookie := &http.Cookie{Name: csrfCookie, Value: cookieToken}
		ctx = metadata.NewIncomingContext(ctx, metadata.New(map[string]string{"grpcgateway-cookie": cookie.String()}))
	}
	return ctx, transport
}

func TestSendCSRFTokenWithKeys(t *testing.T) {
	oldKey, newKey := []byte(randomHexKey(t)), []byte(randomHexKey(t))

	t.Run("a new token is signed with the first key", func(t *testing.T) {
		ctx, transport := csrfRequestCtx(t, "")
		token := SendCSRFTokenWithKeys(ctx, [][]byte{newKey, oldKey})
		require.NotEmpty(t, token)
		require.NoError(t, VerifyCSRFToken(token, newKey))
		require.Error(t, VerifyCSRFToken(token, oldKey))
		cookies := transport.md.Get("grpc-metadata-set-cookie")
		require.Len(t, cookies, 1)
		assert.True(t, strings.HasPrefix(cookies[0], "pf-ct="+token+";"))
	})

	t.Run("the browser's token is kept while any key verifies it", func(t *testing.T) {
		existing := GenerateCSRFToken(oldKey)
		for _, keys := range [][][]byte{{oldKey}, {oldKey, newKey}, {newKey, oldKey}} {
			ctx, transport := csrfRequestCtx(t, existing)
			assert.Equal(t, existing, SendCSRFTokenWithKeys(ctx, keys))
			assert.True(t, strings.HasPrefix(transport.md.Get("grpc-metadata-set-cookie")[0], "pf-ct="+existing+";"))
		}
		ctx, _ := csrfRequestCtx(t, existing)
		assert.Equal(t, existing, SendCSRFToken(ctx, oldKey), "single-key form")
	})

	t.Run("a token that no longer verifies is replaced", func(t *testing.T) {
		for name, stale := range map[string]string{
			"signed with a removed key": GenerateCSRFToken(oldKey),
			"signed with an empty key":  GenerateCSRFToken(nil),
			"planted by another site":   "not-a-token",
		} {
			ctx, transport := csrfRequestCtx(t, stale)
			token := SendCSRFTokenWithKeys(ctx, [][]byte{newKey})
			assert.NotEqual(t, stale, token, name)
			require.NoError(t, VerifyCSRFToken(token, newKey), name)
			assert.True(t, strings.HasPrefix(transport.md.Get("grpc-metadata-set-cookie")[0], "pf-ct="+token+";"), name)

			ctx, _ = csrfRequestCtx(t, stale)
			token = SendCSRFToken(ctx, newKey)
			require.NoError(t, VerifyCSRFToken(token, newKey), name)
		}
	})

	// An application that calls SendCSRFToken(ctx, key) with the one key it
	// has always passed, on a server whose key is being rotated. v0.7.0 sent
	// any cookie back unchanged; a token the server accepts must still be.
	t.Run("a caller with one key keeps a token the server accepts", func(t *testing.T) {
		onServer := func(ctx context.Context, keys ...[]byte) context.Context {
			return context.WithValue(ctx, ctxKey{}, &Server{csrfSigningKeys: keys})
		}
		for name, tt := range map[string]struct {
			server    [][]byte
			cookieKey []byte
			callerKey []byte
		}{
			"step 2, token from the new key, caller holds the old": {[][]byte{newKey, oldKey}, newKey, oldKey},
			"step 1, token from the old key, caller holds the new": {[][]byte{oldKey, newKey}, oldKey, newKey},
			"step 2, token from the old key, caller holds the new": {[][]byte{newKey, oldKey}, oldKey, newKey},
		} {
			existing := GenerateCSRFToken(tt.cookieKey)
			ctx, transport := csrfRequestCtx(t, existing)
			assert.Equal(t, existing, SendCSRFToken(onServer(ctx, tt.server...), tt.callerKey), name)
			assert.True(t, strings.HasPrefix(transport.md.Get("grpc-metadata-set-cookie")[0], "pf-ct="+existing+";"), name)

			ctx, _ = csrfRequestCtx(t, existing)
			assert.Equal(t, existing, SendCSRFTokenWithKeys(onServer(ctx, tt.server...), [][]byte{tt.callerKey}), name)
		}

		// A token neither the caller nor the server accepts is replaced, and
		// an empty server key verifies nothing.
		stale := GenerateCSRFToken([]byte(randomHexKey(t)))
		ctx, _ := csrfRequestCtx(t, stale)
		assert.NotEqual(t, stale, SendCSRFToken(onServer(ctx, newKey, oldKey), oldKey))
		forged := GenerateCSRFToken(nil)
		ctx, _ = csrfRequestCtx(t, forged)
		assert.NotEqual(t, forged, SendCSRFToken(onServer(ctx, nil, []byte{}), oldKey))
	})

	// Requests that alternate between instances on step 1 and step 2 of a
	// rotation (a rolling deploy) leave the browser's token alone.
	t.Run("no ping-pong between instances at step 1 and step 2", func(t *testing.T) {
		step1, step2 := [][]byte{oldKey, newKey}, [][]byte{newKey, oldKey}
		for _, first := range [][][]byte{step1, step2} {
			ctx, _ := csrfRequestCtx(t, "")
			token := SendCSRFTokenWithKeys(ctx, first)
			for i := range 6 {
				keys := step1
				if i%2 == 0 {
					keys = step2
				}
				ctx, _ := csrfRequestCtx(t, token)
				require.Equal(t, token, SendCSRFTokenWithKeys(ctx, keys), "request %d", i)
			}
		}
	})

	t.Run("nothing is issued without a first key", func(t *testing.T) {
		// A context that did not go through the gRPC stack makes sending a
		// cookie panic, so this also proves that none was sent.
		for _, keys := range [][][]byte{nil, {}, {nil}, {{}, oldKey}} {
			assert.Empty(t, SendCSRFTokenWithKeys(t.Context(), keys))
		}
	})
}

// The whole path a form post takes: token from the meta service, cookie and
// parameter on a POST through the interceptor, across a rotation.
func TestCSRFKeyRotation_endToEnd(t *testing.T) {
	noCSRFKeyConfig(t)
	oldKey, newKey := randomHexKey(t), randomHexKey(t)

	type instance struct {
		meta        *meta
		interceptor grpc.UnaryServerInterceptor
	}
	build := func(opts ...ServerOption) instance {
		b := newBuilder(opts...)
		return instance{
			meta:        &meta{csrfSigningKeys: b.csrfSigningKeys},
			interceptor: csrfInterceptor(b.csrfSigningKeys...),
		}
	}
	// What the browser holds: the token from /api/meta/config.
	fetch := func(in instance, cookieToken string) string {
		ctx, _ := csrfRequestCtx(t, cookieToken)
		resp, err := in.meta.ClientConfig(ctx, &ClientConfigRequest{})
		require.NoError(t, err)
		require.NotEmpty(t, resp.CsrfToken)
		return resp.CsrfToken
	}
	info := &grpc.UnaryServerInfo{FullMethod: "/grpc.reflection.v1.ServerReflection/ServerReflectionInfo"}
	post := func(in instance, token string) error {
		ctx := createContextWithCSRF(t, "", token, token)
		md, _ := metadata.FromIncomingContext(ctx)
		md.Set(serverutil.MetadataHTTPPrefix+"method", "POST")
		ctx = logging.With(metadata.NewIncomingContext(ctx, md), logging.NewDevLogger())
		_, err := in.interceptor(ctx, nil, info, func(context.Context, any) (any, error) { return "ok", nil })
		return err
	}

	before := build(WithCSRFSigningKey(oldKey)) // configured as in v0.7.0
	step1 := build(WithCSRFSigningKeys(oldKey, newKey))
	step2 := build(WithCSRFSigningKeys(newKey, oldKey))
	step3 := build(WithCSRFSigningKeys(newKey))

	token := fetch(before, "")
	legacy := csrfToken070(t, []byte(oldKey))
	for _, in := range []instance{before, step1, step2} {
		require.NoError(t, post(in, token))
		require.NoError(t, post(in, legacy))
		assert.Equal(t, token, fetch(in, token), "the browser keeps its token through the rotation")
	}
	// A browser that first arrives during step 2 gets a token from the new
	// key, which instances still on step 1 already accept.
	fresh := fetch(step2, "")
	for _, in := range []instance{step1, step2, step3} {
		require.NoError(t, post(in, fresh))
	}
	require.Error(t, post(before, fresh), "an instance that skipped step 1")

	// Step 3: the old key is removed. Its tokens fail closed, and the
	// browser is handed a working one the next time it asks.
	for _, stale := range []string{token, legacy} {
		err := post(step3, stale)
		require.Error(t, err)
		assert.Equal(t, codes.FailedPrecondition, status.Code(err))
	}
	replaced := fetch(step3, token)
	assert.NotEqual(t, token, replaced)
	require.NoError(t, post(step3, replaced))
}

// The same rotation against real servers built by New: HTTP requests through
// the gateway for /api/meta/config and a unary method, and gRPC streams
// through the server's own interceptor chain. Each of the three places the
// builder hands the keys to (the meta service, the unary interceptor and the
// stream interceptor) must get all of them, not only the key that signs.
func TestCSRFKeyRotation_realServer(t *testing.T) {
	noCSRFKeyConfig(t)
	oldKey, newKey, otherKey := randomHexKey(t), randomHexKey(t), randomHexKey(t)

	type config struct {
		name string
		opt  ServerOption
	}
	before := config{"[old], as in v0.7.0", WithCSRFSigningKey(oldKey)}
	step1 := config{"[old, new]", WithCSRFSigningKeys(oldKey, newKey)}
	step2 := config{"[new, old]", WithCSRFSigningKeys(newKey, oldKey)}
	step3 := config{"[new]", WithCSRFSigningKeys(newKey)}

	oldToken := csrfToken070(t, []byte(oldKey))
	newToken := GenerateCSRFToken([]byte(newKey))
	foreign := GenerateCSRFToken([]byte(otherKey))
	accepted := map[string][]string{
		before.name: {oldToken},
		step1.name:  {oldToken, newToken},
		step2.name:  {oldToken, newToken},
		step3.name:  {newToken},
	}
	refused := map[string][]string{
		before.name: {newToken, foreign},
		step1.name:  {foreign},
		step2.name:  {foreign},
		step3.name:  {oldToken, foreign},
	}

	for _, cfg := range []config{before, step1, step2, step3} {
		t.Run(cfg.name, func(t *testing.T) {
			// --- HTTP: the meta service and the unary interceptor.
			var mu sync.Mutex
			var inRequest [][]byte
			e := startGWTestServer(t, cfg.opt, WithRequestConfig(func(ctx context.Context) context.Context {
				mu.Lock()
				defer mu.Unlock()
				inRequest = CSRFSigningKeysFromContext(ctx)
				return ctx
			}))
			// What the README tells handlers to pass to SendCSRFTokenWithKeys.
			mu.Lock()
			assert.Equal(t, e.server.csrfSigningKeys, inRequest, "request contexts carry the server's CSRF keys")
			mu.Unlock()
			cookie := func(token string) map[string][]string { return h("Cookie", csrfCookie+"="+token) }
			post := func(token string) int {
				return e.do(http.MethodPost, "/api/gwtest/auto?csrf-token="+token, cookie(token)).status
			}
			metaToken := func(cookieToken string) string {
				t.Helper()
				var headers map[string][]string
				if cookieToken != "" {
					headers = cookie(cookieToken)
				}
				req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, e.base+"/api/meta/config", nil)
				require.NoError(t, err)
				for k, v := range headers {
					req.Header[k] = v
				}
				resp, err := http.DefaultClient.Do(req)
				require.NoError(t, err)
				defer resp.Body.Close()
				require.Equal(t, http.StatusOK, resp.StatusCode)
				var body struct {
					CsrfToken string `json:"csrfToken"`
				}
				require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
				require.NotEmpty(t, body.CsrfToken)
				// The cookie that is set is the token that is returned.
				var set string
				for _, c := range resp.Cookies() {
					if c.Name == csrfCookie {
						set = c.Value
					}
				}
				require.Equal(t, body.CsrfToken, set)
				return body.CsrfToken
			}

			require.Equal(t, http.StatusBadRequest, e.do(http.MethodPost, "/api/gwtest/auto", nil).status, "control: no token")
			for _, token := range accepted[cfg.name] {
				assert.Equal(t, http.StatusOK, post(token), "unary POST with an accepted token")
				assert.Equal(t, token, metaToken(token), "/api/meta/config keeps a token the server accepts")
			}
			for _, token := range refused[cfg.name] {
				assert.Equal(t, http.StatusBadRequest, post(token), "unary POST with a refused token")
				replaced := metaToken(token)
				assert.NotEqual(t, token, replaced, "/api/meta/config replaces a token the server refuses")
				assert.Equal(t, http.StatusOK, post(replaced))
			}
			// A new token is signed with the first key.
			fresh := metaToken("")
			signer := oldKey
			if cfg.name == step2.name || cfg.name == step3.name {
				signer = newKey
			}
			require.NoError(t, VerifyCSRFToken(fresh, []byte(signer)))

			// --- gRPC streams, through the chain the builder assembled.
			opts := []ServerOption{cfg.opt, WithRequestConfig(func(ctx context.Context) context.Context {
				return logging.With(ctx, logging.NewDevLogger()) // serveGRPC bypasses Start
			})}
			for _, desc := range streamServiceDescs() {
				opts = append(opts, WithGRPCService(desc, struct{}{}))
			}
			conn := serveGRPC(t, New(opts...))
			stream := func(token string) codes.Code {
				ctx := metadata.AppendToOutgoingContext(t.Context(),
					serverutil.MetadataHTTPPrefix+"method", "POST",
					csrfParam, token,
					"grpcgateway-cookie", csrfCookie+"="+token)
				_, err := echoOnce(ctx, conn, "/"+describedService+"/Echo", "hi")
				return status.Code(err)
			}
			for _, token := range accepted[cfg.name] {
				assert.Equal(t, codes.OK, stream(token), "stream with an accepted token")
			}
			for _, token := range refused[cfg.name] {
				assert.Equal(t, codes.FailedPrecondition, stream(token), "stream with a refused token")
			}
		})
	}
}

func TestNewBuilder_csrfSigningKeyLists(t *testing.T) {
	a, b := randomHexKey(t), randomHexKey(t)

	t.Run("option", func(t *testing.T) {
		noCSRFKeyConfig(t)
		assert.Equal(t, keyList(a, b), newBuilder(WithCSRFSigningKeys(a, b)).csrfSigningKeys)
		assert.Equal(t, keyList(a), newBuilder(WithCSRFSigningKeys(a)).csrfSigningKeys)
		assert.Equal(t, keyList(a), newBuilder(WithCSRFSigningKey(a)).csrfSigningKeys)
		// The last option wins, whichever form it has.
		assert.Equal(t, keyList(b), newBuilder(WithCSRFSigningKeys(a, b), WithCSRFSigningKey(b)).csrfSigningKeys)
		assert.Equal(t, keyList(b, a), newBuilder(WithCSRFSigningKey(a), WithCSRFSigningKeys(b, a)).csrfSigningKeys)
	})

	t.Run("config: a single string, with or without a comma, is one key", func(t *testing.T) {
		noCSRFKeyConfig(t)
		setConfigForTest(t, "server.csrfSigningKey", a)
		assert.Equal(t, keyList(a), newBuilder().csrfSigningKeys)
		setConfigForTest(t, "server.csrfSigningKey", a+","+b)
		assert.Equal(t, keyList(a+","+b), newBuilder().csrfSigningKeys)
	})

	t.Run("config: a list in a file", func(t *testing.T) {
		useEmptyConfig(t)
		path := filepath.Join(t.TempDir(), "app.yaml")
		require.NoError(t, os.WriteFile(path, []byte("server:\n  csrfSigningKeys:\n    - "+a+"\n    - "+b+"\n"), 0o600))
		LoadConfigFile(path)
		assert.Equal(t, keyList(a, b), newBuilder().csrfSigningKeys)
	})

	// v0.7.0 starts with such a value, as the single key "[<a> <b>]".
	t.Run("config: a list under the single key is refused", func(t *testing.T) {
		for _, ephemeral := range []bool{false, true} {
			useEmptyConfig(t)
			path := filepath.Join(t.TempDir(), "app.yaml")
			require.NoError(t, os.WriteFile(path, []byte("server:\n  csrfSigningKey:\n    - "+a+"\n    - "+b+"\n"), 0o600))
			LoadConfigFile(path)
			setConfigForTest(t, ephemeralSigningKeysConfigKey, ephemeral)
			setConfigForTest(t, "address", "http://localhost:8000")
			msg := panicMessage(t, func() { newBuilder() })
			assert.Contains(t, msg, "server.csrfSigningKey must be a single string")
			assert.Contains(t, msg, "use server.csrfSigningKeys (environment variable PF__SERVER__CSRF_SIGNING_KEYS)")
			assert.NotContains(t, msg, a)
		}
	})

	t.Run("a single key that looks like a list: one key, and a warning", func(t *testing.T) {
		noCSRFKeyConfig(t)
		rec := logtest.New()
		New(WithLogger(rec.Logger()), WithCSRFSigningKey(a+","+b))
		var found []string
		for _, w := range rec.Level("warn") {
			if strings.Contains(w, "contains a comma") {
				found = append(found, w)
			}
		}
		require.Len(t, found, 1, rec.String())
		assert.Contains(t, found[0], "PF__SERVER__CSRF_SIGNING_KEYS")
		assert.NotContains(t, rec.String(), a)

		rec = logtest.New()
		New(WithLogger(rec.Logger()), WithCSRFSigningKeys(a, b))
		assert.NotContains(t, rec.String(), "contains a comma")
	})

	t.Run("config: server.csrfSigningKeys from the environment", func(t *testing.T) {
		useEmptyConfig(t)
		t.Setenv("PF__SERVER__CSRF_SIGNING_KEYS", b+","+a)
		require.NoError(t, loadEnvConfig())
		assert.Equal(t, keyList(b, a), newBuilder().csrfSigningKeys)
	})

	t.Run("environment: PF__SERVER__CSRF_SIGNING_KEY with a comma stays one key", func(t *testing.T) {
		useEmptyConfig(t)
		t.Setenv("PF__SERVER__CSRF_SIGNING_KEY", a+","+b)
		require.NoError(t, loadEnvConfig())
		assert.Equal(t, keyList(a+","+b), newBuilder().csrfSigningKeys)
	})

	t.Run("environment: an empty item is refused", func(t *testing.T) {
		for _, value := range []string{"," + a, a + ",", a + ",," + b, ""} {
			useEmptyConfig(t)
			t.Setenv("PF__SERVER__CSRF_SIGNING_KEYS", value)
			require.NoError(t, loadEnvConfig())
			msg := panicMessage(t, func() { newBuilder() })
			assert.Contains(t, msg, "CSRF signing key list", value)
			assert.NotContains(t, msg, a, value)
		}
	})

	t.Run("config: both keys set", func(t *testing.T) {
		noCSRFKeyConfig(t)
		setConfigForTest(t, "server.csrfSigningKey", a)
		setConfigForTest(t, "server.csrfSigningKeys", []string{b, a})
		msg := panicMessage(t, func() { newBuilder() })
		assert.Contains(t, msg, "both server.csrfSigningKey (PF__SERVER__CSRF_SIGNING_KEY) and server.csrfSigningKeys (PF__SERVER__CSRF_SIGNING_KEYS) are set")
		// An option replaces the configuration, mistakes included.
		assert.Equal(t, keyList(b), newBuilder(WithCSRFSigningKey(b)).csrfSigningKeys)
		assert.Equal(t, keyList(b, a), newBuilder(WithCSRFSigningKeys(b, a)).csrfSigningKeys)
	})

	t.Run("bad lists panic, with or without ephemeral keys", func(t *testing.T) {
		var tooMany []string
		for range MaxSigningKeys + 1 {
			tooMany = append(tooMany, randomHexKey(t))
		}
		for name, tt := range map[string]struct {
			keys []string
			want string
		}{
			"empty list":  {nil, "the CSRF signing key list is empty"},
			"empty entry": {[]string{a, ""}, "key 2 of 2 in the CSRF signing key list is blank"},
			"short entry": {[]string{"helloworld", a}, "key 1 of 2 in the CSRF signing key list is 10 bytes"},
			"sample":      {[]string{a, "dev-only-csrf-key-replace-with-32-random-bytes"}, "key 2 of 2"},
			"duplicate":   {[]string{a, a}, "keys 1 and 2 in the CSRF signing key list are the same key"},
			"too many":    {tooMany, "at most 8 are allowed"},
		} {
			for _, ephemeral := range []bool{false, true} {
				noCSRFKeyConfig(t)
				setConfigForTest(t, ephemeralSigningKeysConfigKey, ephemeral)
				msg := panicMessage(t, func() { New(WithCSRFSigningKeys(tt.keys...)) })
				assert.Contains(t, msg, tt.want, name)
				assert.NotContains(t, msg, a, name)

				items := make([]any, len(tt.keys))
				for i, k := range tt.keys {
					items[i] = k
				}
				setConfigForTest(t, "server.csrfSigningKeys", items)
				msg = panicMessage(t, func() { New() })
				assert.Contains(t, msg, tt.want, name)
			}
		}
	})

	t.Run("no key: signed tokens stay off; ephemeral: one key", func(t *testing.T) {
		noCSRFKeyConfig(t)
		assert.Empty(t, newBuilder().csrfSigningKeys)
		keys := newBuilder(WithEphemeralSigningKeys()).csrfSigningKeys
		require.Len(t, keys, 1)
		assert.Len(t, keys[0], MinSigningKeyBytes)
	})
}

type csrfKeysProbe struct {
	first []byte
	all   [][]byte
}

func (p *csrfKeysProbe) Name() string { return "csrf-keys-probe" }
func (p *csrfKeysProbe) Init(ctx context.Context, _ *Registry) error {
	p.first = CSRFSigningKeyFromContext(ctx)
	p.all = CSRFSigningKeysFromContext(ctx)
	return nil
}

func TestCSRFSigningKeysFromContext(t *testing.T) {
	noCSRFKeyConfig(t)
	assert.Nil(t, CSRFSigningKeysFromContext(context.Background()), "no server in the context")
	a, b := randomHexKey(t), randomHexKey(t)

	probe := &csrfKeysProbe{}
	s := New(WithCSRFSigningKeys(a, b), WithPlugin(probe))
	require.NoError(t, s.plugins.Init(context.WithValue(s.baseContext, ctxKey{}, s)))
	assert.Equal(t, []byte(a), probe.first, "the key that signs")
	assert.Equal(t, keyList(a, b), probe.all)

	// The caller gets copies.
	probe.all[0][0] ^= 0xff
	probe.all[1] = nil
	probe.first[1] ^= 0xff
	assert.Equal(t, keyList(a, b), s.csrfSigningKeys)

	// No key: nil from both.
	probe = &csrfKeysProbe{}
	s = New(WithPlugin(probe))
	require.NoError(t, s.plugins.Init(context.WithValue(s.baseContext, ctxKey{}, s)))
	assert.Nil(t, probe.first)
	assert.Nil(t, probe.all)
}

func TestCSRFSigningKeys_areRegisteredSecret(t *testing.T) {
	assert.Contains(t, config.SecretKeys(), "server.csrfSigningKey")
	assert.Contains(t, config.SecretKeys(), "server.csrfSigningKeys")
}
