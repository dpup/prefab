package upload

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dpup/prefab"
	"github.com/dpup/prefab/plugins/auth"
	"github.com/dpup/prefab/plugins/authz"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// listFiles returns every regular file under dir, relative to dir.
func listFiles(t *testing.T, dir string) []string {
	t.Helper()
	var files []string
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			rel, _ := filepath.Rel(dir, p)
			files = append(files, rel)
		}
		return nil
	})
	require.NoError(t, err)
	return files
}

// The domain and folder query parameters become path components. Neither may
// escape the upload root or introduce extra path levels.
func TestUpload_rejectsUnsafePathSegments(t *testing.T) {
	tests := []struct {
		name   string
		domain string
		folder string
	}{
		{"parent traversal in domain", "../../escaped", "y"},
		{"parent traversal in folder", "x", "../../escaped"},
		{"dot-dot domain", "..", "y"},
		{"dot-dot folder", "x", ".."},
		{"dot domain", ".", "y"},
		{"nested domain", "a/b", "y"},
		{"nested folder", "x", "a/b"},
		{"embedded traversal", "a/../b", "y"},
		{"absolute domain", "/etc", "y"},
		{"backslash traversal", `..\..\escaped`, "y"},
		{"NUL byte", "a\x00b", "y"},
		{"newline", "a\nb", "y"},
		{"escape sequence", "a\x1b[2Jb", "y"},
		{"DEL", "a\x7fb", "y"},
		{"trailing dot", "acme.", "y"},
		{"trailing space", "acme ", "y"},
		{"three dots", "...", "y"},
		{"over-long segment", strings.Repeat("b", 256), "y"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Layout: base/root is the upload root; anything else under base is
			// outside it.
			base := t.TempDir()
			root := filepath.Join(base, "one", "two", "root")
			require.NoError(t, os.MkdirAll(root, 0o755))

			plugin := Plugin(WithBackend(NewFSBackend(root)))

			req := newSaveRequest(map[string][]byte{"test.png": pngData()})
			req.URL.RawQuery = url.Values{"domain": {tt.domain}, "folder": {tt.folder}}.Encode()

			_, err := plugin.handleUpload(req)
			require.Error(t, err)
			assert.Equal(t, codes.InvalidArgument, status.Code(err))

			assert.Empty(t, listFiles(t, base), "no file may be written for a rejected upload")
		})
	}
}

func TestDownload_rejectsUnsafePathSegments(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "root")
	require.NoError(t, os.MkdirAll(filepath.Join(root, "d", "f"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(base, "secret.txt"), []byte("SECRET"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(root, "d", "f", "ok.txt"), []byte("ok"), 0o600))

	plugin := Plugin(WithBackend(NewFSBackend(root)))

	get := func(path string) *httptest.ResponseRecorder {
		rr := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/download/d/f/ok.txt", nil)
		// Set the path directly: http.ServeMux would normally clean it, but the
		// handler must not depend on that.
		req.URL.Path = path
		plugin.handleDownload(rr, req.WithContext(newTestContext()))
		return rr
	}

	// Control: a well-formed path is served.
	rr := get("/download/d/f/ok.txt")
	require.Equal(t, http.StatusOK, rr.Code)
	assert.Equal(t, "ok", rr.Body.String())

	for _, path := range []string{
		"/download/../secret.txt/",
		"/download/../../secret.txt",
		"/download/d/../ok.txt",
		"/download/d/f/..",
		"/download/./f/ok.txt",
		`/download/d/f/..\secret.txt`,
		"/download/d//ok.txt",
	} {
		t.Run(path, func(t *testing.T) {
			rr := get(path)
			assert.Equal(t, http.StatusBadRequest, rr.Code)
			assert.NotContains(t, rr.Body.String(), "SECRET")
		})
	}
}

// The backend must hold the line on its own, whatever the caller passes.
func TestFSBackend_rejectsPathsOutsideRoot(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "root")
	require.NoError(t, os.MkdirAll(root, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(base, "secret.txt"), []byte("SECRET"), 0o600))

	be := NewFSBackend(root)

	for _, path := range []string{
		"../escaped.txt",
		"a/../../escaped.txt",
		"../../escaped.txt",
		"/etc/escaped.txt",
		filepath.Join(base, "escaped.txt"),
		"",
		".",
	} {
		t.Run("save "+path, func(t *testing.T) {
			err := be.Save(path, []byte("x"))
			require.Error(t, err)
			assert.Equal(t, codes.InvalidArgument, status.Code(err))
		})
	}
	assert.Equal(t, []string{"secret.txt"}, listFiles(t, base), "nothing may be written outside the root")

	for _, path := range []string{"../secret.txt", "a/../../secret.txt", filepath.Join(base, "secret.txt")} {
		t.Run("get "+path, func(t *testing.T) {
			data, err := be.Get(path)
			require.Error(t, err)
			assert.Equal(t, codes.InvalidArgument, status.Code(err))
			assert.Empty(t, data)
		})
	}

	// Control: paths inside the root still work, including one that contains
	// ".." but stays inside.
	require.NoError(t, be.Save("d/f/file.txt", []byte("data")))
	for _, path := range []string{"d/f/file.txt", "d/x/../f/file.txt"} {
		data, err := be.Get(path)
		require.NoError(t, err, path)
		assert.Equal(t, []byte("data"), data)
	}
}

// A symbolic link inside the root that points outside it must not be followed,
// for reads or writes. A lexical path check cannot catch this.
func TestFSBackend_doesNotFollowSymlinksOutOfRoot(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "root")
	outside := filepath.Join(base, "outside")
	require.NoError(t, os.MkdirAll(filepath.Join(root, "d"), 0o755))
	require.NoError(t, os.MkdirAll(outside, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("SECRET"), 0o600))
	if err := os.Symlink(outside, filepath.Join(root, "d", "link")); err != nil {
		t.Skipf("symlinks not supported: %v", err)
	}
	require.NoError(t, os.Symlink(filepath.Join(outside, "secret.txt"), filepath.Join(root, "d", "filelink")))

	be := NewFSBackend(root)

	data, err := be.Get("d/link/secret.txt")
	require.Error(t, err)
	assert.Empty(t, data)

	data, err = be.Get("d/filelink")
	require.Error(t, err)
	assert.Empty(t, data)

	require.Error(t, be.Save("d/link/written.txt", []byte("x")))
	require.Error(t, be.Save("d/filelink", []byte("x")))

	assert.Equal(t, []string{"secret.txt"}, listFiles(t, outside), "nothing may be written through the link")
	got, err := os.ReadFile(filepath.Join(outside, "secret.txt"))
	require.NoError(t, err)
	assert.Equal(t, "SECRET", string(got), "the linked file must not be overwritten")

	// The same holds end to end through the download handler.
	plugin := Plugin(WithBackend(be))
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/download/d/link/secret.txt", nil)
	plugin.handleDownload(rr, req.WithContext(newTestContext()))
	assert.NotEqual(t, http.StatusOK, rr.Code)
	assert.NotContains(t, rr.Body.String(), "SECRET")
}

// Backend failures must not echo OS error text, which contains the absolute
// path of the storage root.
func TestHandlers_doNotLeakStorageRoot(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "root")
	require.NoError(t, os.MkdirAll(filepath.Join(root, "d"), 0o755))
	// A regular file where a directory is expected makes both operations fail
	// inside the backend with an OS error.
	require.NoError(t, os.WriteFile(filepath.Join(root, "d", "f"), []byte("not a directory"), 0o600))

	plugin := Plugin(WithBackend(NewFSBackend(root)))

	t.Run("download", func(t *testing.T) {
		rr := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/download/d/f/x.png", nil)
		plugin.handleDownload(rr, req.WithContext(newTestContext()))
		require.NotEqual(t, http.StatusOK, rr.Code)
		assert.NotContains(t, rr.Body.String(), base)
	})

	t.Run("upload", func(t *testing.T) {
		req := newSaveRequest(map[string][]byte{"test.png": pngData()})
		req.URL.RawQuery = "domain=d&folder=f"
		_, err := plugin.handleUpload(req)
		require.Error(t, err)
		assert.Equal(t, codes.Internal, status.Code(err))
		assert.NotContains(t, err.Error(), base)
	})
}

// Validation must happen before authorization. Otherwise the authorizer is
// asked about a scope and object that are not what would be written.
func TestUpload_validatesSegmentsBeforeAuthorizing(t *testing.T) {
	plugin := Plugin(WithBackend(NewMemBackend()))

	described := 0
	az := authz.Plugin()
	az.RegisterRoleDescriber(ObjectKey, authz.RoleDescriberFn(func(context.Context, auth.Identity, any, authz.Scope) ([]authz.Role, error) {
		described++
		return []authz.Role{"owner"}, nil
	}))
	az.DefinePolicy(authz.Allow, "owner", SaveAction)
	az.DefinePolicy(authz.Allow, "owner", DownloadAction)

	r := &prefab.Registry{}
	r.Register(auth.Plugin())
	r.Register(az)
	r.Register(plugin)
	require.NoError(t, r.Init(newTestContext()))

	// Control: a valid request does reach the authorizer.
	req := newSaveRequest(map[string][]byte{"test.png": pngData()})
	req.URL.RawQuery = "domain=acme&folder=docs"
	_, err := plugin.handleUpload(req)
	require.NoError(t, err)
	require.Equal(t, 1, described)

	req = newSaveRequest(map[string][]byte{"test.png": pngData()})
	req.URL.RawQuery = url.Values{"domain": {"../other-tenant"}, "folder": {"docs"}}.Encode()
	_, err = plugin.handleUpload(req)
	require.Error(t, err)
	assert.Equal(t, codes.InvalidArgument, status.Code(err))

	rr := httptest.NewRecorder()
	dl := httptest.NewRequest(http.MethodGet, "/download/acme/docs/x.png", nil)
	dl.URL.Path = "/download/../docs/x.png"
	plugin.handleDownload(rr, dl.WithContext(newTestContext()))
	assert.Equal(t, http.StatusBadRequest, rr.Code)

	assert.Equal(t, 1, described, "the authorizer must not be consulted for an invalid path")
}
