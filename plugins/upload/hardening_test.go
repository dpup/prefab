package upload

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"

	"github.com/dpup/prefab"
	"github.com/dpup/prefab/errors"
	"github.com/dpup/prefab/plugins/auth"
	"github.com/dpup/prefab/plugins/authz"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

// failNthBackend fails the nth Save and records the paths saved before it.
type failNthBackend struct {
	Backend
	n, calls int
	saved    []string
}

func (b *failNthBackend) Save(path string, data []byte) error {
	b.calls++
	if b.calls == b.n {
		return errors.New("disk full at /var/secret/uploads")
	}
	b.saved = append(b.saved, path)
	return b.Backend.Save(path, data)
}

// A backend failure part-way through a request leaves the files saved before
// it in place. This is deliberate and documented: storage is content
// addressed, so a file at one of those paths may have been put there by an
// earlier request, and removing it on failure could delete somebody else's
// upload. The test pins the behaviour so that it cannot change unnoticed.
func TestUpload_backendFailureLeavesEarlierFilesStored(t *testing.T) {
	mem := NewMemBackend()
	// A file stored by an earlier, successful request, identical to the first
	// file of the failing one.
	earlier := Plugin(WithBackend(mem))
	resp, err := earlier.handleUpload(newPartsRequest(filePart("f", "0.png", uniquePNG(0))))
	require.NoError(t, err)
	earlierPath := resp.(*UploadResponse).Files[0].UploadPath

	be := &failNthBackend{Backend: mem, n: 3}
	p := Plugin(WithBackend(be))
	var parts []part
	for i := range 5 {
		parts = append(parts, filePart("f", fmt.Sprintf("%d.png", i), uniquePNG(i)))
	}

	resp, err = p.handleUpload(newPartsRequest(parts...))
	require.Error(t, err)
	assert.Nil(t, resp, "no file list is returned for a failed request")
	assert.Equal(t, codes.Internal, errors.Code(err))
	// The backend's message is kept for the log and must not reach the client.
	assert.Equal(t, "upload: error saving file", errors.ClientStatus(err).Message())
	assert.NotContains(t, errors.ClientStatus(err).String(), "/var/secret")

	assert.Equal(t, 3, be.calls, "saving stops at the first failure")
	require.Len(t, be.saved, 2, "the two files saved before the failure are not rolled back")
	assert.Equal(t, earlierPath, be.saved[0])
	for i, path := range be.saved {
		got, err := mem.Get(path)
		require.NoError(t, err)
		assert.Equal(t, uniquePNG(i), got, "what stays behind is a complete file at its content-derived path")
	}
	assert.Len(t, mem.(*MemBackend).files, 2, "the file the earlier request stored is still there, and nothing else was added")
}

// Authorization is decided before a single byte of the request body is read,
// for callers who are refused and for callers who are allowed.
func TestUpload_authorizesBeforeReadingBody(t *testing.T) {
	body, contentType := multipartBody(filePart("f", "a.png", pngData()))

	for _, tt := range []struct {
		name    string
		folder  string
		allowed bool
	}{
		{"refused", "somebody-else", false},
		{"allowed", "dpup", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cr := &countingReader{r: bytes.NewReader(body)}
			readAtAuthz := int64(-1)

			be := NewMemBackend()
			plugin := Plugin(WithBackend(be))
			az := authz.Plugin()
			az.RegisterRoleDescriber(ObjectKey, authz.RoleDescriberFn(func(_ context.Context, _ auth.Identity, object any, _ authz.Scope) ([]authz.Role, error) {
				readAtAuthz = cr.n
				if object.(string) == "dpup" {
					return []authz.Role{"owner"}, nil
				}
				return []authz.Role{}, nil
			}))
			az.DefinePolicy(authz.Allow, "owner", SaveAction)

			r := &prefab.Registry{}
			r.Register(auth.Plugin())
			r.Register(az)
			r.Register(plugin)
			require.NoError(t, r.Init(newTestContext()))

			req := httptest.NewRequest(http.MethodPost, "/upload?domain=d&folder="+tt.folder, cr).WithContext(newTestContext())
			req.Header.Set("Content-Type", contentType)
			req.ContentLength = int64(len(body))

			_, err := plugin.handleUpload(req)
			assert.Equal(t, int64(0), readAtAuthz, "the body had been read when authorization was decided")
			if tt.allowed {
				require.NoError(t, err)
				assert.Equal(t, int64(len(body)), cr.n)
				return
			}
			require.Error(t, err)
			assert.Zero(t, cr.n, "a refused request must not have its body read")
			assert.Empty(t, be.(*MemBackend).files)
		})
	}
}

// A file of a type that is not allowed is refused once its first 512 bytes
// have arrived. The rest of it is neither read nor buffered.
func TestUpload_rejectsDisallowedTypeFromFirstBytes(t *testing.T) {
	text := bytes.Repeat([]byte("plain text, not an image. "), 1<<20/26)
	body, contentType := multipartBody(
		filePart("file", "ok.png", pngData()),
		filePart("file", "big.png", text),
	)

	for _, declared := range []bool{true, false} {
		t.Run(fmt.Sprintf("declared length %v", declared), func(t *testing.T) {
			be := NewMemBackend()
			p := Plugin(WithBackend(be))
			cr := &countingReader{r: bytes.NewReader(body)}
			req := httptest.NewRequest(http.MethodPost, "/upload", cr).WithContext(newTestContext())
			req.Header.Set("Content-Type", contentType)
			req.ContentLength = -1
			if declared {
				req.ContentLength = int64(len(body))
			}

			_, err := p.handleUpload(req)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "invalid file type: text/plain")
			assert.Less(t, cr.n, int64(16<<10),
				"read %d of %d body bytes; the file should have been refused after its first 512", cr.n, len(body))
			assert.Empty(t, be.(*MemBackend).files)
		})
	}

	t.Run("nothing of the file's size is allocated", func(t *testing.T) {
		p := Plugin(WithBackend(NewMemBackend()))
		p.resolveConfig()
		store := &fileStore{size: len(text)}
		_, err := p.readFilePart(bytes.NewReader(text), "big.png", p.maxMemory, store)
		require.Error(t, err)
		assert.Nil(t, store.buf, "the request buffer must not be allocated for a refused file")
	})

	t.Run("a file shorter than 512 bytes is judged on what there is", func(t *testing.T) {
		p := Plugin(WithBackend(NewMemBackend()))
		_, err := p.handleUpload(newPartsRequest(filePart("file", "a.png", []byte("hi"))))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid file type: text/plain")

		_, err = p.handleUpload(newPartsRequest(filePart("file", "empty.png", nil)))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid file type: text/plain")
	})

	t.Run("per-file limit below 512 bytes still applies", func(t *testing.T) {
		p := Plugin(WithBackend(NewMemBackend()), WithMaxFileSize(100))
		_, err := p.handleUpload(newPartsRequest(filePart("file", "a.png", append(pngData(), make([]byte, 400)...))))
		require.Error(t, err)
		assert.Equal(t, http.StatusRequestEntityTooLarge, errors.HTTPStatusCode(err))
	})
}

// Files read into the shared request buffer come out intact, each with its
// capacity clipped to its own length, with and without a declared length, and
// across the 512 byte boundary between the sniffed head and the rest.
func TestUpload_fileContentsSurviveBuffering(t *testing.T) {
	sizes := []int{len(pngData()), 511, 512, 513, 1024, 5000, 70000}
	var parts []part
	var want [][]byte
	for i, n := range sizes {
		data := append(pngData(), bytes.Repeat([]byte{byte('a' + i)}, n-len(pngData()))...)
		want = append(want, data)
		parts = append(parts, filePart("file", fmt.Sprintf("%d.png", i), data))
	}
	body, contentType := multipartBody(parts...)

	for _, contentLength := range []int64{int64(len(body)), -1, 10} {
		t.Run(fmt.Sprintf("content length %d", contentLength), func(t *testing.T) {
			p := Plugin(WithBackend(NewMemBackend()))
			p.resolveConfig()
			req := httptest.NewRequest(http.MethodPost, "/upload", bytes.NewReader(body)).WithContext(newTestContext())
			req.Header.Set("Content-Type", contentType)
			req.ContentLength = contentLength

			files, err := p.readUploads(req)
			require.NoError(t, err)
			require.Len(t, files, len(want))
			for i, f := range files {
				assert.Equal(t, len(f.data), cap(f.data), "file %d can be appended into its neighbour", i)
			}
			// Appending to one file must not disturb the next.
			_ = append(files[0].data, "overwrite"...)
			for i, f := range files {
				assert.True(t, bytes.Equal(want[i], f.data), "file %d (%d bytes) was corrupted", i, len(want[i]))
			}
		})
	}
}

// What one request allocates, as stated in the package documentation: about
// its own size with a declared length (the files share one buffer), about
// twice that without (each file's buffer doubles as it is read). Reading each
// file with io.ReadAll measured 2.4 times the body size for the first case.
func TestUpload_memoryPerRequest(t *testing.T) {
	const limit = 4 << 20
	data := append(pngData(), bytes.Repeat([]byte{'x'}, limit-4096)...)
	body, contentType := multipartBody(filePart("f", "a.png", data))

	measure := func(contentLength int64) float64 {
		p := Plugin(WithBackend(NewMemBackend()))
		p.resolveConfig()
		req := httptest.NewRequest(http.MethodPost, "/upload", bytes.NewReader(body)).WithContext(newTestContext())
		req.Header.Set("Content-Type", contentType)
		req.ContentLength = contentLength

		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		files, err := p.readUploads(req)
		runtime.ReadMemStats(&after)
		require.NoError(t, err)
		require.Len(t, files, 1)
		return float64(after.TotalAlloc-before.TotalAlloc) / float64(len(body))
	}

	declared := measure(int64(len(body)))
	t.Logf("declared length: allocated %.2fx the body size", declared)
	assert.Less(t, declared, 1.1, "a request with a Content-Length should allocate about its own size")

	chunked := measure(-1)
	t.Logf("no declared length: allocated %.2fx the body size", chunked)
	assert.Less(t, chunked, 2.5, "a request without a Content-Length should allocate about twice its size")
}

// Only multipart/form-data is accepted. http.Request.MultipartReader would
// also take multipart/mixed, which ParseMultipartForm (used before) refused.
func TestUpload_requiresFormData(t *testing.T) {
	png := string(pngData())
	body := "--zz\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.png\"\r\n\r\n" + png + "\r\n--zz--\r\n"

	tests := []struct {
		contentType string
		ok          bool
	}{
		{"multipart/form-data; boundary=zz", true},
		{"Multipart/Form-Data; boundary=zz", true},
		{"multipart/mixed; boundary=zz", false},
		{"multipart/related; boundary=zz", false},
		{"multipart/byteranges; boundary=zz", false},
		{"multipart/form-data-x; boundary=zz", false},
		{"multipart/form-data", false}, // no boundary
		{"application/x-www-form-urlencoded", false},
		{"image/png", false},
		{"", false},
		{"multipart/form-data; boundary", false}, // malformed
	}
	for _, tt := range tests {
		t.Run(tt.contentType, func(t *testing.T) {
			be := NewMemBackend()
			p := Plugin(WithBackend(be))
			cr := &countingReader{r: strings.NewReader(body)}
			req := httptest.NewRequest(http.MethodPost, "/upload", cr).WithContext(newTestContext())
			if tt.contentType != "" {
				req.Header.Set("Content-Type", tt.contentType)
			}
			_, err := p.handleUpload(req)
			if tt.ok {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), "not multipart/form-data")
			assert.Equal(t, codes.InvalidArgument, errors.Code(err))
			assert.Equal(t, http.StatusUnsupportedMediaType, errors.HTTPStatusCode(err))
			assert.Zero(t, cr.n, "the body of a request of the wrong type is not read")
			assert.Empty(t, be.(*MemBackend).files)
		})
	}
}

// Which parts count as files: those whose Content-Disposition carries a
// non-empty filename, whatever the disposition type or field name. The
// client's filename is reported back and never becomes part of the path.
func TestUpload_whichPartsAreFiles(t *testing.T) {
	png := string(pngData())
	const storedPath = "-/-/c57044605bd03a0ebd560736e76d5499ae9596a164db29b88fe096432d23d187.png"

	tests := []struct {
		name     string
		header   string
		wantName string // empty: not a file
	}{
		{"form-data with filename", `Content-Disposition: form-data; name="f"; filename="a.png"`, "a.png"},
		{"form-data with filename, no field name", `Content-Disposition: form-data; filename="a.png"`, "a.png"},
		{"attachment with filename", `Content-Disposition: attachment; filename="a.png"`, "a.png"},
		{"extended filename", `Content-Disposition: form-data; name="f"; filename*=UTF-8''%e2%82%ac.png`, "€.png"},
		{"path in filename is reduced to its last element", `Content-Disposition: form-data; name="f"; filename="../../etc/passwd"`, "passwd"},
		{"empty filename", `Content-Disposition: form-data; name="f"; filename=""`, ""},
		{"no filename", `Content-Disposition: form-data; name="f"`, ""},
		{"no disposition", `Content-Type: image/png`, ""},
		{"unparseable disposition", `Content-Disposition: form-data; name="f"; filename="a.png`, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			be := NewMemBackend()
			p := Plugin(WithBackend(be))
			req := httptest.NewRequest(http.MethodPost, "/upload",
				strings.NewReader("--zz\r\n"+tt.header+"\r\n\r\n"+png+"\r\n--zz--\r\n")).WithContext(newTestContext())
			req.Header.Set("Content-Type", "multipart/form-data; boundary=zz")

			resp, err := p.handleUpload(req)
			if tt.wantName == "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), "no files uploaded")
				assert.Empty(t, be.(*MemBackend).files)
				return
			}
			require.NoError(t, err)
			files := resp.(*UploadResponse).Files
			require.Len(t, files, 1)
			assert.Equal(t, tt.wantName, files[0].OriginalName)
			assert.Equal(t, storedPath, files[0].UploadPath)
		})
	}

	t.Run("attachment parts count towards maxFiles", func(t *testing.T) {
		be := NewMemBackend()
		p := Plugin(WithBackend(be), WithMaxFiles(1))
		body := "--zz\r\nContent-Disposition: attachment; filename=\"a.png\"\r\n\r\n" + png +
			"\r\n--zz\r\nContent-Disposition: form-data; name=\"f\"; filename=\"b.png\"\r\n\r\n" + png + "x\r\n--zz--\r\n"
		req := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader(body)).WithContext(newTestContext())
		req.Header.Set("Content-Type", "multipart/form-data; boundary=zz")
		_, err := p.handleUpload(req)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "too many files uploaded")
		assert.Empty(t, be.(*MemBackend).files)
	})

	t.Run("parts that are not files are not stored and do not use up maxFiles", func(t *testing.T) {
		be := NewMemBackend()
		p := Plugin(WithBackend(be), WithMaxFiles(1))
		var sb strings.Builder
		for range 100 {
			sb.WriteString("--zz\r\nContent-Disposition: form-data; name=\"f\"; filename=\"\"\r\n\r\n" + png + "x\r\n")
		}
		sb.WriteString("--zz\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.png\"\r\n\r\n" + png + "\r\n--zz--\r\n")
		req := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader(sb.String())).WithContext(newTestContext())
		req.Header.Set("Content-Type", "multipart/form-data; boundary=zz")
		_, err := p.handleUpload(req)
		require.NoError(t, err)
		assert.Len(t, be.(*MemBackend).files, 1)
	})
}

// An option that panics must not leave the plugin marked as configured with
// whatever had been applied before the panic.
func TestPlugin_panickingOptionIsNotRecordedAsResolved(t *testing.T) {
	calls := 0
	p := Plugin(
		WithMaxFiles(3),
		func(*UploadPlugin) {
			calls++
			panic("boom")
		},
		WithBackend(NewMemBackend()),
	)

	for range 2 {
		assert.PanicsWithValue(t, "boom", p.resolveConfig)
		assert.False(t, p.resolved.Load())
	}
	assert.Equal(t, 2, calls, "resolution is attempted again rather than remembered as done")

	// Every entry point reaches the same panic; none carries on without the
	// backend the later option would have set.
	assert.Panics(t, func() { p.ServerOptions() })
	assert.Panics(t, func() { _ = p.Init(t.Context(), &prefab.Registry{}) })
	assert.Panics(t, func() { _, _ = p.handleUpload(newPartsRequest(filePart("f", "a.png", pngData()))) })

	// The lock is released, so a plugin whose option stops panicking resolves.
	p.opts[1] = func(*UploadPlugin) {}
	p.resolveConfig()
	assert.True(t, p.resolved.Load())
	assert.Equal(t, 3, p.maxFiles)
	assert.NotNil(t, p.be)
}

// Invalid limits stop the server while it is being built, before the upload
// and download routes are registered, not only when Init runs at Start.
func TestServerOptions_rejectsInvalidLimits(t *testing.T) {
	for name, opt := range map[string]UploadOption{
		"upload.maxFiles must be greater than zero":   WithMaxFiles(0),
		"upload.maxMemory must be greater than zero":  WithMaxMemory(0),
		"upload.maxFileSize must not be negative":     WithMaxFileSize(-1),
		"upload.maxFileSize (5000000) is larger than": WithMaxFileSize(5000000),
	} {
		t.Run(name, func(t *testing.T) {
			p := Plugin(WithBackend(NewMemBackend()), opt)
			var got any
			func() {
				defer func() { got = recover() }()
				prefab.New(prefab.WithPlugin(p))
			}()
			require.NotNil(t, got, "prefab.New must panic")
			assert.Contains(t, fmt.Sprint(got), "prefab: invalid upload plugin configuration")
			assert.Contains(t, fmt.Sprint(got), name)
		})
	}
}
