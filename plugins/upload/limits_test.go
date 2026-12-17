package upload

import (
	"bytes"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dpup/prefab"
	"github.com/dpup/prefab/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

// No test in this package loads the config defaults itself, and the
// repository's prefab.yaml sets no upload keys. So this is the situation of an
// application with no upload configuration: the registered defaults must apply.
// Reading config in Plugin() returned zero values here.
func TestPlugin_appliesRegisteredDefaults(t *testing.T) {
	p := Plugin(WithBackend(NewMemBackend()))
	p.resolveConfig()

	assert.Equal(t, "/upload", p.uploadPath)
	assert.Equal(t, "/download", p.downloadPrefix)
	assert.Equal(t, 10, p.maxFiles)
	assert.Equal(t, int64(4<<20), p.maxMemory)
	assert.Equal(t, int64(0), p.maxFileSize)
	assert.Equal(t, []string{"image/jpeg", "image/png", "image/gif", "image/webp"}, p.validTypes)

	require.NoError(t, p.Init(t.Context(), &prefab.Registry{}))
}

// Every entry point resolves the configuration, not just Init.
func TestPlugin_resolvesConfigFromEveryEntryPoint(t *testing.T) {
	t.Run("ServerOptions", func(t *testing.T) {
		p := Plugin(WithBackend(NewMemBackend()))
		assert.Len(t, p.ServerOptions(), 2)
		assert.Equal(t, "/upload", p.uploadPath)
		assert.Equal(t, "/download/", p.getDownloadPrefix())
	})
	t.Run("Init", func(t *testing.T) {
		p := Plugin(WithBackend(NewMemBackend()))
		require.NoError(t, p.Init(t.Context(), &prefab.Registry{}))
		assert.Equal(t, 10, p.maxFiles)
	})
	t.Run("upload handler", func(t *testing.T) {
		p := Plugin(WithBackend(NewMemBackend()))
		_, err := p.handleUpload(newPartsRequest(filePart("file", "a.png", pngData())))
		require.NoError(t, err)
	})
	t.Run("download handler", func(t *testing.T) {
		p := Plugin(WithBackend(NewMemBackend()))
		rr := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/download/a/b/c.png", nil).WithContext(newTestContext())
		p.handleDownload(rr, req)
		assert.Equal(t, http.StatusNotFound, rr.Code)
	})
}

func TestPlugin_optionsOverrideConfig(t *testing.T) {
	prefab.Config.Set("upload.maxFiles", 7)
	prefab.Config.Set("upload.maxFileSize", 1234)
	t.Cleanup(func() {
		prefab.Config.Set("upload.maxFiles", 10)
		prefab.Config.Set("upload.maxFileSize", 0)
	})

	fromConfig := Plugin(WithBackend(NewMemBackend()))
	fromConfig.resolveConfig()
	assert.Equal(t, 7, fromConfig.maxFiles)
	assert.Equal(t, int64(1234), fromConfig.maxFileSize)

	p := Plugin(
		WithBackend(NewMemBackend()),
		WithMaxFiles(3),
		WithMaxMemory(2048),
		WithMaxFileSize(1024),
		WithValidTypes("image/png"),
	)
	p.resolveConfig()
	assert.Equal(t, 3, p.maxFiles)
	assert.Equal(t, int64(2048), p.maxMemory)
	assert.Equal(t, int64(1024), p.maxFileSize)
	assert.Equal(t, []string{"image/png"}, p.validTypes)
}

func TestInit_rejectsInvalidLimits(t *testing.T) {
	tests := []struct {
		name string
		opts []UploadOption
		want string
	}{
		{"zero maxFiles", []UploadOption{WithMaxFiles(0)}, "upload.maxFiles"},
		{"negative maxFiles", []UploadOption{WithMaxFiles(-1)}, "upload.maxFiles"},
		{"zero maxMemory", []UploadOption{WithMaxMemory(0)}, "upload.maxMemory"},
		{"negative maxMemory", []UploadOption{WithMaxMemory(-1)}, "upload.maxMemory"},
		{"negative maxFileSize", []UploadOption{WithMaxFileSize(-1)}, "upload.maxFileSize"},
		{"maxFileSize above maxMemory", []UploadOption{WithMaxMemory(100), WithMaxFileSize(101)}, "upload.maxFileSize (101) is larger than upload.maxMemory (100)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := Plugin(append([]UploadOption{WithBackend(NewMemBackend())}, tt.opts...)...)
			err := p.Init(t.Context(), &prefab.Registry{})
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.want)
		})
	}

	t.Run("maxFileSize equal to maxMemory is allowed", func(t *testing.T) {
		p := Plugin(WithBackend(NewMemBackend()), WithMaxMemory(100), WithMaxFileSize(100))
		require.NoError(t, p.Init(t.Context(), &prefab.Registry{}))
	})
}

// The finding: maxFiles compared the number of distinct form field names, so
// any number of files under one field name passed.
func TestUpload_maxFilesCountsFileParts(t *testing.T) {
	manyUnderOneField := func(n int) []part {
		var parts []part
		for i := range n {
			parts = append(parts, filePart("file", fmt.Sprintf("%d.png", i), uniquePNG(i)))
		}
		return parts
	}

	tests := []struct {
		name    string
		parts   []part
		wantErr bool
	}{
		{"25 files under one field name", manyUnderOneField(25), true},
		{"11 files under one field name", manyUnderOneField(11), true},
		{"10 files under one field name", manyUnderOneField(10), false},
		{"11 files under 11 field names", func() []part {
			var parts []part
			for i := range 11 {
				parts = append(parts, filePart(fmt.Sprintf("f%d", i), "a.png", uniquePNG(i)))
			}
			return parts
		}(), true},
		{"11 files split across two field names", func() []part {
			parts := manyUnderOneField(6)
			for i := range 5 {
				parts = append(parts, filePart("other", "b.png", uniquePNG(100+i)))
			}
			return parts
		}(), true},
		{"11 identical files", func() []part {
			var parts []part
			for range 11 {
				parts = append(parts, filePart("file", "same.png", pngData()))
			}
			return parts
		}(), true},
		{"file parts without a field name still count", func() []part {
			parts := manyUnderOneField(10)
			return append(parts, filePart("", "anon.png", uniquePNG(200)))
		}(), true},
		{"other form fields do not count as files", func() []part {
			parts := manyUnderOneField(10)
			for i := range 50 {
				parts = append(parts, fieldPart(fmt.Sprintf("note%d", i), "hello"))
			}
			return parts
		}(), false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			be := NewMemBackend()
			p := Plugin(WithBackend(be))

			resp, err := p.handleUpload(newPartsRequest(tt.parts...))
			if !tt.wantErr {
				require.NoError(t, err)
				assert.NotEmpty(t, resp.(*UploadResponse).Files)
				return
			}
			require.Error(t, err)
			assert.Equal(t, codes.InvalidArgument, errors.Code(err))
			assert.Contains(t, err.Error(), "too many files uploaded, the limit is 10 per request")
			assert.Empty(t, be.(*MemBackend).files, "a rejected request must not store anything")
		})
	}
}

// Files keep the order they were sent in, and a file part that has a filename
// but no field name is stored like any other.
func TestUpload_fileOrderAndUnnamedParts(t *testing.T) {
	be := NewMemBackend()
	p := Plugin(WithBackend(be))

	resp, err := p.handleUpload(newPartsRequest(
		filePart("b", "first.png", uniquePNG(1)),
		fieldPart("comment", "ignored"),
		filePart("", "second.png", uniquePNG(2)),
		filePart("a", "third.jpg", jpegData()),
	))
	require.NoError(t, err)

	var names []string
	for _, f := range resp.(*UploadResponse).Files {
		names = append(names, f.OriginalName)
	}
	assert.Equal(t, []string{"first.png", "second.png", "third.jpg"}, names)
	assert.Len(t, be.(*MemBackend).files, 3)
}

// countingReader records how much of the request body the handler consumed.
type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func (c *countingReader) Close() error { return nil }

// The file count is enforced when the offending part's headers arrive: the
// content of that file, and everything after it, is never read.
func TestUpload_maxFilesRejectsBeforeReadingContent(t *testing.T) {
	big := append(pngData(), bytes.Repeat([]byte{0}, 1<<20)...)
	body, contentType := multipartBody(
		filePart("file", "1.png", uniquePNG(1)),
		filePart("file", "2.png", uniquePNG(2)),
		filePart("file", "3.png", big),
		filePart("file", "4.png", big),
	)

	be := NewMemBackend()
	p := Plugin(WithBackend(be), WithMaxFiles(2))

	cr := &countingReader{r: bytes.NewReader(body)}
	req := httptest.NewRequest(http.MethodPost, "/upload", cr).WithContext(newTestContext())
	req.Header.Set("Content-Type", contentType)
	req.ContentLength = -1 // as for a chunked request

	_, err := p.handleUpload(req)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "too many files uploaded")
	assert.Empty(t, be.(*MemBackend).files)
	assert.Less(t, cr.n, int64(64<<10),
		"read %d of %d body bytes; the oversized third file should not have been read", cr.n, len(body))
}

func TestUpload_maxFileSize(t *testing.T) {
	const limit = 1024
	sized := func(n int) []byte {
		return append(pngData(), bytes.Repeat([]byte{0}, n-len(pngData()))...)
	}

	t.Run("file at the limit is accepted", func(t *testing.T) {
		p := Plugin(WithBackend(NewMemBackend()), WithMaxFileSize(limit))
		_, err := p.handleUpload(newPartsRequest(filePart("file", "a.png", sized(limit))))
		require.NoError(t, err)
	})

	t.Run("file one byte over is rejected", func(t *testing.T) {
		be := NewMemBackend()
		p := Plugin(WithBackend(be), WithMaxFileSize(limit))
		_, err := p.handleUpload(newPartsRequest(filePart("file", "a.png", sized(limit+1))))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "file too large, the limit is 1024 bytes per file")
		assert.Equal(t, http.StatusRequestEntityTooLarge, errors.HTTPStatusCode(err))
		assert.Empty(t, be.(*MemBackend).files)
	})

	t.Run("an oversized later file rejects the whole request", func(t *testing.T) {
		be := NewMemBackend()
		p := Plugin(WithBackend(be), WithMaxFileSize(limit))
		_, err := p.handleUpload(newPartsRequest(
			filePart("file", "ok.png", sized(limit)),
			filePart("file", "big.png", sized(limit+1)),
		))
		require.Error(t, err)
		assert.Empty(t, be.(*MemBackend).files, "the valid first file must not be stored")
	})

	t.Run("several files may together exceed the per-file limit", func(t *testing.T) {
		p := Plugin(WithBackend(NewMemBackend()), WithMaxFileSize(limit))
		a, b := sized(limit), sized(limit)
		b[len(b)-1] = 1
		resp, err := p.handleUpload(newPartsRequest(filePart("file", "a.png", a), filePart("file", "b.png", b)))
		require.NoError(t, err)
		assert.Len(t, resp.(*UploadResponse).Files, 2)
	})

	t.Run("only what is needed to detect the overrun is read", func(t *testing.T) {
		body, contentType := multipartBody(filePart("file", "a.png", sized(1<<20)))
		p := Plugin(WithBackend(NewMemBackend()), WithMaxFileSize(limit))
		cr := &countingReader{r: bytes.NewReader(body)}
		req := httptest.NewRequest(http.MethodPost, "/upload", cr).WithContext(newTestContext())
		req.Header.Set("Content-Type", contentType)
		req.ContentLength = -1

		_, err := p.handleUpload(req)
		require.Error(t, err)
		assert.Less(t, cr.n, int64(64<<10))
	})

	t.Run("without a per-file limit the request limit applies", func(t *testing.T) {
		p := Plugin(WithBackend(NewMemBackend()), WithMaxMemory(8<<10))
		_, err := p.handleUpload(newPartsRequest(filePart("file", "a.png", sized(4<<10))))
		require.NoError(t, err)

		_, err = p.handleUpload(newPartsRequest(filePart("file", "a.png", sized(9<<10))))
		require.Error(t, err)
		assert.Equal(t, http.StatusRequestEntityTooLarge, errors.HTTPStatusCode(err))
	})
}

func TestUpload_maxMemoryCapsWholeRequest(t *testing.T) {
	const limit = 4096

	t.Run("declared length over the limit is refused without reading", func(t *testing.T) {
		body, contentType := multipartBody(filePart("file", "a.png", append(pngData(), make([]byte, limit)...)))
		p := Plugin(WithBackend(NewMemBackend()), WithMaxMemory(limit))
		cr := &countingReader{r: bytes.NewReader(body)}
		req := httptest.NewRequest(http.MethodPost, "/upload", cr).WithContext(newTestContext())
		req.Header.Set("Content-Type", contentType)
		req.ContentLength = int64(len(body))

		_, err := p.handleUpload(req)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "request body too large, the limit is 4096 bytes per request")
		assert.Equal(t, http.StatusRequestEntityTooLarge, errors.HTTPStatusCode(err))
		assert.Equal(t, codes.InvalidArgument, errors.Code(err))
		assert.Zero(t, cr.n)
	})

	t.Run("undeclared length is cut off at the limit", func(t *testing.T) {
		// Many small files: each within any per-file limit, together over the
		// request limit.
		var parts []part
		for i := range 8 {
			parts = append(parts, filePart("file", "a.png", append(uniquePNG(i), make([]byte, 1024)...)))
		}
		body, contentType := multipartBody(parts...)
		be := NewMemBackend()
		p := Plugin(WithBackend(be), WithMaxMemory(limit), WithMaxFileSize(2048))
		cr := &countingReader{r: bytes.NewReader(body)}
		req := httptest.NewRequest(http.MethodPost, "/upload", cr).WithContext(newTestContext())
		req.Header.Set("Content-Type", contentType)
		req.ContentLength = -1

		_, err := p.handleUpload(req)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "request body too large")
		assert.Equal(t, http.StatusRequestEntityTooLarge, errors.HTTPStatusCode(err))
		assert.LessOrEqual(t, cr.n, int64(limit+1))
		assert.Empty(t, be.(*MemBackend).files)
	})

	t.Run("a lying Content-Length does not raise the limit", func(t *testing.T) {
		body, contentType := multipartBody(filePart("file", "a.png", append(pngData(), make([]byte, 2*limit)...)))
		p := Plugin(WithBackend(NewMemBackend()), WithMaxMemory(limit))
		req := httptest.NewRequest(http.MethodPost, "/upload", bytes.NewReader(body)).WithContext(newTestContext())
		req.Header.Set("Content-Type", contentType)
		req.ContentLength = 10

		_, err := p.handleUpload(req)
		require.Error(t, err)
		assert.Equal(t, http.StatusRequestEntityTooLarge, errors.HTTPStatusCode(err))
	})

	t.Run("non-file fields count towards the limit", func(t *testing.T) {
		be := NewMemBackend()
		p := Plugin(WithBackend(be), WithMaxMemory(limit))
		req := newPartsRequest(
			fieldPart("padding", strings.Repeat("x", 2*limit)),
			filePart("file", "a.png", pngData()),
		)
		req.ContentLength = -1

		_, err := p.handleUpload(req)
		require.Error(t, err)
		assert.Equal(t, http.StatusRequestEntityTooLarge, errors.HTTPStatusCode(err))
		assert.Empty(t, be.(*MemBackend).files)
	})

	t.Run("non-file fields within the limit are ignored", func(t *testing.T) {
		p := Plugin(WithBackend(NewMemBackend()), WithMaxMemory(limit))
		resp, err := p.handleUpload(newPartsRequest(
			fieldPart("padding", strings.Repeat("x", limit/2)),
			filePart("file", "a.png", pngData()),
		))
		require.NoError(t, err)
		assert.Len(t, resp.(*UploadResponse).Files, 1)
	})
}

// The request is validated as a whole before anything is stored.
func TestUpload_nothingStoredWhenALaterFileIsInvalid(t *testing.T) {
	be := NewMemBackend()
	p := Plugin(WithBackend(be))

	_, err := p.handleUpload(newPartsRequest(
		filePart("file", "ok.png", pngData()),
		filePart("file", "bad.txt", []byte("just some text")),
	))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid file type: text/plain")
	assert.Empty(t, be.(*MemBackend).files)
}

func TestUpload_malformedRequests(t *testing.T) {
	p := Plugin(WithBackend(NewMemBackend()))

	t.Run("not multipart", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader(`{"a":1}`)).WithContext(newTestContext())
		req.Header.Set("Content-Type", "application/json")
		_, err := p.handleUpload(req)
		require.Error(t, err)
		assert.Equal(t, codes.InvalidArgument, errors.Code(err))
		assert.Contains(t, err.Error(), "not multipart/form-data")
	})

	t.Run("truncated body", func(t *testing.T) {
		// Cut the body at every possible offset. The HTTP server already
		// rejects a body shorter than its declared length, so this is about a
		// client that sends a deliberately incomplete form. It must never store
		// a partial file. (mime/multipart reports a body that stops inside the
		// headers of a later part as a clean end, so the complete first file is
		// accepted at those offsets, exactly as with ParseMultipartForm.)
		body, contentType := multipartBody(
			filePart("file", "a.png", pngData()),
			filePart("file", "b.jpg", jpegData()),
		)
		firstFileEnd := bytes.Index(body, pngData()) + len(pngData())
		for n := range body {
			be := NewMemBackend()
			tp := Plugin(WithBackend(be))
			req := httptest.NewRequest(http.MethodPost, "/upload", bytes.NewReader(body[:n])).WithContext(newTestContext())
			req.Header.Set("Content-Type", contentType)
			_, err := tp.handleUpload(req)
			stored := be.(*MemBackend).files
			if err != nil {
				assert.Equal(t, codes.InvalidArgument, errors.Code(err), "body truncated to %d bytes", n)
				assert.Empty(t, stored, "body truncated to %d bytes", n)
				continue
			}
			assert.Greater(t, n, firstFileEnd, "body truncated to %d bytes was accepted", n)
			for path, data := range stored {
				assert.Contains(t, [][]byte{pngData(), jpegData()}, data, "partial file stored at %s (truncated to %d bytes)", path, n)
			}
		}
	})

	t.Run("body that ends between two parts", func(t *testing.T) {
		// The reader reports this as an error wrapping io.EOF. It must not be
		// taken for the end of the form.
		body, contentType := multipartBody(
			filePart("file", "a.png", pngData()),
			filePart("file", "b.jpg", jpegData()),
		)
		// Cut straight after the delimiter that follows the first file, before
		// its line ending.
		firstFileEnd := bytes.Index(body, pngData()) + len(pngData())
		cut := firstFileEnd + bytes.Index(body[firstFileEnd:], []byte("\r\nContent-Disposition"))
		be := NewMemBackend()
		tp := Plugin(WithBackend(be))
		req := httptest.NewRequest(http.MethodPost, "/upload", bytes.NewReader(body[:cut])).WithContext(newTestContext())
		req.Header.Set("Content-Type", contentType)
		_, err := tp.handleUpload(req)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "malformed multipart body")
		assert.Empty(t, be.(*MemBackend).files)
	})

	t.Run("only non-file fields", func(t *testing.T) {
		_, err := p.handleUpload(newPartsRequest(fieldPart("a", "b")))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "no files uploaded")
	})

	t.Run("the form is never parsed into memory or temp files", func(t *testing.T) {
		req := newPartsRequest(filePart("file", "a.png", pngData()))
		_, err := p.handleUpload(req)
		require.NoError(t, err)
		// MultipartReader leaves an empty placeholder form behind; nothing has
		// been parsed into it, so there are no temp files to remove.
		if req.MultipartForm != nil {
			assert.Empty(t, req.MultipartForm.File)
			assert.Empty(t, req.MultipartForm.Value)
		}
	})
}

// The same limits through a running server: the route registered by the
// plugin, the JSON error envelope and the status codes.
func TestUpload_limitsOverHTTP(t *testing.T) {
	be := NewMemBackend()
	base := startUploadServer(t, Plugin(WithBackend(be), WithMaxMemory(64<<10), WithMaxFileSize(1024)))

	post := func(t *testing.T, parts ...part) (int, string) {
		t.Helper()
		body, contentType := multipartBody(parts...)
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, base+"/upload", bytes.NewReader(body))
		require.NoError(t, err)
		req.Header.Set("Content-Type", contentType)
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		return resp.StatusCode, string(b)
	}

	t.Run("25 files under one field name", func(t *testing.T) {
		var parts []part
		for i := range 25 {
			parts = append(parts, filePart("file", "a.png", uniquePNG(i)))
		}
		status, body := post(t, parts...)
		assert.Equal(t, http.StatusBadRequest, status)
		assert.Contains(t, body, "too many files uploaded")
		assert.Empty(t, be.(*MemBackend).files)
	})

	t.Run("file over the per-file limit", func(t *testing.T) {
		status, body := post(t, filePart("file", "a.png", append(pngData(), make([]byte, 2048)...)))
		assert.Equal(t, http.StatusRequestEntityTooLarge, status)
		assert.Contains(t, body, "file too large")
		assert.Empty(t, be.(*MemBackend).files)
	})

	t.Run("request over the request limit", func(t *testing.T) {
		status, body := post(t, fieldPart("padding", strings.Repeat("x", 80<<10)), filePart("file", "a.png", pngData()))
		assert.Equal(t, http.StatusRequestEntityTooLarge, status)
		assert.Contains(t, body, "request body too large")
		assert.Empty(t, be.(*MemBackend).files)
	})

	t.Run("ten files are accepted", func(t *testing.T) {
		var parts []part
		for i := range 10 {
			parts = append(parts, filePart("file", "a.png", uniquePNG(i)))
		}
		status, body := post(t, parts...)
		assert.Equal(t, http.StatusOK, status, body)
		assert.Len(t, be.(*MemBackend).files, 10)
	})
}

// part is one multipart part of a test upload. A part with a filename is a
// file; one without is an ordinary form field.
type part struct {
	field    string
	filename string
	data     []byte
}

func filePart(field, filename string, data []byte) part {
	return part{field: field, filename: filename, data: data}
}

func fieldPart(field, value string) part {
	return part{field: field, data: []byte(value)}
}

// uniquePNG returns data that is detected as a PNG and differs for each i, so
// that every file gets its own content-addressed path.
func uniquePNG(i int) []byte {
	return append(pngData(), []byte(fmt.Sprintf("-%d", i))...)
}

// multipartBody encodes the parts in order.
func multipartBody(parts ...part) ([]byte, string) {
	var body bytes.Buffer
	w := multipart.NewWriter(&body)
	for _, p := range parts {
		var pw io.Writer
		var err error
		switch {
		case p.filename == "":
			pw, err = w.CreateFormField(p.field)
		case p.field == "":
			pw, err = w.CreatePart(map[string][]string{
				"Content-Disposition": {fmt.Sprintf(`form-data; filename=%q`, p.filename)},
				"Content-Type":        {"application/octet-stream"},
			})
		default:
			pw, err = w.CreateFormFile(p.field, p.filename)
		}
		if err != nil {
			panic(err)
		}
		if _, err := pw.Write(p.data); err != nil {
			panic(err)
		}
	}
	if err := w.Close(); err != nil {
		panic(err)
	}
	return body.Bytes(), w.FormDataContentType()
}

func newPartsRequest(parts ...part) *http.Request {
	body, contentType := multipartBody(parts...)
	req := httptest.NewRequest(http.MethodPost, "/upload", bytes.NewReader(body))
	req.Header.Set("Content-Type", contentType)
	return req.WithContext(newTestContext())
}

// startUploadServer runs a real prefab server with the plugin installed and
// returns its base URL.
func startUploadServer(t *testing.T, p *UploadPlugin, opts ...prefab.ServerOption) string {
	t.Helper()
	var lc net.ListenConfig
	l, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := l.Addr().(*net.TCPAddr).Port
	require.NoError(t, l.Close())

	opts = append([]prefab.ServerOption{
		prefab.WithHost("127.0.0.1"),
		prefab.WithPort(port),
		prefab.WithPlugin(p),
	}, opts...)
	s := prefab.New(opts...)
	go func() { _ = s.Start() }()
	t.Cleanup(func() { _ = s.Shutdown() })

	addr := fmt.Sprintf("127.0.0.1:%d", port)
	require.Eventually(t, func() bool {
		var d net.Dialer
		c, err := d.DialContext(t.Context(), "tcp", addr)
		if err != nil {
			return false
		}
		_ = c.Close()
		return true
	}, 5*time.Second, 20*time.Millisecond)
	return "http://" + addr
}
