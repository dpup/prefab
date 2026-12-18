package upload

import (
	"bytes"
	context "context"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path"
	"strconv"
	"strings"
	"testing"

	"github.com/dpup/prefab"
	"github.com/dpup/prefab/plugins/auth"
	"github.com/dpup/prefab/plugins/authz"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	htmlPayload = `<!DOCTYPE html><html><body><script>alert(document.cookie)</script></body></html>`
	svgXML      = `<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg"><script>alert(document.cookie)</script></svg>`
	svgBare     = `<svg xmlns="http://www.w3.org/2000/svg" onload="alert(document.cookie)"></svg>`
)

// gifPolyglot is detected as a GIF and is also a syntactically valid script
// ("GIF89a=1;alert(1)//") and contains markup a careless browser could sniff.
var gifPolyglot = []byte("GIF89a=1;alert(document.cookie)//<html><script>alert(document.cookie)</script>")

// uploadServer is a running prefab server with the upload plugin installed.
type uploadServer struct {
	t    *testing.T
	base string
	be   Backend
}

func newUploadServer(t *testing.T, opts ...UploadOption) *uploadServer {
	t.Helper()
	be := NewMemBackend()
	p := Plugin(append([]UploadOption{WithBackend(be)}, opts...)...)
	return &uploadServer{t: t, base: startUploadServer(t, p), be: be}
}

// upload posts one file and returns its stored path, or the error body.
func (s *uploadServer) upload(filename, partContentType string, data []byte) (status int, uploadPath, body string) {
	s.t.Helper()
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	pw, err := w.CreatePart(map[string][]string{
		"Content-Disposition": {mime.FormatMediaType("form-data", map[string]string{"name": "file", "filename": filename})},
		"Content-Type":        {partContentType},
	})
	require.NoError(s.t, err)
	_, err = pw.Write(data)
	require.NoError(s.t, err)
	require.NoError(s.t, w.Close())

	req, err := http.NewRequestWithContext(s.t.Context(), http.MethodPost, s.base+"/upload", &buf)
	require.NoError(s.t, err)
	req.Header.Set("Content-Type", w.FormDataContentType())
	resp, err := http.DefaultClient.Do(req)
	require.NoError(s.t, err)
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	require.NoError(s.t, err)
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, "", string(b)
	}
	var parsed struct {
		Files []struct {
			UploadPath string `json:"uploadPath"`
		} `json:"files"`
	}
	require.NoError(s.t, json.Unmarshal(b, &parsed), string(b))
	require.Len(s.t, parsed.Files, 1)
	return resp.StatusCode, parsed.Files[0].UploadPath, string(b)
}

func (s *uploadServer) mustUpload(filename, partContentType string, data []byte) string {
	s.t.Helper()
	status, uploadPath, body := s.upload(filename, partContentType, data)
	require.Equal(s.t, http.StatusOK, status, body)
	return uploadPath
}

// get downloads a stored path. The transport is told not to ask for gzip so
// that headers and body are exactly what the handler produced.
func (s *uploadServer) get(uploadPath string, headers ...string) (*http.Response, []byte) {
	s.t.Helper()
	req, err := http.NewRequestWithContext(s.t.Context(), http.MethodGet, s.base+"/download/"+uploadPath, nil)
	require.NoError(s.t, err)
	req.Header.Set("Accept-Encoding", "identity")
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(s.t, err)
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	require.NoError(s.t, err)
	return resp, b
}

// assertHardened checks the headers every download response must carry.
func assertHardened(t *testing.T, resp *http.Response) {
	t.Helper()
	assert.Equal(t, []string{"nosniff"}, resp.Header.Values("X-Content-Type-Options"))
	assert.Equal(t, []string{"default-src 'none'; sandbox"}, resp.Header.Values("Content-Security-Policy"))
	assert.Len(t, resp.Header.Values("Content-Type"), 1)
	assert.NotEmpty(t, resp.Header.Get("Content-Type"), "an empty Content-Type invites sniffing")
}

func assertAttachment(t *testing.T, resp *http.Response, wantFilename string) {
	t.Helper()
	require.Len(t, resp.Header.Values("Content-Disposition"), 1)
	disposition, params, err := mime.ParseMediaType(resp.Header.Get("Content-Disposition"))
	require.NoError(t, err)
	assert.Equal(t, "attachment", disposition)
	assert.Equal(t, wantFilename, params["filename"])
}

func TestDownload_imageIsServedInlineWithItsType(t *testing.T) {
	s := newUploadServer(t)

	tests := []struct {
		name     string
		data     []byte
		wantType string
		wantExt  string
	}{
		{"png", pngData(), "image/png", ".png"},
		{"jpeg", jpegData(), "image/jpeg", ".jpg"},
		{"gif", []byte("GIF89a\x01\x00\x01\x00\x00\x00\x00;"), "image/gif", ".gif"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			uploadPath := s.mustUpload("picture", "application/octet-stream", tt.data)
			assert.Equal(t, tt.wantExt, path.Ext(uploadPath))

			resp, body := s.get(uploadPath)
			require.Equal(t, http.StatusOK, resp.StatusCode)
			assert.Equal(t, tt.data, body)
			assert.Equal(t, tt.wantType, resp.Header.Get("Content-Type"))
			assertHardened(t, resp)

			disposition, params, err := mime.ParseMediaType(resp.Header.Get("Content-Disposition"))
			require.NoError(t, err)
			assert.Equal(t, "inline", disposition)
			assert.Equal(t, path.Base(uploadPath), params["filename"])
			assert.Equal(t, "private, no-cache", resp.Header.Get("Cache-Control"))
			assert.NotEmpty(t, resp.Header.Get("ETag"))
		})
	}
}

// With HTML or XML allowed, an uploaded document used to be served from the
// application's origin without a disposition. It must only ever be a download.
func TestDownload_activeContentIsServedAsAttachment(t *testing.T) {
	s := newUploadServer(t, WithValidTypes("image/png", "text/html", "text/xml", "text/plain"))

	tests := []struct {
		name     string
		data     string
		wantExt  string
		wantType string
	}{
		{"html", htmlPayload, ".html", "application/octet-stream"},
		{"html fragment", `<script>alert(1)</script>`, ".html", "application/octet-stream"},
		{"svg with xml declaration", svgXML, ".xml", "application/octet-stream"},
		{"svg without xml declaration", svgBare, ".txt", "text/plain; charset=utf-8"},
		{"javascript", `alert(document.cookie)`, ".txt", "text/plain; charset=utf-8"},
		{"css", `body{background:url(https://evil.example/x)}`, ".txt", "text/plain; charset=utf-8"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// The filename and declared type both claim it is an image.
			uploadPath := s.mustUpload("innocent.png", "image/png", []byte(tt.data))
			assert.Equal(t, tt.wantExt, path.Ext(uploadPath))

			resp, body := s.get(uploadPath)
			require.Equal(t, http.StatusOK, resp.StatusCode)
			assert.Equal(t, tt.data, string(body))
			assert.Equal(t, tt.wantType, resp.Header.Get("Content-Type"))
			assertHardened(t, resp)
			assertAttachment(t, resp, path.Base(uploadPath))
		})
	}
}

// image/svg+xml in validTypes does not make SVG uploadable: the type is
// detected from content, and SVG is detected as XML or plain text.
func TestUpload_svgIsNotAcceptedAsAnImageType(t *testing.T) {
	s := newUploadServer(t, WithValidTypes("image/png", "image/svg+xml"))

	for _, data := range []string{svgXML, svgBare} {
		status, _, body := s.upload("drawing.svg", "image/svg+xml", []byte(data))
		assert.Equal(t, http.StatusBadRequest, status)
		assert.Contains(t, body, "invalid file type")
	}
	assert.Empty(t, s.be.(*MemBackend).files)
}

// A file that is a valid image and also valid script or markup is stored and
// served as the image it was detected as. With the fixed type and nosniff a
// browser will not run it: not as a document (image type, sandbox CSP) and not
// as a script or style sheet (nosniff refuses non-script, non-CSS types).
func TestDownload_polyglotIsInert(t *testing.T) {
	s := newUploadServer(t)

	pngWithHTML := append(pngData(), []byte(htmlPayload)...)

	tests := []struct {
		name     string
		data     []byte
		wantExt  string
		wantType string
	}{
		{"gif that is also javascript and html", gifPolyglot, ".gif", "image/gif"},
		{"png with trailing html", pngWithHTML, ".png", "image/png"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			uploadPath := s.mustUpload("evil.html", "text/html", tt.data)
			assert.Equal(t, tt.wantExt, path.Ext(uploadPath), "extension must come from the detected type")

			resp, body := s.get(uploadPath)
			require.Equal(t, http.StatusOK, resp.StatusCode)
			assert.Equal(t, tt.data, body)
			assert.Equal(t, tt.wantType, resp.Header.Get("Content-Type"))
			assertHardened(t, resp)
		})
	}

	t.Run("markup before the image signature is not an image", func(t *testing.T) {
		status, _, body := s.upload("x.gif", "image/gif", append([]byte("<html>"), gifPolyglot...))
		assert.Equal(t, http.StatusBadRequest, status)
		assert.Contains(t, body, "invalid file type: text/html")
	})
}

// The client controls the filename and the part's Content-Type header.
// Neither may influence the stored extension.
func TestUpload_extensionNeverComesFromTheClient(t *testing.T) {
	s := newUploadServer(t)

	filenames := []string{
		"x.html", "x.svg", "x.js", "x.php", "x.png.html", "x.html.", "x", ".htaccess",
		"x.html%00.png", "../../x.html", `x".html`, "x.HTML", "x.html;.png", "x\u202egnp.html",
	}
	for _, filename := range filenames {
		for _, declared := range []string{"text/html", "image/svg+xml", "application/javascript", ""} {
			uploadPath := s.mustUpload(filename, declared, pngData())
			assert.Regexp(t, `^-/-/[0-9a-f]{64}\.png$`, uploadPath, "filename %q declared %q", filename, declared)
		}
	}
}

// Files can reach the backend by other routes (older versions, migrations,
// other writers). Whatever the name, only the fixed raster types are inline.
func TestDownload_unknownAndUnsafeExtensions(t *testing.T) {
	s := newUploadServer(t)

	tests := []struct {
		name         string
		wantType     string
		wantFilename string
	}{
		{"file.xyz", "application/octet-stream", "file.xyz"},
		{"noextension", "application/octet-stream", "noextension"},
		{"page.html", "application/octet-stream", "page.html"},
		{"page.htm", "application/octet-stream", "page.htm"},
		{"page.ehtml", "application/octet-stream", "page.ehtml"},
		{"page.xhtml", "application/octet-stream", "page.xhtml"},
		{"page.shtml", "application/octet-stream", "page.shtml"},
		{"image.svg", "application/octet-stream", "image.svg"},
		{"image.svgz", "application/octet-stream", "image.svgz"},
		{"data.xml", "application/octet-stream", "data.xml"},
		{"data.xsl", "application/octet-stream", "data.xsl"},
		{"code.js", "application/octet-stream", "code.js"},
		{"code.mjs", "application/octet-stream", "code.mjs"},
		{"style.css", "application/octet-stream", "style.css"},
		{"mod.wasm", "application/octet-stream", "mod.wasm"},
		{"data.json", "application/octet-stream", "data.json"},
		{"doc.ps", "application/octet-stream", "doc.ps"},
		{"app.swf", "application/octet-stream", "app.swf"},
		{"doc.pdf", "application/pdf", "doc.pdf"},
		{"notes.txt", "text/plain; charset=utf-8", "notes.txt"},
		{"clip.mp4", "video/mp4", "clip.mp4"},
		{"song.mp3", "audio/mpeg", "song.mp3"},
		{"archive.zip", "application/zip", "archive.zip"},
		{"UPPER.HTML", "application/octet-stream", "UPPER.HTML"},
		{"image.png.html", "application/octet-stream", "image.png.html"},
		{"image.html.xyz", "application/octet-stream", "image.html.xyz"},
		{`quote".html`, "application/octet-stream", "quote_.html"},
		{"semi;colon.html", "application/octet-stream", "semi_colon.html"},
		{"sp ace.html", "application/octet-stream", "sp_ace.html"},
		{"ünï.html", "application/octet-stream", "_n_.html"},
		{".hidden", "application/octet-stream", "hidden"},
		{"...", "", ""}, // rejected as a path segment
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.NoError(t, s.be.Save("d/f/"+tt.name, []byte(htmlPayload)))
			resp, body := s.get("d/f/" + url.PathEscape(tt.name))
			assertHardened(t, resp)
			if tt.wantType == "" {
				assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
				return
			}
			require.Equal(t, http.StatusOK, resp.StatusCode, string(body))
			assert.Equal(t, tt.wantType, resp.Header.Get("Content-Type"))
			assertAttachment(t, resp, tt.wantFilename)
		})
	}

	t.Run("image extensions are inline whatever the bytes", func(t *testing.T) {
		for name, wantType := range map[string]string{
			"a.png": "image/png", "a.PNG": "image/png", "a.jpg": "image/jpeg", "a.jpeg": "image/jpeg",
			"a.jfif": "image/jpeg", "a.jpe": "image/jpeg", "a.gif": "image/gif", "a.webp": "image/webp",
			"a.bmp": "image/bmp", "a.ico": "image/x-icon",
		} {
			require.NoError(t, s.be.Save("d/f/"+name, []byte(htmlPayload)))
			resp, _ := s.get("d/f/" + name)
			require.Equal(t, http.StatusOK, resp.StatusCode)
			// HTML bytes under an image name are served as that image type and
			// never sniffed back into HTML.
			assert.Equal(t, wantType, resp.Header.Get("Content-Type"), name)
			assertHardened(t, resp)
			assert.True(t, strings.HasPrefix(resp.Header.Get("Content-Disposition"), "inline"), name)
		}
	})
}

// The tables themselves: only images are inline, and no type a browser can
// execute is ever named in a response.
func TestContentTypeTables(t *testing.T) {
	for ext, typ := range inlineTypes {
		assert.True(t, strings.HasPrefix(typ, "image/"), "%s: %s", ext, typ)
		assert.NotContains(t, typ, "svg")
		_, both := attachmentTypes[ext]
		assert.False(t, both, "%s is in both tables", ext)
	}

	active := []string{"html", "xml", "svg", "javascript", "ecmascript", "css", "wasm", "json", "postscript", "xhtml", "xsl", "flash"}
	for ext, typ := range attachmentTypes {
		for _, a := range active {
			assert.NotContains(t, typ, a, "attachment type for %s", ext)
			assert.NotContains(t, ext, a, "attachment extension")
		}
	}

	// Every type the detector can report has a stored extension, and each
	// extension is served either as itself or as an opaque download.
	for typ, ext := range storedExtensions {
		assert.True(t, strings.HasPrefix(ext, "."), typ)
		got, _ := downloadHeaders("0123abcd" + ext)
		want := strings.Split(typ, ";")[0]
		switch typ {
		case "text/html", "text/xml", "application/postscript", "application/wasm", "application/octet-stream":
			assert.Equal(t, "application/octet-stream", got, typ)
		case "text/plain":
			assert.Equal(t, "text/plain; charset=utf-8", got)
		default:
			assert.Equal(t, want, got, typ)
		}
	}

	// A sample for every type in the table, to catch both a detector type
	// missing from the table and a table entry the detector never reports
	// (which would be a type that can be configured but never uploaded, without
	// the "will never match" warning saying so).
	samples := map[string][]byte{
		"image/jpeg":                    jpegData(),
		"image/png":                     pngData(),
		"image/gif":                     []byte("GIF89a"),
		"image/webp":                    []byte("RIFF\x00\x00\x00\x00WEBPVP"),
		"image/bmp":                     []byte("BM"),
		"image/x-icon":                  []byte("\x00\x00\x01\x00"),
		"audio/aiff":                    []byte("FORM\x00\x00\x00\x00AIFF"),
		"audio/midi":                    []byte("MThd\x00\x00\x00\x06"),
		"audio/mpeg":                    []byte("ID3"),
		"audio/wave":                    []byte("RIFF\x00\x00\x00\x00WAVE"),
		"application/ogg":               []byte("OggS\x00"),
		"video/avi":                     []byte("RIFF\x00\x00\x00\x00AVI "),
		"video/mp4":                     []byte("\x00\x00\x00\x10ftypmp42\x00\x00\x00\x00"),
		"video/webm":                    []byte("\x1A\x45\xDF\xA3"),
		"application/pdf":               []byte("%PDF-1.7"),
		"application/postscript":        []byte("%!PS-Adobe-"),
		"text/plain":                    []byte("hello"),
		"text/html":                     []byte("<html>"),
		"text/xml":                      []byte("<?xml "),
		"font/ttf":                      []byte("\x00\x01\x00\x00"),
		"font/otf":                      []byte("OTTO"),
		"font/collection":               []byte("ttcf"),
		"font/woff":                     []byte("wOFF"),
		"font/woff2":                    []byte("wOF2"),
		"application/vnd.ms-fontobject": append(bytes.Repeat([]byte{1}, 34), "LP"...),
		"application/x-gzip":            []byte("\x1F\x8B\x08"),
		"application/zip":               []byte("PK\x03\x04"),
		"application/x-rar-compressed":  []byte("Rar!\x1A\x07\x00"),
		"application/wasm":              []byte("\x00asm"),
		"application/octet-stream":      {1, 2, 3, 4},
	}
	for want, data := range samples {
		got := detectContentType(data)
		assert.Equal(t, want, got)
		_, ok := storedExtensions[got]
		assert.True(t, ok, got)
	}
	for typ := range storedExtensions {
		assert.Contains(t, samples, typ, "no sample shows that the detector reports this type")
	}
	// The sniffing standard lists audio/basic, but Go's detector does not
	// implement it, so it must not be in the table.
	assert.Equal(t, "application/octet-stream", detectContentType([]byte(".snd\x00\x00\x00\x18")))
	assert.NotContains(t, storedExtensions, "audio/basic")
	assert.Equal(t, ".bin", storedExtension("something/unheard-of"))
}

func TestSafeFilename(t *testing.T) {
	tests := map[string]string{
		"abc123.png":               "abc123.png",
		`a"b.html`:                 "a_b.html",
		"a\r\nSet-Cookie: x=1.png": "a__Set-Cookie__x_1.png",
		"../../etc/passwd":         "_.._etc_passwd",
		"..":                       "download",
		"":                         "download",
		".bashrc":                  "bashrc",
		"naïve.png":                "na_ve.png",
		"a b.png":                  "a_b.png",
		"%2e%2e.png":               "_2e_2e.png",
	}
	for in, want := range tests {
		assert.Equal(t, want, safeFilename(in), "%q", in)
	}

	long := safeFilename(strings.Repeat("a", 300) + ".png")
	assert.Len(t, long, 100)
	assert.True(t, strings.HasSuffix(long, ".png"))
}

func TestDownload_conditionalAndRangeRequests(t *testing.T) {
	s := newUploadServer(t)
	uploadPath := s.mustUpload("a.png", "image/png", pngData())

	resp, _ := s.get(uploadPath)
	etag := resp.Header.Get("ETag")
	require.NotEmpty(t, etag)

	t.Run("matching If-None-Match gets 304 with no body", func(t *testing.T) {
		resp, body := s.get(uploadPath, "If-None-Match", etag)
		assert.Equal(t, http.StatusNotModified, resp.StatusCode)
		assert.Empty(t, body)
		assert.Equal(t, "private, no-cache", resp.Header.Get("Cache-Control"))
		assert.Equal(t, etag, resp.Header.Get("ETag"))
	})

	t.Run("stale If-None-Match gets the file", func(t *testing.T) {
		resp, body := s.get(uploadPath, "If-None-Match", `"something-else"`)
		assert.Equal(t, http.StatusOK, resp.StatusCode)
		assert.Equal(t, pngData(), body)
	})

	t.Run("single range", func(t *testing.T) {
		resp, body := s.get(uploadPath, "Range", "bytes=1-3")
		assert.Equal(t, http.StatusPartialContent, resp.StatusCode)
		assert.Equal(t, pngData()[1:4], body)
		assert.Equal(t, "image/png", resp.Header.Get("Content-Type"))
		assertHardened(t, resp)
	})

	t.Run("multiple ranges are served in full, keeping the fixed type", func(t *testing.T) {
		resp, body := s.get(uploadPath, "Range", "bytes=0-1,4-5")
		assert.Equal(t, http.StatusOK, resp.StatusCode)
		assert.Equal(t, pngData(), body)
		assert.Equal(t, "image/png", resp.Header.Get("Content-Type"))
		assertHardened(t, resp)
	})

	t.Run("unsatisfiable range", func(t *testing.T) {
		resp, body := s.get(uploadPath, "Range", "bytes=99999-")
		assert.Equal(t, http.StatusRequestedRangeNotSatisfiable, resp.StatusCode)
		assertHardened(t, resp)
		assert.NotContains(t, string(body), "PNG")
		// net/http strips these from the errors ServeContent writes. Pinned
		// because it is stated in the upgrade notes: a 416 is not a cacheable
		// representation of the file, and carries neither.
		assert.Empty(t, resp.Header.Get("Cache-Control"))
		assert.Empty(t, resp.Header.Get("ETag"))
	})
}

// countingBackend counts the reads that reach the backend.
type countingBackend struct {
	Backend
	gets int
}

func (b *countingBackend) Get(path string) ([]byte, error) {
	b.gets++
	return b.Backend.Get(path)
}

// The ETag is the content hash from the stored name, so a revalidation that
// matches is answered without reading the file.
func TestDownload_etagComesFromTheStoredName(t *testing.T) {
	be := &countingBackend{Backend: NewMemBackend()}
	p := Plugin(WithBackend(be))
	uploadResp, err := p.handleUpload(newPartsRequest(filePart("file", "a.png", pngData())))
	require.NoError(t, err)
	uploadPath := uploadResp.(*UploadResponse).Files[0].UploadPath
	const hash = "c57044605bd03a0ebd560736e76d5499ae9596a164db29b88fe096432d23d187"
	require.Equal(t, "-/-/"+hash+".png", uploadPath)
	const etag = `"` + hash + `"`

	get := func(path string, headers ...string) *httptest.ResponseRecorder {
		rr := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/download/"+path, nil).WithContext(newTestContext())
		for i := 0; i+1 < len(headers); i += 2 {
			req.Header.Add(headers[i], headers[i+1])
		}
		be.gets = 0
		p.handleDownload(rr, req)
		return rr
	}

	t.Run("a download carries the hash as a strong ETag", func(t *testing.T) {
		rr := get(uploadPath)
		assert.Equal(t, http.StatusOK, rr.Code)
		assert.Equal(t, etag, rr.Header().Get("ETag"))
		assert.Equal(t, 1, be.gets)
	})

	for name, value := range map[string]string{
		"exact":             etag,
		"weak":              "W/" + etag,
		"in a list":         `"other", ` + etag + `, "another"`,
		"in a list, spaced": `"other" ,  W/` + etag,
	} {
		t.Run("matching If-None-Match is answered without reading the file: "+name, func(t *testing.T) {
			rr := get(uploadPath, "If-None-Match", value)
			assert.Equal(t, http.StatusNotModified, rr.Code)
			assert.Zero(t, be.gets, "the backend was read for a revalidation")
			assert.Empty(t, rr.Body.Bytes())
			assert.Equal(t, etag, rr.Header().Get("ETag"))
			assert.Equal(t, "private, no-cache", rr.Header().Get("Cache-Control"))
			assert.Equal(t, "nosniff", rr.Header().Get("X-Content-Type-Options"))
			assert.Equal(t, downloadCSP, rr.Header().Get("Content-Security-Policy"))
		})
	}

	t.Run("a second header line is also considered", func(t *testing.T) {
		rr := get(uploadPath, "If-None-Match", `"other"`, "If-None-Match", etag)
		assert.Equal(t, http.StatusNotModified, rr.Code)
		assert.Zero(t, be.gets)
	})

	for name, value := range map[string]string{
		"another tag":     `"0000000000000000000000000000000000000000000000000000000000000000"`,
		"a prefix":        `"` + hash[:32] + `"`,
		"unquoted":        hash,
		"with the suffix": `"` + hash + `.png"`,
		"upper case":      `"` + strings.ToUpper(hash) + `"`,
	} {
		t.Run("a tag that does not match gets the file: "+name, func(t *testing.T) {
			rr := get(uploadPath, "If-None-Match", value)
			assert.Equal(t, http.StatusOK, rr.Code)
			assert.Equal(t, pngData(), rr.Body.Bytes())
			assert.Equal(t, 1, be.gets)
		})
	}

	t.Run("If-None-Match: * needs the file to exist, so it is looked up", func(t *testing.T) {
		rr := get(uploadPath, "If-None-Match", "*")
		assert.Equal(t, http.StatusNotModified, rr.Code)
		assert.Equal(t, 1, be.gets)

		rr = get("-/-/"+strings.Repeat("0", 64)+".png", "If-None-Match", "*")
		assert.Equal(t, http.StatusNotFound, rr.Code)
	})

	t.Run("If-None-Match takes precedence over Range", func(t *testing.T) {
		rr := get(uploadPath, "If-None-Match", etag, "Range", "bytes=0-3")
		assert.Equal(t, http.StatusNotModified, rr.Code)
		assert.Zero(t, be.gets)
	})

	// The 304 says the client's copy is the content the path names. That holds
	// whether or not the backend has the file, and the plugin does not look.
	t.Run("the 304 does not depend on the file being present", func(t *testing.T) {
		missing := strings.Repeat("ab", 32)
		rr := get("-/-/"+missing+".png", "If-None-Match", `"`+missing+`"`)
		assert.Equal(t, http.StatusNotModified, rr.Code)
		assert.Zero(t, be.gets)

		rr = get("-/-/" + missing + ".png")
		assert.Equal(t, http.StatusNotFound, rr.Code)
		assert.Empty(t, rr.Header().Get("ETag"))
	})

	t.Run("a name that is not a content hash gets its tag from the bytes", func(t *testing.T) {
		for _, name := range []string{"photo.png", hash[:63] + ".png", hash + "0.png", strings.ToUpper(hash) + ".png", hash[:60] + "wxyz.png", hash + ".tar.gz"} {
			require.NoError(t, be.Save("-/-/"+name, pngData()))
			require.Empty(t, nameETag(name), name)

			rr := get("-/-/" + name)
			require.Equal(t, http.StatusOK, rr.Code, name)
			assert.Equal(t, etag, rr.Header().Get("ETag"), "the tag of the content, the same one a hash-named copy has")
			assert.Equal(t, 1, be.gets)

			// Such a name says nothing about the content, so revalidation
			// reads the file and compares.
			rr = get("-/-/"+name, "If-None-Match", etag)
			assert.Equal(t, http.StatusNotModified, rr.Code, name)
			assert.Equal(t, 1, be.gets, name)

			// A tag built from the name is not honoured.
			rr = get("-/-/"+name, "If-None-Match", `"`+strings.TrimSuffix(name, ".png")+`"`)
			assert.Equal(t, http.StatusOK, rr.Code, name)
		}
		assert.Equal(t, etag, nameETag(hash+".png"))
		assert.Equal(t, etag, nameETag(hash))
	})
}

// The short cut for revalidation comes strictly after authorization: a caller
// who may not read the file gets an error, never a 304, and the backend is not
// touched.
func TestDownload_notModifiedOnlyAfterAuthorization(t *testing.T) {
	be := &countingBackend{Backend: NewMemBackend()}
	plugin := Plugin(WithBackend(be))

	allowed := true
	az := authz.Plugin()
	az.RegisterRoleDescriber(ObjectKey, authz.RoleDescriberFn(func(context.Context, auth.Identity, any, authz.Scope) ([]authz.Role, error) {
		if allowed {
			return []authz.Role{"owner"}, nil
		}
		return []authz.Role{}, nil
	}))
	az.DefinePolicy(authz.Allow, "owner", SaveAction)
	az.DefinePolicy(authz.Allow, "owner", DownloadAction)

	r := &prefab.Registry{}
	r.Register(auth.Plugin())
	r.Register(az)
	r.Register(plugin)
	require.NoError(t, r.Init(newTestContext()))

	uploadResp, err := plugin.handleUpload(newPartsRequest(filePart("file", "a.png", pngData())))
	require.NoError(t, err)
	uploadPath := uploadResp.(*UploadResponse).Files[0].UploadPath
	etag := nameETag(path.Base(uploadPath))
	require.NotEmpty(t, etag)

	get := func() *httptest.ResponseRecorder {
		rr := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/download/"+uploadPath, nil).WithContext(newTestContext())
		req.Header.Set("If-None-Match", etag)
		be.gets = 0
		plugin.handleDownload(rr, req)
		return rr
	}

	rr := get()
	assert.Equal(t, http.StatusNotModified, rr.Code)
	assert.Zero(t, be.gets)

	allowed = false
	rr = get()
	assert.Equal(t, http.StatusUnauthorized, rr.Code)
	assert.Zero(t, be.gets)
	assert.Empty(t, rr.Header().Get("ETag"))
	assert.Equal(t, "no-store", rr.Header().Get("Cache-Control"))
}

// Downloads bypass the server's gzip layer. Through it, a Range request got a
// 206 whose body was a gzip stream of the range, under the same strong ETag as
// the uncompressed file.
func TestDownload_isNeverGzipEncoded(t *testing.T) {
	be := NewMemBackend()
	big := strings.Repeat("compressible text. ", 1000)
	base := startUploadServer(t,
		Plugin(WithBackend(be), WithValidTypes("image/png", "text/plain")),
		// A control: an ordinary handler on the same server is compressed, so
		// the assertions below are about the download handler and not about
		// the test's client or a server without gzip.
		prefab.WithHTTPHandlerFunc("/control", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte(big))
		}),
	)

	// Bodies well over the gzip layer's 1400 byte threshold, and compressible.
	files := map[string][]byte{
		"image": append(pngData(), big...),
		"text":  []byte(big),
	}

	// A transport that neither asks for gzip itself nor undoes it.
	transport := &http.Transport{DisableCompression: true}
	t.Cleanup(transport.CloseIdleConnections)
	do := func(method, url string, body io.Reader, headers ...string) (*http.Response, []byte) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), method, url, body)
		require.NoError(t, err)
		for i := 0; i+1 < len(headers); i += 2 {
			req.Header.Set(headers[i], headers[i+1])
		}
		resp, err := transport.RoundTrip(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		return resp, b
	}

	resp, body := do(http.MethodGet, base+"/control", nil, "Accept-Encoding", "gzip")
	require.Equal(t, "gzip", resp.Header.Get("Content-Encoding"), "the control response should be compressed")
	require.Less(t, len(body), len(big))

	for name, data := range files {
		t.Run(name, func(t *testing.T) {
			reqBody, contentType := multipartBody(filePart("file", "f", data))
			resp, respBody := do(http.MethodPost, base+"/upload", bytes.NewReader(reqBody), "Content-Type", contentType)
			require.Equal(t, http.StatusOK, resp.StatusCode, string(respBody))
			var parsed struct {
				Files []struct {
					UploadPath string `json:"uploadPath"`
				} `json:"files"`
			}
			require.NoError(t, json.Unmarshal(respBody, &parsed))
			url := base + "/download/" + parsed.Files[0].UploadPath

			plain, plainBody := do(http.MethodGet, url, nil, "Accept-Encoding", "identity")
			require.Equal(t, http.StatusOK, plain.StatusCode)
			require.Equal(t, data, plainBody)
			etag := plain.Header.Get("ETag")
			require.NotEmpty(t, etag)

			for _, accept := range []string{"gzip", "gzip, deflate, br", "*"} {
				full, fullBody := do(http.MethodGet, url, nil, "Accept-Encoding", accept)
				assert.Equal(t, http.StatusOK, full.StatusCode)
				assert.Empty(t, full.Header.Values("Content-Encoding"), "Accept-Encoding: %s", accept)
				assert.Equal(t, strconv.Itoa(len(data)), full.Header.Get("Content-Length"))
				assert.Equal(t, etag, full.Header.Get("ETag"))
				assert.Equal(t, data, fullBody, "the bytes sent must be the bytes stored")
				assertHardened(t, full)

				ranged, rangedBody := do(http.MethodGet, url, nil, "Accept-Encoding", accept, "Range", "bytes=100-9999")
				assert.Equal(t, http.StatusPartialContent, ranged.StatusCode)
				assert.Empty(t, ranged.Header.Values("Content-Encoding"), "Accept-Encoding: %s", accept)
				assert.Equal(t, fmt.Sprintf("bytes 100-9999/%d", len(data)), ranged.Header.Get("Content-Range"))
				assert.Equal(t, "9900", ranged.Header.Get("Content-Length"))
				assert.Equal(t, etag, ranged.Header.Get("ETag"))
				assert.Equal(t, data[100:10000], rangedBody, "a range must be those bytes of the file, not a compressed stream")
				assertHardened(t, ranged)

				suffix, suffixBody := do(http.MethodGet, url, nil, "Accept-Encoding", accept, "Range", "bytes=-2000")
				assert.Equal(t, http.StatusPartialContent, suffix.StatusCode)
				assert.Empty(t, suffix.Header.Values("Content-Encoding"))
				assert.Equal(t, data[len(data)-2000:], suffixBody)

				ifRange, ifRangeBody := do(http.MethodGet, url, nil, "Accept-Encoding", accept, "Range", "bytes=0-1999", "If-Range", etag)
				assert.Equal(t, http.StatusPartialContent, ifRange.StatusCode)
				assert.Equal(t, data[:2000], ifRangeBody)

				notModified, nmBody := do(http.MethodGet, url, nil, "Accept-Encoding", accept, "If-None-Match", etag)
				assert.Equal(t, http.StatusNotModified, notModified.StatusCode)
				assert.Empty(t, notModified.Header.Values("Content-Encoding"))
				assert.Empty(t, nmBody)
			}
		})
	}
}

// The Cache-Control of successful downloads is configurable for applications
// whose files are public. Errors stay no-store whatever is configured.
func TestDownload_cacheControlIsConfigurable(t *testing.T) {
	const public = "public, max-age=31536000, immutable"

	t.Run("default", func(t *testing.T) {
		p := Plugin(WithBackend(NewMemBackend()))
		p.resolveConfig()
		assert.Equal(t, "private, no-cache", p.downloadCacheControl)
		assert.Equal(t, "private, no-cache", prefab.Config.String("upload.downloadCacheControl"))
	})

	t.Run("config key, overridden by the option", func(t *testing.T) {
		prefab.Config.Set("upload.downloadCacheControl", "private, max-age=60")
		t.Cleanup(func() { prefab.Config.Set("upload.downloadCacheControl", defaultDownloadCacheControl) })

		p := Plugin(WithBackend(NewMemBackend()))
		p.resolveConfig()
		assert.Equal(t, "private, max-age=60", p.downloadCacheControl)

		p = Plugin(WithBackend(NewMemBackend()), WithDownloadCacheControl(public))
		p.resolveConfig()
		assert.Equal(t, public, p.downloadCacheControl)
	})

	t.Run("sent on 200, 206 and 304, not on errors", func(t *testing.T) {
		s := newUploadServer(t, WithDownloadCacheControl(public))
		uploadPath := s.mustUpload("a.png", "image/png", pngData())

		resp, _ := s.get(uploadPath)
		require.Equal(t, http.StatusOK, resp.StatusCode)
		assert.Equal(t, []string{public}, resp.Header.Values("Cache-Control"))
		etag := resp.Header.Get("ETag")

		resp, _ = s.get(uploadPath, "Range", "bytes=0-3")
		require.Equal(t, http.StatusPartialContent, resp.StatusCode)
		assert.Equal(t, []string{public}, resp.Header.Values("Cache-Control"))

		resp, _ = s.get(uploadPath, "If-None-Match", etag)
		require.Equal(t, http.StatusNotModified, resp.StatusCode)
		assert.Equal(t, []string{public}, resp.Header.Values("Cache-Control"))

		resp, _ = s.get("a/b/missing.png")
		require.Equal(t, http.StatusNotFound, resp.StatusCode)
		assert.Equal(t, []string{"no-store"}, resp.Header.Values("Cache-Control"))

		resp, _ = s.get("not/enough")
		assert.Equal(t, []string{"no-store"}, resp.Header.Values("Cache-Control"))
	})

	t.Run("values that cannot be sent stop the server", func(t *testing.T) {
		for _, bad := range []string{"", "   ", "private\r\nSet-Cookie: a=b", "private\n", "priv\x00ate", "privé"} {
			p := Plugin(WithBackend(NewMemBackend()), WithDownloadCacheControl(bad))
			err := p.Init(t.Context(), &prefab.Registry{})
			require.Error(t, err, "%q", bad)
			assert.Contains(t, err.Error(), "upload.downloadCacheControl")
			assert.Panics(t, func() { prefab.New(prefab.WithPlugin(p)) }, "%q", bad)
		}
	})

	t.Run("warning when access-controlled files are made cacheable by shared caches", func(t *testing.T) {
		for _, v := range []string{public, "max-age=60", "no-cache", "public, no-cache", "s-maxage=10", "privately"} {
			assert.Contains(t, cacheControlWarning(v, true), "upload.downloadCacheControl", v)
			assert.Empty(t, cacheControlWarning(v, false), "without authz the plugin cannot tell, and says nothing: %s", v)
		}
		for _, v := range []string{"private, no-cache", "PRIVATE, max-age=60", "no-store", " private ,max-age=31536000, immutable", "private=\"set-cookie\""} {
			assert.Empty(t, cacheControlWarning(v, true), v)
		}
	})

	t.Run("Init logs the warning with authz installed", func(t *testing.T) {
		p := Plugin(WithBackend(NewMemBackend()), WithDownloadCacheControl(public))
		r := &prefab.Registry{}
		r.Register(auth.Plugin())
		r.Register(authz.Plugin())
		r.Register(p)
		require.NoError(t, r.Init(newTestContext()))
		assert.NotEmpty(t, cacheControlWarning(p.downloadCacheControl, p.az != nil))
	})
}

func TestDownload_errorsAreHardenedAndNotCached(t *testing.T) {
	s := newUploadServer(t)

	for _, p := range []string{"a/b/missing.png", "a/b/missing.html", "too/few", "a/b/c/d"} {
		resp, body := s.get(p)
		assert.GreaterOrEqual(t, resp.StatusCode, 400, p)
		assert.Equal(t, "no-store", resp.Header.Get("Cache-Control"), p)
		assert.Equal(t, "text/plain; charset=utf-8", resp.Header.Get("Content-Type"), p)
		assert.Empty(t, resp.Header.Get("ETag"), p)
		assertHardened(t, resp)
		assert.NotContains(t, string(body), "<")
	}
}

// A cached copy must not outlive the right to read the file: the browser has
// to revalidate, and revalidation is authorized like any other request.
func TestDownload_revalidationIsAuthorized(t *testing.T) {
	plugin := Plugin(WithBackend(NewMemBackend()))

	allowed := true
	az := authz.Plugin()
	az.RegisterRoleDescriber(ObjectKey, authz.RoleDescriberFn(func(ctx context.Context, subject auth.Identity, object any, scope authz.Scope) ([]authz.Role, error) {
		if allowed {
			return []authz.Role{"owner"}, nil
		}
		return []authz.Role{}, nil
	}))
	az.DefinePolicy(authz.Allow, "owner", SaveAction)
	az.DefinePolicy(authz.Allow, "owner", DownloadAction)

	r := &prefab.Registry{}
	r.Register(auth.Plugin())
	r.Register(az)
	r.Register(plugin)
	require.NoError(t, r.Init(newTestContext()))

	uploadResp, err := plugin.handleUpload(newPartsRequest(filePart("file", "a.png", pngData())))
	require.NoError(t, err)
	target := "/download/" + uploadResp.(*UploadResponse).Files[0].UploadPath

	get := func(etag string) *httptest.ResponseRecorder {
		rr := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, target, nil).WithContext(newTestContext())
		if etag != "" {
			req.Header.Set("If-None-Match", etag)
		}
		plugin.handleDownload(rr, req)
		return rr
	}

	first := get("")
	require.Equal(t, http.StatusOK, first.Code)
	assert.Equal(t, "private, no-cache", first.Header().Get("Cache-Control"))
	etag := first.Header().Get("ETag")
	require.NotEmpty(t, etag)

	assert.Equal(t, http.StatusNotModified, get(etag).Code)

	// Access is revoked. The cached copy's validator no longer helps.
	allowed = false
	denied := get(etag)
	assert.Equal(t, http.StatusUnauthorized, denied.Code)
	assert.Equal(t, "no-store", denied.Header().Get("Cache-Control"))
	assert.Empty(t, denied.Header().Get("ETag"))
	assert.NotContains(t, denied.Body.String(), "PNG")
}

func TestValidTypeWarnings(t *testing.T) {
	t.Run("default types are quiet", func(t *testing.T) {
		assert.Empty(t, validTypeWarnings([]string{"image/jpeg", "image/png", "image/gif", "image/webp"}))
	})

	t.Run("passive additions are quiet", func(t *testing.T) {
		assert.Empty(t, validTypeWarnings([]string{"image/png", "application/pdf", "video/mp4", "application/zip"}))
	})

	t.Run("active types", func(t *testing.T) {
		for _, typ := range []string{"text/html", "text/xml", "text/plain", "application/wasm", "application/postscript", "application/octet-stream"} {
			w := validTypeWarnings([]string{"image/png", typ})
			require.Len(t, w, 1, typ)
			assert.Contains(t, w[0], "upload.validTypes allows active content")
			assert.Contains(t, w[0], typ)
		}
	})

	t.Run("types the detector never reports", func(t *testing.T) {
		for _, typ := range []string{"image/svg+xml", "text/javascript", "application/javascript", "text/css", "application/xhtml+xml", "image/avif", "application/json", "audio/basic"} {
			w := validTypeWarnings([]string{"image/png", typ})
			require.Len(t, w, 1, typ)
			assert.Contains(t, w[0], "will never match")
			assert.Contains(t, w[0], typ)
		}
	})

	t.Run("both", func(t *testing.T) {
		assert.Len(t, validTypeWarnings([]string{"text/html", "image/svg+xml"}), 2)
	})

	t.Run("Init logs them without needing a logger in the context", func(t *testing.T) {
		p := Plugin(WithBackend(NewMemBackend()), WithValidTypes("text/html", "image/svg+xml"))
		require.NoError(t, p.Init(t.Context(), &prefab.Registry{}))
	})
}

func TestValidTypesAreNormalized(t *testing.T) {
	p := Plugin(WithBackend(NewMemBackend()), WithValidTypes(" Image/PNG ", "text/html; charset=utf-8", "image/png", ""))
	p.resolveConfig()
	assert.Equal(t, []string{"image/png", "text/html"}, p.validTypes)

	_, err := p.handleUpload(newPartsRequest(filePart("file", "a", pngData())))
	require.NoError(t, err)
	_, err = p.handleUpload(newPartsRequest(filePart("file", "a", []byte(htmlPayload))))
	require.NoError(t, err)
}
