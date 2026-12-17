package upload

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"mime"
	"net/http"
	"path"
	"slices"
	"strings"

	"github.com/dpup/prefab/errors"
	"google.golang.org/grpc/codes"
)

// This file holds the plugin's own, fixed tables of content types. Nothing
// here consults the host's MIME database (the mime package reads
// /etc/mime.types, the registry, and so on), which differs between operating
// systems and can be changed by whoever administers the machine. The same
// file therefore gets the same stored extension and the same response headers
// everywhere.

// storedExtensions maps a detected content type to the extension a file of
// that type is stored under. It covers every type http.DetectContentType can
// report, which is the only source of an upload's type, and nothing else: a
// type that is not a key here can never be uploaded, and Init warns about any
// such entry in upload.validTypes. (A test detects a sample of every key.)
var storedExtensions = map[string]string{
	"image/jpeg":   ".jpg",
	"image/png":    ".png",
	"image/gif":    ".gif",
	"image/webp":   ".webp",
	"image/bmp":    ".bmp",
	"image/x-icon": ".ico",

	"audio/aiff":      ".aiff",
	"audio/midi":      ".mid",
	"audio/mpeg":      ".mp3",
	"audio/wave":      ".wav",
	"application/ogg": ".ogg",
	"video/avi":       ".avi",
	"video/mp4":       ".mp4",
	"video/webm":      ".webm",

	"application/pdf":        ".pdf",
	"application/postscript": ".ps",
	"text/plain":             ".txt",
	"text/html":              ".html",
	"text/xml":               ".xml",

	"font/ttf":                      ".ttf",
	"font/otf":                      ".otf",
	"font/collection":               ".ttc",
	"font/woff":                     ".woff",
	"font/woff2":                    ".woff2",
	"application/vnd.ms-fontobject": ".eot",

	"application/x-gzip":           ".gz",
	"application/zip":              ".zip",
	"application/x-rar-compressed": ".rar",
	"application/wasm":             ".wasm",

	// Anything the detector does not recognise.
	"application/octet-stream": ".bin",
}

// inlineTypes maps the extension of a stored file to the content type it is
// served with when the browser is allowed to display it in place. Only raster
// image formats are listed: a browser decodes them as pixels and nothing in
// them can run script, whatever else the bytes might also be.
//
// The extra JPEG spellings are extensions that earlier versions could store,
// because they asked the host's MIME database for an extension.
//
// The list is fixed. There is no option to serve further types inline (PDF,
// say) in this release: each addition is a judgement about what a browser will
// do with attacker-supplied bytes on the application's origin.
var inlineTypes = map[string]string{
	".jpg":  "image/jpeg",
	".jpeg": "image/jpeg",
	".jpe":  "image/jpeg",
	".jfif": "image/jpeg",
	".png":  "image/png",
	".gif":  "image/gif",
	".webp": "image/webp",
	".bmp":  "image/bmp",
	".ico":  "image/x-icon",
}

// attachmentTypes maps the extension of a stored file to the content type it
// is served with as a download (Content-Disposition: attachment). These types
// are inert when a page loads them as a subresource, so naming the real type
// is safe and lets a page that embeds them (<audio>, <video>, a font face)
// keep working: Content-Disposition only affects navigations.
//
// Types that a browser can execute or that can carry script are deliberately
// absent, and so fall back to application/octet-stream: HTML, XML (which
// includes SVG and XHTML), JavaScript, CSS, WebAssembly and PostScript. A
// download does not need the real type, and withholding it means such a file
// cannot be used as a script, style sheet or document from the application's
// origin by any route.
var attachmentTypes = map[string]string{
	".pdf":   "application/pdf",
	".txt":   "text/plain; charset=utf-8",
	".aiff":  "audio/aiff",
	".mid":   "audio/midi",
	".mp3":   "audio/mpeg",
	".wav":   "audio/wave",
	".ogg":   "application/ogg",
	".avi":   "video/avi",
	".mp4":   "video/mp4",
	".webm":  "video/webm",
	".ttf":   "font/ttf",
	".otf":   "font/otf",
	".ttc":   "font/collection",
	".woff":  "font/woff",
	".woff2": "font/woff2",
	".eot":   "application/vnd.ms-fontobject",
	".gz":    "application/x-gzip",
	".zip":   "application/zip",
	".rar":   "application/x-rar-compressed",
}

const (
	octetStream = "application/octet-stream"

	// downloadCSP is sent with every download. If a browser does end up
	// treating the response as a document (despite the fixed type, nosniff and
	// Content-Disposition), it may not load anything and runs in a sandbox with
	// a unique origin: no script, no forms, no access to the application's
	// cookies or storage.
	downloadCSP = "default-src 'none'; sandbox"

	// defaultDownloadCacheControl is sent with successful downloads unless
	// upload.downloadCacheControl says otherwise.
	//
	// "private" keeps the file out of shared caches (proxies, CDNs), which do
	// not know who is allowed to read it. "no-cache" lets the browser keep its
	// copy but makes it ask the server before every use. That request passes
	// through the authorization check again, so a user who has lost access (or
	// logged out) gets an error instead of the cached file, while a user who
	// still has access gets a 304 with no body.
	//
	// Paths are content-addressed, so "immutable" with a long max-age would be
	// correct for the bytes, but it would let a browser keep showing a file
	// without the server ever being asked again. That is the right choice
	// only for files anyone may read, which the plugin cannot know, so it is
	// left to the application. "no-store" would be stricter still, at the
	// price of transferring every file in full on every view; revalidation
	// gives the same access guarantee for the server's part without that cost.
	defaultDownloadCacheControl = "private, no-cache"
)

// activeTypeNotes lists content types that are risky to accept, with the
// reason. They are still served safely by this plugin, but the stored bytes
// are dangerous for anything else that serves them (a CDN or bucket pointed at
// the same storage, a static file server, a user opening the download).
var activeTypeNotes = map[string]string{
	"text/html":                "HTML documents run script",
	"text/xml":                 "XML includes SVG and XHTML, which run script",
	"application/xml":          "XML includes SVG and XHTML, which run script",
	"application/xhtml+xml":    "XHTML documents run script",
	"image/svg+xml":            "SVG documents run script",
	"text/javascript":          "JavaScript",
	"application/javascript":   "JavaScript",
	"text/css":                 "style sheets can exfiltrate page content",
	"application/wasm":         "WebAssembly is executable code",
	"application/postscript":   "PostScript is a programming language",
	"text/plain":               "everything textual without a signature is detected as text/plain, including JavaScript, CSS and SVG or HTML fragments",
	"application/octet-stream": "this accepts any file the detector does not recognise",
}

// normalizeTypes lower-cases and trims configured content types and drops any
// parameters, so that "Image/PNG " and "text/html; charset=utf-8" match what
// the detector reports.
func normalizeTypes(types []string) []string {
	out := make([]string, 0, len(types))
	for _, t := range types {
		t, _, _ = strings.Cut(t, ";")
		t = strings.ToLower(strings.TrimSpace(t))
		if t != "" && !slices.Contains(out, t) {
			out = append(out, t)
		}
	}
	return out
}

// detectContentType reports the type of an uploaded file from its content
// alone. The client's filename and the part's Content-Type header are not
// consulted: both are chosen by the uploader.
func detectContentType(data []byte) string {
	t, _, _ := strings.Cut(http.DetectContentType(data), ";")
	return strings.ToLower(strings.TrimSpace(t))
}

// storedExtension returns the extension for a detected content type.
func storedExtension(contentType string) string {
	if ext, ok := storedExtensions[contentType]; ok {
		return ext
	}
	return storedExtensions[octetStream]
}

// downloadHeaders decides how the stored file with the given name is served:
// its Content-Type and Content-Disposition. The decision depends only on the
// file's extension and the tables above.
func downloadHeaders(name string) (contentType, disposition string) {
	ext := strings.ToLower(path.Ext(name))
	filename := safeFilename(name)

	if t, ok := inlineTypes[ext]; ok {
		return t, mime.FormatMediaType("inline", map[string]string{"filename": filename})
	}
	t, ok := attachmentTypes[ext]
	if !ok {
		t = octetStream
	}
	return t, mime.FormatMediaType("attachment", map[string]string{"filename": filename})
}

// safeFilename returns a name that is safe to put in a Content-Disposition
// header and to save to disk on any platform: ASCII letters, digits, '.', '-'
// and '_' only, not starting with a dot, and of bounded length. Stored names
// are a hex digest plus an extension, so this changes nothing for files
// written by this plugin; it matters for backends populated by other means.
func safeFilename(name string) string {
	const maxLen = 100
	var b strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	s := strings.TrimLeft(b.String(), ".")
	if len(s) > maxLen {
		// Keep the end, which carries the extension.
		s = s[len(s)-maxLen:]
		s = strings.TrimLeft(s, ".")
	}
	if s == "" {
		return "download"
	}
	return s
}

// nameETag returns the entity tag for a stored file from its name alone, or
// "" if the name does not have the form this plugin gives its files: the
// SHA-256 of the content as 64 lower-case hex digits, plus an extension. The
// name then identifies the bytes, which makes it a strong validator that is
// known before the file has been read.
func nameETag(name string) string {
	stem := strings.TrimSuffix(name, path.Ext(name))
	if len(stem) != sha256.Size*2 {
		return ""
	}
	for _, c := range []byte(stem) {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return ""
		}
	}
	return `"` + stem + `"`
}

// contentETag returns a strong entity tag for the data. It is used for files
// whose name is not a content hash (a backend populated by other means), and
// gives the same tag nameETag gives a file stored by this plugin.
func contentETag(data []byte) string {
	sum := sha256.Sum256(data)
	return `"` + hex.EncodeToString(sum[:]) + `"`
}

// ifNoneMatchNames reports whether the request's If-None-Match header lists
// etag. Weak comparison is used, as the header requires. "*" is deliberately
// not treated as a match here: it means "any existing representation", which
// cannot be answered without looking the file up.
func ifNoneMatchNames(r *http.Request, etag string) bool {
	for _, line := range r.Header.Values("If-None-Match") {
		for candidate := range strings.SplitSeq(line, ",") {
			candidate = strings.TrimPrefix(strings.TrimSpace(candidate), "W/")
			if candidate == etag {
				return true
			}
		}
	}
	return false
}

// validateCacheControl checks a configured Cache-Control value for downloads.
func validateCacheControl(v string) error {
	if strings.TrimSpace(v) == "" {
		return errors.Codef(codes.FailedPrecondition,
			"upload: upload.downloadCacheControl must not be empty; the default is %q", defaultDownloadCacheControl)
	}
	for _, c := range []byte(v) {
		if c < 0x20 || c > 0x7e {
			return errors.Codef(codes.FailedPrecondition,
				"upload: upload.downloadCacheControl must be printable ASCII, got %q", v)
		}
	}
	return nil
}

// cacheControlWarning returns a startup warning when downloads are access
// controlled but the configured Cache-Control lets shared caches keep them.
func cacheControlWarning(v string, accessControlled bool) string {
	if !accessControlled {
		return ""
	}
	for directive := range strings.SplitSeq(strings.ToLower(v), ",") {
		name, _, _ := strings.Cut(strings.TrimSpace(directive), "=")
		if name == "private" || name == "no-store" {
			return ""
		}
	}
	return fmt.Sprintf("upload: downloads are authorized by the authz plugin, but upload.downloadCacheControl is %q, "+
		"which has neither \"private\" nor \"no-store\": a proxy or CDN may store a file and serve it to people who were never authorized. "+
		"Use a value that includes \"private\" unless every file may be read by anyone.", v)
}
