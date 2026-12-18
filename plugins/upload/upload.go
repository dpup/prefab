// Package upload provides a prefab plugin that adds an HTTP handler for
// uploading files. The handler accepts multipart/form-data, buffers the files
// in memory, and then persists them to a storage backend.
//
// # Limits
//
// Three limits bound what a single upload request can cost. All are checked
// while the request body is streamed, so a request is rejected as soon as it
// exceeds one of them:
//
//   - upload.maxMemory caps the whole request body: every file, every other
//     form field and the multipart framing. Files are held in memory until the
//     request has been validated, so this also bounds the file data one
//     request can pin (see "Memory" below). Nothing is spooled to temporary
//     files on disk.
//   - upload.maxFiles caps the number of file parts in the request, however
//     they are spread across form field names.
//   - upload.maxFileSize caps each individual file. Zero means a file may use
//     whatever upload.maxMemory leaves.
//
// A part is a file when its Content-Disposition carries a non-empty filename,
// whatever the disposition type (form-data or attachment) and whether or not
// it has a field name. The plugin does not use other parts; they are discarded
// without being buffered, and count towards upload.maxMemory. The request
// must be multipart/form-data; other multipart types are refused.
//
// A file's type is checked as soon as its first 512 bytes have arrived (that
// is all http.DetectContentType looks at), so a file of a type that is not
// allowed is rejected without the rest of it being read or buffered.
//
// # What is stored when a request fails
//
// Every file is read and validated before any is passed to the backend, so a
// request rejected by validation (a limit, a disallowed type, a malformed
// body) stores nothing. A backend failure is different: files are saved one
// after another, and if a Save fails the files of that request saved before it
// stay stored. They are not removed, because names are derived from content:
// the same bytes uploaded earlier by another request live at the same path,
// and deleting on failure could remove a file somebody else legitimately
// stored. What is left behind is therefore only ever a file the client was
// allowed to store, at the path it would have had anyway, and uploading the
// request again overwrites it with identical bytes.
//
// # Memory
//
// When the request declares its length (Content-Length, the normal case), all
// of its files are read into one buffer of that size, allocated once the first
// file has passed its type check. One request then allocates about its own
// body size, never more than upload.maxMemory plus a few kilobytes of parser
// buffers. A request without a declared length (chunked transfer encoding)
// has each file read into a buffer that doubles as data arrives. Such a
// request allocates about twice its body size in total. A buffer can end up
// twice as large as the file in it, and growing one briefly keeps the old and
// the new buffer, so the request can hold up to about two and a half times
// upload.maxMemory. Either way the buffers live until the backend has stored
// the files, and there is no limit on concurrent uploads: N concurrent
// requests can hold N times those amounts.
//
// The plugin sets no deadline for reading the body, so a client that sends
// slowly keeps its buffer for as long as the connection lives. Set
// server.readTimeout (prefab.WithReadTimeout) to bound that. Prefab does not
// set it by default because it is an absolute deadline for every request on
// the server, and would cut off large uploads on slow links and
// client-streaming calls just the same.
//
// # Stored names
//
// A file is stored at "{domain}/{folder}/{sha256 of content}{extension}". The
// hash is a plain, unsalted SHA-256, so storage is content addressed:
// identical content uploaded to the same domain and folder has the same path,
// and anyone who has the content (and knows the domain and folder) can compute
// the path. A path is not a secret or a capability. Who may read a file is
// decided by the authz check on download, and only by that.
//
// # Authorization
//
// The plugin optionally integrates with the authz plugin to enforce access
// controls. For upload, the query parameters "domain" and "folder" may be
// passed. "domain" would typically be a workspace, organization, or high-level
// grouping. "folder" might be a user id, a project id, or some other entity
// that governs upload and download rights. Authorization is decided before any
// of the request body is read.
//
// Roadmap for this plugin:
// - Support streaming (uploads and backends) to reduce memory usage.
package upload

import (
	context "context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"mime"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/dpup/prefab"
	"github.com/dpup/prefab/errors"
	"github.com/dpup/prefab/internal/config"
	"github.com/dpup/prefab/logging"
	"github.com/dpup/prefab/plugins/authz"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func init() {
	prefab.RegisterConfigKeys(
		prefab.ConfigKeyInfo{
			Key:         "upload.path",
			Description: "URL path for upload endpoint",
			Type:        "string",
			Default:     "/upload",
		},
		prefab.ConfigKeyInfo{
			Key:         "upload.downloadPrefix",
			Description: "URL prefix for download endpoints",
			Type:        "string",
			Default:     "/download",
		},
		prefab.ConfigKeyInfo{
			Key:         "upload.maxFiles",
			Description: "Maximum number of files in one upload request, counted across all form fields",
			Type:        "int",
			Default:     10,
		},
		prefab.ConfigKeyInfo{
			Key:         "upload.maxMemory",
			Description: "Maximum size in bytes of one upload request body (all files, other form fields and multipart framing); files are buffered in memory up to this size",
			Type:        "int",
			Default:     4 << 20, // 4MB
		},
		prefab.ConfigKeyInfo{
			Key:         "upload.maxFileSize",
			Description: "Maximum size in bytes of a single uploaded file; 0 means limited only by upload.maxMemory",
			Type:        "int",
			Default:     0,
		},
		prefab.ConfigKeyInfo{
			Key:         "upload.validTypes",
			Description: "Allowed MIME types for uploads",
			Type:        "[]string",
			Default:     []string{"image/jpeg", "image/png", "image/gif", "image/webp"},
		},
	)
}

const (
	// Constant name for identifying the upload plugin.
	PluginName = "upload"

	// authz action for storing files.
	SaveAction = "upload.save"

	// authz action for downloading files.
	DownloadAction = "upload.download"

	// authz object key used to scope RoleDescribers.
	ObjectKey = "upload"
)

// UploadOptions customize the configuration of the upload plugin.
type UploadOption func(*UploadPlugin)

// WithBackend configures the storage backend to use.
func WithBackend(be Backend) UploadOption {
	return func(p *UploadPlugin) {
		p.be = be
	}
}

// WithValidTypes configures the valid file types that can be uploaded.
// Overriding any values from the configuration.
func WithValidTypes(types ...string) UploadOption {
	return func(p *UploadPlugin) {
		p.validTypes = types
	}
}

// WithMaxFiles sets the maximum number of files accepted in one upload
// request, overriding upload.maxFiles. Files are counted across all form
// fields.
func WithMaxFiles(n int) UploadOption {
	return func(p *UploadPlugin) {
		p.maxFiles = n
	}
}

// WithMaxMemory sets the maximum size in bytes of one upload request body,
// overriding upload.maxMemory. The limit covers every file, every other form
// field and the multipart framing. Files are buffered in memory, so this also
// bounds what a single request can hold: about this much when the request has
// a Content-Length, more for a chunked request (see "Memory" in the package
// documentation).
func WithMaxMemory(n int64) UploadOption {
	return func(p *UploadPlugin) {
		p.maxMemory = n
	}
}

// WithMaxFileSize sets the maximum size in bytes of a single uploaded file,
// overriding upload.maxFileSize. Zero means a file is limited only by the
// request limit (upload.maxMemory). It may not exceed that limit.
func WithMaxFileSize(n int64) UploadOption {
	return func(p *UploadPlugin) {
		p.maxFileSize = n
	}
}

// Plugin returns a new UploadPlugin.
//
// Configuration is not read here. Registered defaults are only copied into
// prefab.Config by prefab.New, which runs after its arguments (including this
// call) have been evaluated, so reading config in the constructor returned
// zero values for every key not set in a file or the environment. Settings are
// resolved the first time the plugin is used (see resolveConfig); options
// passed here are applied after the configuration and so take precedence.
//
// Invalid limits are reported when the plugin is added to a server:
// prefab.WithPlugin panics, naming the config key, before any route is
// registered.
func Plugin(opts ...UploadOption) *UploadPlugin {
	return &UploadPlugin{opts: opts}
}

// UploadPlugin provides an HTTP handler for uploading files.
type UploadPlugin struct {
	// Options passed to Plugin, applied over the configuration by resolveConfig.
	opts []UploadOption
	// resolved is set once the settings below are complete. resolveMu
	// serializes the resolution itself.
	resolved  atomic.Bool
	resolveMu sync.Mutex

	// The path exposed to clients.
	uploadPath string

	// Prefix for downloading files.
	downloadPrefix string

	// Maximum number of file parts accepted in a single request.
	maxFiles int

	// Maximum size of a request body. Files are buffered in memory, so this
	// also bounds the memory used by a single request.
	maxMemory int64

	// Maximum size of one file. Zero means limited only by maxMemory.
	maxFileSize int64

	// The valid file types that can be uploaded.
	validTypes []string

	// Backend that stores the uploaded files.
	be Backend

	// Reference to the authz plugin, if available.
	az *authz.AuthzPlugin
}

// From prefab.Plugin.
func (p *UploadPlugin) Name() string {
	return PluginName
}

// From prefab.OptionalDependentPlugin.
func (p *UploadPlugin) OptDeps() []string {
	return []string{authz.PluginName}
}

// resolveConfig reads the plugin's settings from prefab.Config, then applies
// the options passed to Plugin. It takes effect once, from whichever of
// ServerOptions, Init or a handler is reached first, all of which happen after
// every package's init function has registered its config keys.
//
// The plugin only counts as resolved when every option has returned. If an
// option panics, nothing is marked as done: the next call starts again from
// the configuration and reaches the same panic, rather than carrying on with
// whichever settings happened to be applied before it. (A sync.Once would
// record the first attempt as complete and leave the plugin half configured
// for good.)
func (p *UploadPlugin) resolveConfig() {
	if p.resolved.Load() {
		return
	}
	p.resolveMu.Lock()
	defer p.resolveMu.Unlock()
	if p.resolved.Load() {
		return
	}

	// prefab.New has normally done this already. It is repeated here so the
	// registered defaults apply even when the plugin is used without a
	// server, as in tests.
	config.EnsureDefaultsLoaded(prefab.Config)

	p.uploadPath = prefab.Config.String("upload.path")
	p.downloadPrefix = prefab.Config.String("upload.downloadPrefix")
	p.maxFiles = prefab.Config.Int("upload.maxFiles")
	p.maxMemory = prefab.Config.Int64("upload.maxMemory")
	p.maxFileSize = prefab.Config.Int64("upload.maxFileSize")
	p.validTypes = prefab.Config.Strings("upload.validTypes")

	for _, opt := range p.opts {
		opt(p)
	}
	p.resolved.Store(true)
}

// validateLimits rejects limits that would either disable uploads entirely or
// not mean what they say.
func (p *UploadPlugin) validateLimits() error {
	if p.maxFiles <= 0 {
		return errors.Codef(codes.FailedPrecondition,
			"upload: upload.maxFiles must be greater than zero, got %d", p.maxFiles)
	}
	if p.maxMemory <= 0 {
		return errors.Codef(codes.FailedPrecondition,
			"upload: upload.maxMemory must be greater than zero, got %d", p.maxMemory)
	}
	if p.maxFileSize < 0 {
		return errors.Codef(codes.FailedPrecondition,
			"upload: upload.maxFileSize must not be negative, got %d", p.maxFileSize)
	}
	if p.maxFileSize > p.maxMemory {
		return errors.Codef(codes.FailedPrecondition,
			"upload: upload.maxFileSize (%d) is larger than upload.maxMemory (%d), which caps the whole request; raise upload.maxMemory or lower upload.maxFileSize",
			p.maxFileSize, p.maxMemory)
	}
	return nil
}

// From prefab.OptionProvider.
//
// Limits are validated here as well as in Init. This runs while the server is
// being built (prefab.WithPlugin), so a bad limit stops the application before
// the upload and download routes exist, in the same way as invalid server
// configuration: with a panic from prefab.New. Init only runs at Start.
func (p *UploadPlugin) ServerOptions() []prefab.ServerOption {
	p.resolveConfig()
	if err := p.validateLimits(); err != nil {
		panic("prefab: invalid upload plugin configuration: " + err.Error())
	}
	return []prefab.ServerOption{
		prefab.WithJSONHandler(p.uploadPath, p.handleUpload),
		prefab.WithHTTPHandlerFunc(p.getDownloadPrefix(), p.handleDownload),
	}
}

// From prefab.InitializablePlugin.
func (p *UploadPlugin) Init(ctx context.Context, r *prefab.Registry) error {
	p.resolveConfig()
	if err := p.validateLimits(); err != nil {
		return err
	}
	if az := r.Get(authz.PluginName); az != nil {
		p.az = az.(*authz.AuthzPlugin)
		// Register an object fetcher that just passes on the folder name to the
		// role describer.
		p.az.RegisterObjectFetcher(ObjectKey, authz.ObjectFetcherFn(func(ctx context.Context, folder any) (any, error) {
			return folder, nil
		}))
	}
	if p.be == nil {
		return errors.NewC("upload: no backend configured", codes.Internal)
	}
	return nil
}

// Handles the multipart form data and forwards to the upload service.
func (p *UploadPlugin) handleUpload(r *http.Request) (any, error) {
	p.resolveConfig()
	if r.Method != http.MethodPost {
		return nil, errors.NewC("upload: method not allowed", codes.Unimplemented)
	}
	if r.URL.Path != p.uploadPath {
		return nil, errors.NewC("upload: path not allowed", codes.InvalidArgument)
	}

	ctx := r.Context()

	// domain and folder become path components and the authorization scope, so
	// each must be a single, literal path segment. Validate before authorizing:
	// otherwise the scope that is checked is not the location that is written.
	domain := queryParam(r, "domain")
	folder := queryParam(r, "folder")
	if err := validatePathSegments(domain, folder); err != nil {
		return nil, err
	}

	// If authz plugin is configured, use it to verify access to the upload.
	// Otherwise we assume the upload endpoint is protected by other middleware or
	// WAFs or some such.
	if p.az != nil {
		err := p.az.Authorize(ctx, authz.AuthorizeParams{
			ObjectKey:     ObjectKey,
			Action:        SaveAction,
			ObjectID:      folder,
			Scope:         authz.Scope(domain),
			DefaultEffect: authz.Deny,
			Info:          "Upload",
		})
		if err != nil {
			return nil, err
		}
	}

	// Nothing above this line reads the request body: a caller who is not
	// allowed to upload costs no more than their request headers.

	// Read and validate every file before storing any of them, so a request
	// that fails validation leaves nothing behind in the backend.
	files, err := p.readUploads(r)
	if err != nil {
		return nil, err
	}

	// Files are saved in order. If the backend fails part-way, the files
	// already saved stay: paths are derived from content, so a file at one of
	// them may equally have been stored by an earlier request, and deleting it
	// here could destroy that. See "What is stored when a request fails" in the
	// package documentation.
	resp := &UploadResponse{}
	for _, file := range files {
		hash := sha256.New()
		hash.Write(file.data)
		path := fmt.Sprintf("%s/%s/%s%s", domain, folder, hex.EncodeToString(hash.Sum(nil)), file.ext)

		if err := p.be.Save(path, file.data); err != nil {
			return nil, clientSafeError(ctx, err, "upload: error saving file")
		}

		resp.Files = append(resp.Files, &UploadedFile{
			OriginalName: file.name,
			UploadPath:   path,
		})
	}

	logging.Infow(ctx, "upload: files uploaded", "files", resp.Files)
	return resp, nil
}

// canonicalExtensions maps content types to a stable, preferred file
// extension. mime.ExtensionsByType returns extensions in an order that depends
// on the host's mime database (e.g. "image/jpeg" may resolve to ".jfif" before
// ".jpg"), which makes generated upload paths non-deterministic across
// environments. Pinning the common types keeps stored paths stable.
var canonicalExtensions = map[string]string{
	"image/jpeg": ".jpg",
	"image/png":  ".png",
	"image/gif":  ".gif",
	"image/webp": ".webp",
}

// canonicalExtension returns a deterministic file extension for the given
// content type. Known types use a pinned extension; anything else falls back to
// the first extension reported by the mime package.
func canonicalExtension(contentType string) (string, error) {
	if ext, ok := canonicalExtensions[contentType]; ok {
		return ext, nil
	}
	exts, err := mime.ExtensionsByType(contentType)
	if err != nil || len(exts) == 0 {
		return "", errors.NewC("upload: error detecting file type", codes.InvalidArgument)
	}
	return exts[0], nil
}

// uploadedFile is one validated file part of an upload request.
type uploadedFile struct {
	// File name supplied by the client. Reported back, never used in a path.
	name string
	data []byte
	// Extension derived from the detected content type, including the dot.
	ext string
}

// sniffLen is how much of a file http.DetectContentType considers.
const sniffLen = 512

// fileStore hands out the memory that a request's files are read into.
//
// When the request declares its length, every file is appended to one buffer
// of that size: file content is a subset of the body, so the buffer is never
// outgrown and the request costs one allocation of about its own size. Without
// a declared length each file gets its own buffer, which grows as it is read.
type fileStore struct {
	// Declared length of the request body, or 0 if it is unknown.
	size int
	buf  []byte
}

// next returns an empty slice to append the next file to.
func (s *fileStore) next() []byte {
	if s.size == 0 {
		return nil
	}
	if s.buf == nil {
		s.buf = make([]byte, 0, s.size)
	}
	return s.buf[len(s.buf):]
}

// keep records that data, which was appended to the slice returned by next,
// is now in use, and returns it with its capacity clipped so that the files of
// one request can never be appended into one another.
func (s *fileStore) keep(data []byte) []byte {
	// If data still fits the shared buffer it was written there. (It did not
	// fit only if the client sent more than it declared, which the HTTP server
	// does not allow; append then moved the file to an array of its own.)
	if s.buf != nil && len(data) <= cap(s.buf)-len(s.buf) {
		s.buf = s.buf[:len(s.buf)+len(data)]
	}
	return data[:len(data):len(data)]
}

// readUploads streams the multipart request body and returns its file parts.
//
// The body is read part by part rather than with http.Request's
// ParseMultipartForm, which buffers the entire form (spilling to temporary
// files) before the caller can inspect it. Streaming lets each limit reject the
// request at the earliest point:
//
//   - the body as a whole is capped at maxMemory, and a declared
//     Content-Length above that is refused before anything is read;
//   - the file count is checked when a file part's headers arrive, before its
//     content is read;
//   - each file's type is checked when its first 512 bytes have arrived,
//     before the rest is read or any buffer is allocated for it;
//   - each file is read through a limit, so at most one byte more than the
//     per-file limit is ever buffered for it.
//
// A part is a file if its Content-Disposition carries a non-empty filename,
// whatever the disposition type and whatever its form field name. Other parts
// are drained without being buffered.
func (p *UploadPlugin) readUploads(r *http.Request) ([]uploadedFile, error) {
	// http.Request.MultipartReader also accepts multipart/mixed. Browsers and
	// HTTP clients send form uploads as multipart/form-data, and that is all
	// this endpoint has ever accepted.
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "multipart/form-data" {
		return nil, errors.NewC("upload: request is not multipart/form-data", codes.InvalidArgument).
			WithHTTPStatusCode(http.StatusUnsupportedMediaType)
	}

	if r.ContentLength > p.maxMemory {
		return nil, p.requestTooLarge()
	}
	r.Body = http.MaxBytesReader(nil, r.Body, p.maxMemory)

	mr, err := r.MultipartReader()
	if err != nil {
		return nil, errors.NewC("upload: request is not multipart/form-data: "+err.Error(), codes.InvalidArgument).
			WithHTTPStatusCode(http.StatusUnsupportedMediaType)
	}

	fileLimit := p.maxMemory
	if p.maxFileSize > 0 && p.maxFileSize < fileLimit {
		fileLimit = p.maxFileSize
	}

	store := &fileStore{}
	if r.ContentLength > 0 {
		store.size = int(r.ContentLength) // at most maxMemory, checked above
	}

	var files []uploadedFile
	for {
		part, err := mr.NextPart()
		// Only a bare io.EOF marks the end of the form. A body that stops in
		// the middle of a boundary surfaces as an error wrapping io.EOF, which
		// errors.Is would mistake for a complete, shorter upload.
		if err == io.EOF { //nolint:errorlint // see above
			break
		}
		if err != nil {
			return nil, p.bodyReadError(err)
		}

		name := part.FileName()
		if name == "" {
			// Not a file. The plugin has no use for other form fields.
			if _, err := io.Copy(io.Discard, part); err != nil {
				return nil, p.bodyReadError(err)
			}
			continue
		}

		if len(files) >= p.maxFiles {
			return nil, errors.Codef(codes.InvalidArgument,
				"upload: too many files uploaded, the limit is %d per request", p.maxFiles)
		}

		file, err := p.readFilePart(part, name, fileLimit, store)
		if err != nil {
			return nil, err
		}
		files = append(files, file)
	}

	if len(files) == 0 {
		return nil, errors.NewC("upload: no files uploaded", codes.InvalidArgument)
	}
	return files, nil
}

// readFilePart reads one file part into memory taken from store.
//
// The type is detected from the content. The client's filename and the part's
// Content-Type header are not consulted. Detection only looks at the first
// sniffLen bytes, so those are read first, into a small buffer of their own,
// and a file of the wrong type is refused there: the rest of it is not read,
// and nothing of the request's size is allocated for it. The remainder is read
// through limit, refusing the file once it exceeds it.
func (p *UploadPlugin) readFilePart(part io.Reader, name string, limit int64, store *fileStore) (uploadedFile, error) {
	head := make([]byte, 0, sniffLen)
	complete := false
	for len(head) < sniffLen && !complete {
		n, err := part.Read(head[len(head):sniffLen])
		head = head[:len(head)+n]
		// A bare io.EOF is the end of the part. A body that ends inside the
		// part is reported as io.ErrUnexpectedEOF and must stay an error.
		if err == io.EOF {
			complete = true
		} else if err != nil {
			return uploadedFile{}, p.bodyReadError(err)
		}
	}
	if int64(len(head)) > limit {
		return uploadedFile{}, p.fileTooLarge(limit)
	}

	contentType := http.DetectContentType(head)
	if strings.Contains(contentType, ";") {
		contentType = strings.Split(contentType, ";")[0]
	}
	if !slices.Contains(p.validTypes, contentType) {
		return uploadedFile{}, errors.NewC("upload: invalid file type: "+contentType, codes.InvalidArgument)
	}
	ext, err := canonicalExtension(contentType)
	if err != nil {
		return uploadedFile{}, err
	}

	data := append(store.next(), head...)
	for !complete {
		if int64(len(data)) > limit {
			return uploadedFile{}, p.fileTooLarge(limit)
		}
		if len(data) == cap(data) {
			// Not reached when the request declared its length, because store
			// sized the buffer for the whole body. Otherwise double, up to the
			// most this file may occupy. (append would grow large buffers in
			// steps of a quarter and copy the file several times over.)
			grown := make([]byte, len(data), growCap(cap(data), limit))
			copy(grown, data)
			data = grown
		}
		// One byte beyond the limit is enough to know the file is too large.
		room := data[len(data):cap(data)]
		if most := limit + 1 - int64(len(data)); int64(len(room)) > most {
			room = room[:most]
		}
		n, err := part.Read(room)
		data = data[:len(data)+n]
		if err == io.EOF { // bare io.EOF only, as above
			complete = true
		} else if err != nil {
			return uploadedFile{}, p.bodyReadError(err)
		}
	}
	if int64(len(data)) > limit {
		return uploadedFile{}, p.fileTooLarge(limit)
	}

	return uploadedFile{name: name, data: store.keep(data), ext: ext}, nil
}

// growCap returns the capacity to grow a file buffer of capacity n to: twice
// as much, but no more than is needed to hold a file of limit bytes plus the
// one byte that shows it is over the limit.
func growCap(n int, limit int64) int {
	n = max(2*n, 4096)
	if int64(n) > limit+1 {
		return int(limit + 1)
	}
	return n
}

func (p *UploadPlugin) fileTooLarge(limit int64) error {
	return errors.NewC(
		fmt.Sprintf("upload: file too large, the limit is %d bytes per file", limit), codes.InvalidArgument).
		WithHTTPStatusCode(http.StatusRequestEntityTooLarge)
}

func (p *UploadPlugin) requestTooLarge() error {
	return errors.NewC(
		fmt.Sprintf("upload: request body too large, the limit is %d bytes per request", p.maxMemory), codes.InvalidArgument).
		WithHTTPStatusCode(http.StatusRequestEntityTooLarge)
}

// bodyReadError converts an error from reading the request body into a client
// error, distinguishing a body over the size limit from a malformed one.
func (p *UploadPlugin) bodyReadError(err error) error {
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		return p.requestTooLarge()
	}
	return errors.NewC("upload: malformed multipart body: "+err.Error(), codes.InvalidArgument)
}

func (p *UploadPlugin) handleDownload(w http.ResponseWriter, r *http.Request) {
	p.resolveConfig()
	if r.Method != http.MethodGet {
		writeTextError(w, r, errors.NewC("upload: method not allowed", codes.Unimplemented))
		return
	}
	if !strings.HasPrefix(r.URL.Path, p.getDownloadPrefix()) {
		writeTextError(w, r, errors.NewC("upload: path not allowed", codes.InvalidArgument))
		return
	}

	filePath := r.URL.Path[len(p.getDownloadPrefix()):]
	parts := strings.Split(filePath, "/")
	if len(parts) != 3 {
		writeTextError(w, r, errors.NewC("upload: invalid file path", codes.InvalidArgument))
		return
	}
	// http.ServeMux normally cleans ".." out of the URL path, but don't rely on
	// it: every segment must be a single, literal path component.
	if err := validatePathSegments(parts...); err != nil {
		writeTextError(w, r, err)
		return
	}

	if p.az != nil {
		err := p.az.Authorize(r.Context(), authz.AuthorizeParams{
			ObjectKey:     ObjectKey,
			Action:        DownloadAction,
			ObjectID:      parts[1],
			Scope:         authz.Scope(parts[0]),
			DefaultEffect: authz.Deny,
			Info:          "Upload",
		})
		if err != nil {
			writeTextError(w, r, err)
			return
		}
	}

	data, err := p.be.Get(filePath)
	if err != nil {
		writeTextError(w, r, clientSafeError(r.Context(), err, "upload: error reading file"))
		return
	}

	logging.Infow(r.Context(), "upload: downloading file", "file", filePath)
	w.Header().Set("Content-Type", mime.TypeByExtension(filePath))
	w.Write(data)
}

func (p *UploadPlugin) getDownloadPrefix() string {
	if strings.HasSuffix(p.downloadPrefix, "/") {
		return p.downloadPrefix
	}
	return p.downloadPrefix + "/"
}

func writeTextError(w http.ResponseWriter, r *http.Request, err error) {
	logging.Errorw(r.Context(), "upload: error", "error", err)

	w.Header().Set("Content-Type", "text/plain")
	w.WriteHeader(errors.HTTPStatusCode(err))
	w.Write([]byte(err.Error()))
}

// maxPathSegmentBytes is the longest path segment accepted. It matches the
// file name limit of common filesystems, so over-long names are rejected here
// rather than surfacing as an OS error.
const maxPathSegmentBytes = 255

// validatePathSegments checks that each segment is safe to use as exactly one
// component of a storage path, and names the same location on every OS:
//
//   - not empty, ".", or "..", and no longer than maxPathSegmentBytes;
//   - no path separators of either style;
//   - no control characters (they corrupt logs and response bodies);
//   - no trailing dot or space, which Windows silently strips, so that the
//     authorized scope cannot differ from the directory written.
func validatePathSegments(segments ...string) error {
	for _, s := range segments {
		if !validPathSegment(s) {
			return errors.NewC("upload: invalid file path", codes.InvalidArgument)
		}
	}
	return nil
}

func validPathSegment(s string) bool {
	if s == "" || s == "." || s == ".." || len(s) > maxPathSegmentBytes {
		return false
	}
	if strings.HasSuffix(s, ".") || strings.HasSuffix(s, " ") {
		return false
	}
	for _, r := range s {
		if r == '/' || r == '\\' || r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// clientSafeError passes through errors that were written for the client
// (invalid argument, not found) and replaces anything else with a generic
// message. Raw OS errors include the absolute storage path, which belongs in
// the server log and not in a response body.
func clientSafeError(ctx context.Context, err error, msg string) error {
	switch status.Code(err) {
	case codes.InvalidArgument, codes.NotFound:
		return err
	}
	logging.Errorw(ctx, msg, "error", err)
	return errors.NewC(msg, codes.Internal)
}

func queryParam(r *http.Request, key string) string {
	v := r.URL.Query().Get(key)
	if v != "" {
		return v
	}
	return "-"
}
