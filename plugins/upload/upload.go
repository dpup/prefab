// Package upload provides a prefab plugin that adds an HTTP handler for
// uploading files. The handler accepts multipart form data, buffers the file
// in memory, and then persists the file to a storage backend.
//
// Files are stored using a salted hash of their contents. This means the file
// is content addressable, but not guessable by someone without the salt.
//
// The plugin optionally integrates with the authz plugin to enforce access
// controls. For upload, the query parameters "domain" and "folder" may be
// passed. "domain" would typically be a workspace, organization, or high-level
// grouping. "folder" might be a user id, a project id, or some other entity
// that governs upload and download rights.
//
// Roadmap for this plugin:
// - Support streaming (uploads and backends) to reduce memory usage.
package upload

import (
	"bytes"
	context "context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"slices"
	"strings"

	"github.com/dpup/prefab"
	"github.com/dpup/prefab/errors"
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
			Description: "Maximum number of files per upload",
			Type:        "int",
			Default:     10,
		},
		prefab.ConfigKeyInfo{
			Key:         "upload.maxMemory",
			Description: "Maximum memory for file uploads in bytes",
			Type:        "int",
			Default:     4 << 20, // 4MB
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

// Plugin returns a new UploadPlugin.
func Plugin(opts ...UploadOption) *UploadPlugin {
	p := &UploadPlugin{
		uploadPath:     prefab.Config.String("upload.path"),
		downloadPrefix: prefab.Config.String("upload.downloadPrefix"),
		maxFiles:       prefab.Config.Int("upload.maxFiles"),
		maxMemory:      prefab.Config.Int64("upload.maxMemory"),
		validTypes:     prefab.Config.Strings("upload.validTypes"),
	}
	for _, opt := range opts {
		opt(p)
	}
	return p
}

// UploadPlugin provides an HTTP handler for uploading files.
type UploadPlugin struct {
	// The path exposed to clients.
	uploadPath string

	// Prefix for downloading files.
	downloadPrefix string

	// Maximum number of distinct items that can be uploaded at once.
	maxFiles int

	// The maximum memory to use for buffering all files in a single request.
	maxMemory int64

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

// From prefab.OptionProvider.
func (p *UploadPlugin) ServerOptions() []prefab.ServerOption {
	return []prefab.ServerOption{
		prefab.WithJSONHandler(p.uploadPath, p.handleUpload),
		prefab.WithHTTPHandlerFunc(p.getDownloadPrefix(), p.handleDownload),
	}
}

// From prefab.InitializablePlugin.
func (p *UploadPlugin) Init(ctx context.Context, r *prefab.Registry) error {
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

	if err := p.validateUploadRequest(r); err != nil {
		return nil, err
	}

	resp := &UploadResponse{}

	for _, files := range r.MultipartForm.File {
		for _, file := range files {
			data, err := p.readFile(file)
			if err != nil {
				return nil, err
			}

			contentType := http.DetectContentType(data)
			if strings.Contains(contentType, ";") {
				contentType = strings.Split(contentType, ";")[0]
			}
			if !slices.Contains(p.validTypes, contentType) {
				return nil, errors.NewC("upload: invalid file type: "+contentType, codes.InvalidArgument)
			}

			ext, err := canonicalExtension(contentType)
			if err != nil {
				return nil, err
			}

			hash := sha256.New()
			hash.Write(data)
			path := fmt.Sprintf("%s/%s/%s%s", domain, folder, hex.EncodeToString(hash.Sum(nil)), ext)

			if err := p.be.Save(path, data); err != nil {
				return nil, clientSafeError(ctx, err, "upload: error saving file")
			}

			resp.Files = append(resp.Files, &UploadedFile{
				OriginalName: file.Filename,
				UploadPath:   path,
			})
		}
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

func (p *UploadPlugin) validateUploadRequest(r *http.Request) error {
	// Limit request body size.
	r.Body = http.MaxBytesReader(nil, r.Body, p.maxMemory)

	// Allow parsing of entire request body in memory.
	if err := r.ParseMultipartForm(p.maxMemory); err != nil {
		return errors.NewC(err, codes.InvalidArgument)
	}

	if r.MultipartForm == nil || len(r.MultipartForm.File) == 0 {
		return errors.NewC("upload: no files uploaded", codes.InvalidArgument)
	}

	if len(r.MultipartForm.File) > p.maxFiles {
		return errors.NewC("upload: too many files uploaded", codes.InvalidArgument)
	}

	return nil
}

func (*UploadPlugin) readFile(file *multipart.FileHeader) ([]byte, error) {
	f, err := file.Open()
	if err != nil {
		return nil, errors.WrapPrefix(err, "upload: error opening file", 0)
	}
	defer f.Close()

	buf := bytes.NewBuffer(nil)
	if _, err := io.Copy(buf, f); err != nil {
		return nil, errors.WrapPrefix(err, "upload: error reading file", 0)
	}

	return buf.Bytes(), nil
}

func (p *UploadPlugin) handleDownload(w http.ResponseWriter, r *http.Request) {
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
