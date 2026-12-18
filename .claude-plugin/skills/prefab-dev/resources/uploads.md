# File Uploads

The upload plugin provides HTTP endpoints for uploading and downloading files with optional authorization.

## Setup

```go
import (
    "github.com/dpup/prefab"
    "github.com/dpup/prefab/plugins/upload"
)

s := prefab.New(
    prefab.WithPlugin(upload.Plugin(
        upload.WithBackend(myBackend),
    )),
)
```

## Configuration

Via YAML:
```yaml
upload:
  path: /upload
  downloadPrefix: /download
  maxFiles: 10        # files per request
  maxMemory: 4194304  # bytes per request (4MB)
  maxFileSize: 0      # bytes per file; 0 = limited only by maxMemory
  downloadCacheControl: "private, no-cache"  # see Caching
  validTypes:
    - image/jpeg
    - image/png
    - image/gif
    - image/webp
```

Via functional options (these take precedence over configuration):
```go
upload.Plugin(
    upload.WithBackend(backend),
    upload.WithValidTypes("image/jpeg", "image/png", "application/pdf"),
    upload.WithMaxFiles(5),
    upload.WithMaxMemory(16 << 20),
    upload.WithMaxFileSize(8 << 20),
    upload.WithDownloadCacheControl("private, no-cache"),
)
```

All keys have registered defaults (the values shown above), which apply when
neither a config file, the environment nor an option sets them.

## Limits

Each upload request is bounded by three limits. They are enforced while the
request body is streamed, so an over-limit request is rejected as soon as the
limit is crossed. A request rejected by validation (a limit, a disallowed type,
a malformed body) stores nothing; see
[What is stored when a request fails](#what-is-stored-when-a-request-fails) for
backend failures.

| Key | Default | What it bounds |
| --- | --- | --- |
| `upload.maxMemory` | 4 MiB | The whole request body: all files, all other form fields and the multipart framing. Uploaded files are buffered in memory before being passed to the backend, so this also bounds the file data one request can hold (see [Memory and slow clients](#memory-and-slow-clients)). Nothing is written to temporary files. |
| `upload.maxFiles` | 10 | The number of file parts in the request. Files are counted individually, whether they share one form field name or use several. |
| `upload.maxFileSize` | 0 | The size of each file. `0` means no separate per-file limit: one file may use whatever `maxMemory` leaves. Must not be larger than `maxMemory`. |

Details worth knowing:

- The request must be `multipart/form-data`. Anything else, including
  `multipart/mixed`, is refused with 415 before the body is read.
- A part is treated as a file when its `Content-Disposition` has a non-empty
  `filename`, whatever the disposition type (`form-data` or `attachment`) and
  whether or not it has a field `name`. Every such part counts towards
  `maxFiles` and is validated and stored. Other parts (ordinary form fields,
  file inputs left empty, which browsers send with `filename=""`, parts with
  no or an unparseable `Content-Disposition`) are not used by the plugin; they
  are discarded without being buffered, but their bytes count towards
  `maxMemory`.
- A file's type is checked as soon as its first 512 bytes have arrived (all
  that type detection looks at). A file of a type that is not allowed is
  refused there, without the rest of it being read or buffered.
- When authz is installed, authorization is decided before any of the body is
  read.
- To accept larger files, raise `maxMemory` (and `maxFileSize` if you set
  one), and read [Memory and slow clients](#memory-and-slow-clients) first.
- A request whose `Content-Length` already exceeds `maxMemory` is refused
  before any of the body is read.
- The server refuses to start if `maxFiles` or `maxMemory` is zero or negative,
  or if `maxFileSize` is negative or larger than `maxMemory`: `prefab.New`
  panics with a message naming the key, before the routes are registered.
- These are per-request limits. The plugin has no per-user or per-folder
  quota; if you need one, enforce it in your authz policy, a rate limiter in
  front of the endpoint, or the storage backend.

Errors:

| Condition | HTTP status | Message |
| --- | --- | --- |
| More than `maxFiles` files | 400 | `upload: too many files uploaded, the limit is N per request` |
| A file larger than the per-file limit | 413 | `upload: file too large, the limit is N bytes per file` |
| Body larger than `maxMemory` | 413 | `upload: request body too large, the limit is N bytes per request` |
| A file whose detected type is not in `validTypes` | 400 | `upload: invalid file type: <type>` |
| No file parts | 400 | `upload: no files uploaded` |
| `Content-Type` is not `multipart/form-data` | 415 | `upload: request is not multipart/form-data` |
| The backend failed to store a file | 500 | `upload: error saving file` |

All of the 4xx responses above carry the gRPC code `InvalidArgument` in the
JSON body.

### What is stored when a request fails

All files of a request are read and validated before any is passed to the
backend, so a request rejected by validation stores nothing.

A backend failure is different. Files are saved one after another; if saving
the third of five fails, the request fails with 500 and the first two **stay
stored**. They are not rolled back, deliberately: names are derived from
content (see [File Naming](#file-naming)), so the same bytes uploaded earlier
by another request live at the same path, and deleting on failure could remove
a file that an earlier request legitimately stored. What stays behind is only
ever a complete file the caller was allowed to store, at the path it would
have had anyway. Retrying the request overwrites it with identical bytes. The
failed response does not list those paths, so if you record uploads in a
database, treat a failed request as having stored nothing you know about.

### Memory and slow clients

Files are held in memory from the moment they are read until the backend has
stored them. What one request costs:

| Request | Allocated in total | Held at once |
| --- | --- | --- |
| With `Content-Length` (browsers, `fetch` with `FormData`, curl) | about the body size: all files share one buffer of that size, allocated after the first file passes its type check | at most `maxMemory`, plus a few KiB of parser buffers |
| Chunked, no `Content-Length` | about 2x the body size: each file's buffer doubles as data arrives | up to about 2.5x `maxMemory` (a buffer can be twice the size of its file, and growing one briefly keeps old and new) |

There is **no limit on concurrent uploads** in this release. `N` simultaneous
requests can hold `N` times the figures above, so size `maxMemory` with your
expected concurrency in mind, and put a connection or rate limit in front of
the endpoint (reverse proxy, authz policy) if uploads are open to many users.

The plugin also sets **no deadline for reading the body**. A client that
sends its upload very slowly keeps its buffer for as long as the connection
stays open. To bound that, set `server.readTimeout` (or
`prefab.WithReadTimeout`):

```yaml
server:
  readTimeout: 60s
```

Prefab leaves it off by default because it is an absolute deadline for reading
every request on the server, not an idle timeout: it also cuts off legitimate
large uploads on slow links and client-streaming gRPC calls after the same
time. Choose a value that your largest allowed upload can meet on a slow
connection, or enforce a body timeout at a reverse proxy for the upload path
only.

## Storage Backends

Implement the `Backend` interface:

```go
type Backend interface {
    Save(path string, data []byte) error
    Get(path string) ([]byte, error)
}
```

Two backends are included:

```go
upload.NewFSBackend("/var/lib/myapp/uploads") // local filesystem, confined to the directory
upload.NewMemBackend()                        // in memory, for tests and development
```

## Client Usage

### Upload

```javascript
const formData = new FormData();
formData.append('file', fileInput.files[0]);

const response = await fetch('/upload?domain=workspace1&folder=user123', {
    method: 'POST',
    body: formData,
});

const result = await response.json();
// { files: [{ originalName: "photo.jpg", uploadPath: "workspace1/user123/abc123.jpg" }] }
```

### Download

```javascript
const downloadUrl = `/download/${uploadPath}`;
```

Images can be used directly, e.g. `<img src={downloadUrl}>`. Other files are
sent as downloads. See [Download Responses](#download-responses).

## Allowed Types

`upload.validTypes` (or `upload.WithValidTypes`) lists the content types that
may be uploaded. Entries are compared case-insensitively, surrounding
whitespace is trimmed and parameters are ignored, so `Text/HTML` and
`text/html; charset=utf-8` both mean `text/html`.

- **The type is detected from the file's content** with Go's
  `http.DetectContentType`. The client's filename and the part's `Content-Type`
  header are ignored.
- **The stored extension comes from the detected type** using a fixed table in
  the plugin (`image/jpeg` is always `.jpg`, `text/html` always `.html`), never
  from the client's filename and never from the host's MIME database.
- Only types the detector reports can match. In particular `image/svg+xml`,
  `text/javascript`, `text/css` and `application/json` never match: SVG is
  detected as `text/xml` or `text/plain`, and scripts, style sheets and JSON as
  `text/plain`. The same goes for types Go's detector does not implement, such
  as `audio/basic` and `image/avif`. The server logs a startup warning for
  entries that can never match.

**Keep the list to what you need, and prefer passive formats** (the default
raster images, PDF, audio, video, archives). The server logs a startup warning
when the list contains a type that can carry active content:

| Type | Why it is risky |
| --- | --- |
| `text/html` | HTML runs script |
| `text/xml` | includes SVG and XHTML, which run script |
| `text/plain` | everything textual without a signature: JavaScript, CSS, bare SVG and HTML fragments |
| `application/wasm`, `application/postscript` | executable formats |
| `application/octet-stream` | anything the detector does not recognise |

Downloads through the plugin are safe for all of these (see below). The
warning is there because the stored bytes are dangerous to anything *else* that
serves them: a CDN or bucket in front of the same storage, a static file
server, or another handler that reads the backend. If you allow such types,
serve the files only through the plugin's download endpoint, or apply the same
headers wherever else they are served.

## Download Responses

Uploaded files are attacker-controlled content served from your application's
origin, so the download endpoint is restrictive for every file, whatever types
are allowed:

| Stored extension | `Content-Type` | `Content-Disposition` |
| --- | --- | --- |
| `.jpg` `.jpeg` `.jpe` `.jfif` `.png` `.gif` `.webp` `.bmp` `.ico` | the image type | `inline` |
| `.pdf`, `.txt`, audio (`.mp3` `.wav` `.ogg` `.aiff` `.mid`), video (`.mp4` `.webm` `.avi`), fonts, `.zip` `.gz` `.rar` | the real type | `attachment` |
| anything else, including `.html`, `.xml`, `.svg`, `.js`, `.css`, `.wasm`, `.ps`, unknown or missing extensions | `application/octet-stream` | `attachment` |

Every response from the endpoint, errors included, also carries:

- `X-Content-Type-Options: nosniff`, so the browser uses the type above and
  never guesses one from the bytes;
- `Content-Security-Policy: default-src 'none'; sandbox`, so that even if a
  browser did render the response as a document, it could not run script, load
  anything or act with the application's origin.

What this means in practice:

- Only raster images are displayed in place. They work in `<img>` and when
  opened directly.
- Audio, video and fonts keep their real type, so `<audio>`, `<video>` and
  `@font-face` work (`Content-Disposition` only applies to navigations), and
  single `Range` requests are supported for seeking. Opening such a URL
  directly downloads the file.
- PDFs download instead of opening in the browser's viewer. **There is no
  option to serve additional types inline in this release.** The inline list
  is fixed to raster images; if you need, say, PDFs to open in the browser,
  serve them from a handler of your own (preferably on a separate origin that
  holds no session), reading from the same backend.
- HTML, SVG, XML and anything unrecognised are always downloads typed
  `application/octet-stream`. They cannot be rendered, and cannot be used from
  a page as `<script>`, a style sheet or an `<img>`. If you need to show
  user-supplied SVG, sanitise it server-side and convert it to PNG, or serve
  it from a separate origin that holds no session.
- A file that is at once a valid image and valid script or markup (a
  "polyglot") is stored and served as the image it was detected as, and is
  inert under these headers.
- The type is chosen from the stored extension and a table inside the plugin,
  so it is the same on every operating system.
- The download filename is the stored name (`<hash>.<ext>`) reduced to
  `[A-Za-z0-9._-]`. The original filename is not kept.

- Downloads are never gzip-compressed by the server, even when the client
  sends `Accept-Encoding: gzip`: the bytes sent are the bytes stored. `Range`
  offsets and the `ETag` therefore mean the same for every client. (Handlers
  of your own that serve ranges can do the same with
  `serverutil.UncompressedWriter(r.Context(), w)`.)

### Caching

By default, successful downloads are sent with `Cache-Control: private,
no-cache` and a strong `ETag`:

- `private` keeps files out of shared caches (proxies, CDNs), which cannot know
  who may read them.
- `no-cache` lets the browser keep its copy but requires it to revalidate with
  the server before each use. Revalidation is an ordinary request: it goes
  through the authz check, so a user who lost access or logged out gets an
  error rather than the cached file, and everyone else gets a bodiless `304`.
- The `ETag` is the file's content hash, taken from the stored name. A
  revalidation whose `If-None-Match` matches is answered with `304` straight
  after the authz check, **without reading the file from the backend**, so
  revalidating costs one authorization and no storage access.

Error responses are always sent with `Cache-Control: no-store`. A `416` (a
`Range` that cannot be satisfied) carries neither `Cache-Control` nor `ETag`.

Two consequences of answering from the name:

- The `304` means "your copy is the content this path names". It is sent
  whether or not the backend still has the file, so deleting a file from
  storage does not evict copies that browsers already hold; they keep
  revalidating successfully. A request without a matching `If-None-Match` gets
  a `404` as usual.
- A name of 64 lower-case hex digits (plus extension) is taken to be the
  SHA-256 of the file's content. If you place files in the backend yourself,
  either follow that rule or use names of another shape; for those the `ETag`
  is computed from the bytes on each request.

#### Choosing another policy

`upload.downloadCacheControl` (or `upload.WithDownloadCacheControl`) replaces
the header for successful downloads:

```go
// Files anyone may read, with no authz on download: cache for a year.
upload.WithDownloadCacheControl("public, max-age=31536000, immutable")
```

Paths are content-addressed, so this is correct for the bytes: a path never
serves different content. What you trade away is control:

| Value | Server is asked again | Use when |
| --- | --- | --- |
| `private, no-cache` (default) | before every use; re-authorized each time | downloads are access controlled |
| `private, max-age=N` | after `N` seconds | access controlled, and a revocation may lag by `N` seconds in browsers that already hold the file |
| `public, max-age=31536000, immutable` | never, until the entry expires; CDNs and proxies may serve it to anyone | every file may be read by anyone |
| `no-store` | always, with a full transfer; nothing is kept on the user's disk | files too sensitive to leave in a browser cache |

Once a response has been cached under a long `max-age`, removing the file or
withdrawing a user's access does not take it back. A value with neither
`private` nor `no-store` lets shared caches keep the file; the server logs a
startup warning for such a value when the authz plugin is installed, and
refuses to start if the value is empty or not printable ASCII.

If you put a CDN in front of the download endpoint, it must respect `private`.

## Authorization Integration

The upload plugin integrates with authz for access control:

```go
s := prefab.New(
    prefab.WithPlugin(auth.Plugin()),
    prefab.WithPlugin(authz.Plugin(
        // Allow users to upload/download in their folder
        authz.WithPolicy(authz.Allow, "user", authz.Action("upload.save")),
        authz.WithPolicy(authz.Allow, "user", authz.Action("upload.download")),

        // Register role describer for uploads
        authz.WithRoleDescriber("upload", authz.Compose(
            authz.MembershipRoles(
                func(folder any) string { return folder.(string) }, // folder is the object
                func(ctx context.Context, folder, userID string) ([]authz.Role, error) {
                    // Return "user" role if userID matches folder
                    if folder == userID {
                        return []authz.Role{"user"}, nil
                    }
                    return nil, nil
                },
            ),
        )),
    )),
    prefab.WithPlugin(upload.Plugin(
        upload.WithBackend(myBackend),
    )),
)
```

## File Naming

Files are stored under the SHA-256 hash of their contents:
- Path format: `{domain}/{folder}/{sha256 of content, hex}{extension}`
- Content-addressable: the same content uploaded to the same domain and
  folder always has the same path, and uploading it again overwrites the file
  with identical bytes
- The hash is plain SHA-256 with no salt or secret. Anyone who has a file's
  content, and knows the domain and folder, can compute its path. **A path is
  not a secret and not a capability**: access is controlled by the authz check
  on download (see [Authorization Integration](#authorization-integration)),
  and only by that. Without authz, or another control in front of the download
  endpoint, a file can be fetched by anyone who can guess or learn its path
- The extension is derived from the detected content type, not from the
  uploaded filename

## Multiple File Upload

```javascript
const formData = new FormData();
formData.append('files', file1);
formData.append('files', file2);
formData.append('files', file3);

const response = await fetch('/upload?domain=workspace&folder=project', {
    method: 'POST',
    body: formData,
});
```

The limit of `upload.maxFiles` applies to the total number of files in the
request (three here), not to the number of field names. The response lists the
files in the order they were sent. See [Limits](#limits).
