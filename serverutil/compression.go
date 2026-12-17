package serverutil

import (
	"context"
	"net/http"
)

type uncompressedWriterKey struct{}

// WithUncompressedWriter records the response writer that sits underneath the
// server's compression layer, so that a handler can ask for it with
// UncompressedWriter. The server calls this for every HTTP request.
func WithUncompressedWriter(ctx context.Context, w http.ResponseWriter) context.Context {
	return context.WithValue(ctx, uncompressedWriterKey{}, w)
}

// UncompressedWriter returns a response writer that sends exactly the bytes
// the handler writes, bypassing the gzip compression the server otherwise
// applies when the client accepts it. If the request did not come through a
// prefab server (in a unit test, say), w itself is returned.
//
// Use it for responses whose bytes must mean the same for every client: byte
// ranges, which are offsets into the stored representation and not into a
// compressed stream, and responses with a strong ETag, which identifies one
// exact sequence of bytes. Write the whole response, status and headers
// included, through the returned writer, and do not use w afterwards.
//
//	func handler(w http.ResponseWriter, r *http.Request) {
//		w = serverutil.UncompressedWriter(r.Context(), w)
//		http.ServeContent(w, r, name, modtime, content)
//	}
func UncompressedWriter(ctx context.Context, w http.ResponseWriter) http.ResponseWriter {
	if raw, ok := ctx.Value(uncompressedWriterKey{}).(http.ResponseWriter); ok && raw != nil {
		return raw
	}
	return w
}
