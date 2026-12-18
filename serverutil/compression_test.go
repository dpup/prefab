package serverutil

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestUncompressedWriter(t *testing.T) {
	outer := httptest.NewRecorder()
	raw := httptest.NewRecorder()

	t.Run("returns the given writer when none was recorded", func(t *testing.T) {
		assert.Same(t, http.ResponseWriter(outer), UncompressedWriter(context.Background(), outer))
	})

	t.Run("returns the recorded writer", func(t *testing.T) {
		ctx := WithUncompressedWriter(context.Background(), raw)
		assert.Same(t, http.ResponseWriter(raw), UncompressedWriter(ctx, outer))
	})

	t.Run("a nil recorded writer is ignored", func(t *testing.T) {
		ctx := WithUncompressedWriter(context.Background(), nil)
		assert.Same(t, http.ResponseWriter(outer), UncompressedWriter(ctx, outer))
	})
}
