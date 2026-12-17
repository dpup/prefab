package google

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/dpup/prefab/logging"
	"github.com/stretchr/testify/assert"
)

// The callback URL carries an authorization code and its response forwards the
// code onwards, so it must never be cached, whatever the outcome.
func TestHandleGoogleCallback_noStore(t *testing.T) {
	p := Plugin(WithClient("id", "a-client-secret-of-reasonable-length"))

	serve := func(query url.Values) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/api/auth/google/callback?"+query.Encode(), nil)
		req = req.WithContext(logging.With(req.Context(), logging.NewDevLogger()))
		rec := httptest.NewRecorder()
		p.handleGoogleCallback(rec, req)
		return rec
	}

	t.Run("invalid state", func(t *testing.T) {
		rec := serve(url.Values{"code": {"c"}, "state": {"bogus"}})
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Equal(t, []string{"no-store"}, rec.Header().Values("Cache-Control"))
		assert.Equal(t, []string{"no-cache"}, rec.Header().Values("Pragma"))
	})

	t.Run("valid state", func(t *testing.T) {
		rec := serve(url.Values{"code": {"c"}, "state": {p.newOauthState("/dashboard", "").Encode()}})
		assert.Equal(t, http.StatusFound, rec.Code)
		assert.Equal(t, []string{"no-store"}, rec.Header().Values("Cache-Control"))
		assert.Equal(t, []string{"no-cache"}, rec.Header().Values("Pragma"))
	})
}
