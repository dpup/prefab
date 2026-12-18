package prefab

import (
	"context"

	"github.com/dpup/prefab/serverutil"
)

// Implements MetaServiceServer.
type meta struct {
	UnimplementedMetaServiceServer
	configs map[string]string
	// The first key signs the token; a cookie token signed with any is kept.
	csrfSigningKeys [][]byte
}

func (s *meta) ClientConfig(ctx context.Context, in *ClientConfigRequest) (*ClientConfigResponse, error) {
	// The response carries a per-browser CSRF token and sets its cookie, so it
	// must not be cached. SendCSRFToken below panics if headers cannot be sent,
	// so the error here adds nothing.
	_ = serverutil.SendNoStore(ctx)
	return &ClientConfigResponse{
		CsrfToken: SendCSRFTokenWithKeys(ctx, s.csrfSigningKeys),
		Configs:   s.configs,
	}, nil
}
