package prefab

import (
	"context"

	"github.com/dpup/prefab/serverutil"
)

// Implements MetaServiceServer.
type meta struct {
	UnimplementedMetaServiceServer
	configs        map[string]string
	csrfSigningKey []byte
}

func (s *meta) ClientConfig(ctx context.Context, in *ClientConfigRequest) (*ClientConfigResponse, error) {
	// The response carries a per-browser CSRF token and sets its cookie, so it
	// must not be cached. SendCSRFToken below panics if headers cannot be sent,
	// so the error here adds nothing.
	_ = serverutil.SendNoStore(ctx)
	return &ClientConfigResponse{
		CsrfToken: SendCSRFToken(ctx, s.csrfSigningKey),
		Configs:   s.configs,
	}, nil
}
