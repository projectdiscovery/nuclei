package http

import (
	"strings"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/http/httpclientpool"
)

var nonSecretCustomHeaders = map[string]struct{}{
	"accept":          {},
	"accept-charset":  {},
	"accept-encoding": {},
	"accept-language": {},
	"cache-control":   {},
	"content-type":    {},
	"user-agent":      {},
}

func (g *generatedRequest) markRedirectSensitiveHeader(name string) {
	name = strings.ToLower(strings.TrimSpace(name))
	if g == nil || name == "" {
		return
	}
	if g.redirectSensitiveHeaders == nil {
		g.redirectSensitiveHeaders = make(map[string]struct{})
	}
	g.redirectSensitiveHeaders[name] = struct{}{}
}

func (g *generatedRequest) attachRedirectSensitiveHeaders() {
	if g == nil || g.request == nil {
		return
	}
	ctx := g.request.Context()
	if len(g.redirectSensitiveHeaders) > 0 {
		ctx = httpclientpool.WithRedirectSensitiveHeaders(ctx, g.redirectSensitiveHeaders)
	}
	if g.original != nil && g.original.options != nil && g.original.options.AuthProvider != nil {
		ctx = httpclientpool.WithRedirectAuthProvider(ctx, g.original.options.AuthProvider)
	}
	g.request = g.request.WithContext(ctx)
}

func shouldMarkCustomHeader(name string) bool {
	_, ok := nonSecretCustomHeaders[strings.ToLower(strings.TrimSpace(name))]
	return !ok
}
