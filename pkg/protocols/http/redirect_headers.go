package http

import (
	"strings"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/http/httpclientpool"
)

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
	if g == nil || g.request == nil || len(g.redirectSensitiveHeaders) == 0 {
		return
	}
	g.request = g.request.WithContext(httpclientpool.WithRedirectSensitiveHeaders(g.request.Context(), g.redirectSensitiveHeaders))
}
