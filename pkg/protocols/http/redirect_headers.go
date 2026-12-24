package http

import (
	"net/http"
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

func headerSnapshot(header http.Header) map[string]string {
	snapshot := make(map[string]string, len(header))
	for name, values := range header {
		snapshot[strings.ToLower(name)] = strings.Join(values, "\x00")
	}
	return snapshot
}

func (g *generatedRequest) markChangedRedirectSensitiveHeaders(before map[string]string, after http.Header) {
	if g == nil {
		return
	}
	for name, values := range after {
		key := strings.ToLower(name)
		if previous, ok := before[key]; !ok || previous != strings.Join(values, "\x00") {
			g.markRedirectSensitiveHeader(name)
		}
	}
}

func (g *generatedRequest) attachRedirectSensitiveHeaders() {
	if g == nil || g.request == nil || len(g.redirectSensitiveHeaders) == 0 {
		return
	}
	g.request.WithContext(httpclientpool.WithRedirectSensitiveHeaders(g.request.Context(), g.redirectSensitiveHeaders))
}
