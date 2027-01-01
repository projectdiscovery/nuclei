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

func (g *generatedRequest) markRedirectSecretHeader(name string) {
	name = strings.ToLower(strings.TrimSpace(name))
	if g == nil || name == "" {
		return
	}
	if g.redirectSecretHeaders == nil {
		g.redirectSecretHeaders = make(map[string]struct{})
	}
	g.redirectSecretHeaders[name] = struct{}{}
}

func (g *generatedRequest) markRedirectSecretCookie(name string) {
	name = strings.TrimSpace(name)
	if g == nil || name == "" {
		return
	}
	if g.redirectSecretCookies == nil {
		g.redirectSecretCookies = make(map[string]struct{})
	}
	g.redirectSecretCookies[name] = struct{}{}
}

func (g *generatedRequest) markRedirectSecretQueryParam(name string) {
	name = strings.TrimSpace(name)
	if g == nil || name == "" {
		return
	}
	if g.redirectSecretQueryParams == nil {
		g.redirectSecretQueryParams = make(map[string]struct{})
	}
	g.redirectSecretQueryParams[name] = struct{}{}
}

func (g *generatedRequest) attachRedirectSensitiveHeaders() {
	if g == nil || g.request == nil {
		return
	}
	ctx := g.request.Context()
	if len(g.redirectSensitiveHeaders) > 0 {
		ctx = httpclientpool.WithRedirectSensitiveHeaders(ctx, g.redirectSensitiveHeaders)
	}
	if len(g.redirectSecretHeaders) > 0 || len(g.redirectSecretCookies) > 0 {
		ctx = httpclientpool.WithRedirectSecretProvenance(ctx, g.redirectSecretHeaders, g.redirectSecretCookies)
	}
	if len(g.redirectSecretQueryParams) > 0 {
		ctx = httpclientpool.WithRedirectSecretQueryParams(ctx, g.redirectSecretQueryParams)
	}
	// A template that opts out of the secret file keeps that opt-out on a
	// redirect: the destination host gets no secret from the provider, even when
	// a -H header is marked and would otherwise trigger the reapply.
	if g.original != nil && g.original.options != nil && g.original.options.AuthProvider != nil && !g.original.SkipSecretFile {
		ctx = httpclientpool.WithRedirectAuthProvider(ctx, g.original.options.AuthProvider)
	}
	g.request = g.request.WithContext(ctx)
}

func shouldMarkCustomHeader(name string) bool {
	_, ok := nonSecretCustomHeaders[strings.ToLower(strings.TrimSpace(name))]
	return !ok
}
