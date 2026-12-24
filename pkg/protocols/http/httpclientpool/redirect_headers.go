package httpclientpool

import (
	"context"
	"net/http"
	"strings"
)

type redirectSensitiveHeadersKey struct{}

// WithRedirectSensitiveHeaders marks header names on ctx as coming from a
// user-supplied source such as -H or a secrets file. CheckRedirect removes
// these headers when a redirect leaves the original host and its subdomains;
// template-defined headers are not marked and stay untouched.
func WithRedirectSensitiveHeaders(ctx context.Context, names map[string]struct{}) context.Context {
	if len(names) == 0 {
		return ctx
	}
	normalized := make(map[string]struct{}, len(names))
	for name := range names {
		name = strings.ToLower(strings.TrimSpace(name))
		if name != "" {
			normalized[name] = struct{}{}
		}
	}
	if len(normalized) == 0 {
		return ctx
	}
	return context.WithValue(ctx, redirectSensitiveHeadersKey{}, normalized)
}

// stripRedirectSensitiveHeaders removes marked headers from req when the
// redirect destination is not the initial host or one of its subdomains.
func stripRedirectSensitiveHeaders(req *http.Request, via []*http.Request) {
	if req == nil || req.URL == nil || len(via) == 0 || via[0] == nil || via[0].URL == nil {
		return
	}
	marked, _ := req.Context().Value(redirectSensitiveHeadersKey{}).(map[string]struct{})
	if len(marked) == 0 {
		return
	}
	initialHost := normalizeHostName(via[0].URL.Hostname())
	destHost := normalizeHostName(req.URL.Hostname())
	if isSameOrSubdomain(destHost, initialHost) {
		return
	}
	for name := range req.Header {
		if _, ok := marked[strings.ToLower(name)]; ok {
			delete(req.Header, name)
		}
	}
	if _, ok := marked["host"]; ok {
		req.Host = ""
	}
}

func isSameOrSubdomain(sub, parent string) bool {
	if sub == parent {
		return true
	}
	if sub == "" || parent == "" || strings.ContainsAny(sub, ":%") {
		return false
	}
	if !strings.HasSuffix(sub, parent) {
		return false
	}
	return sub[len(sub)-len(parent)-1] == '.'
}
