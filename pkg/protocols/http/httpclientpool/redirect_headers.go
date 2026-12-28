package httpclientpool

import (
	"context"
	"net"
	"net/http"
	"strings"

	"github.com/projectdiscovery/nuclei/v3/pkg/authprovider"
	"github.com/projectdiscovery/retryablehttp-go"
)

type redirectSensitiveHeadersKey struct{}
type redirectAuthProviderKey struct{}

// WithRedirectAuthProvider attaches the provider that scoped the initial
// request. Redirect destinations get the same host-scoped auth lookup instead
// of either leaking credentials to another host or dropping authorized ones.
func WithRedirectAuthProvider(ctx context.Context, provider authprovider.AuthProvider) context.Context {
	if provider == nil {
		return ctx
	}
	return context.WithValue(ctx, redirectAuthProviderKey{}, provider)
}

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
	initialHost := via[0].Host
	if initialHost == "" {
		initialHost = via[0].URL.Host
	}
	initialHostname := initialHost
	if host, _, err := net.SplitHostPort(initialHost); err == nil {
		initialHostname = host
	} else {
		initialHostname = strings.TrimSuffix(strings.TrimPrefix(initialHostname, "["), "]")
	}
	if isSameOrSubdomain(normalizeHostName(req.URL.Hostname()), normalizeHostName(initialHostname)) {
		return
	}
	if provider, ok := req.Context().Value(redirectAuthProviderKey{}).(authprovider.AuthProvider); ok {
		applyRedirectAuth(req, provider)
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

func applyRedirectAuth(req *http.Request, provider authprovider.AuthProvider) {
	for _, strategy := range provider.LookupURL(req.URL) {
		strategy.Apply(req)
	}
}

// RedirectSensitiveHeaderNames returns the marked names carried by a request,
// for analyzers rebuilding probes. An unmarked request returns nil.
func RedirectSensitiveHeaderNames(req *retryablehttp.Request) map[string]struct{} {
	if req == nil {
		return nil
	}
	marked, _ := req.Context().Value(redirectSensitiveHeadersKey{}).(map[string]struct{})
	return marked
}

// RedirectAuthProvider returns the provider that scoped the initial request,
// for analyzers rebuilding probes.
func RedirectAuthProvider(req *retryablehttp.Request) authprovider.AuthProvider {
	if req == nil {
		return nil
	}
	provider, _ := req.Context().Value(redirectAuthProviderKey{}).(authprovider.AuthProvider)
	return provider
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
