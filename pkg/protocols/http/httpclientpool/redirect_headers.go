package httpclientpool

import (
	"context"
	"net"
	"net/http"
	"strings"

	"github.com/projectdiscovery/nuclei/v3/pkg/authprovider"
	"github.com/projectdiscovery/nuclei/v3/pkg/authprovider/authx"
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

// stripRedirectSensitiveHeaders keeps user-supplied headers on the original
// host and its subdomains. Secrets-file credentials additionally have to be
// authorized for each destination, including a same-host or subdomain hop.
func stripRedirectSensitiveHeaders(req *http.Request, via []*http.Request) {
	if req == nil || req.URL == nil || len(via) == 0 || via[0] == nil || via[0].URL == nil {
		return
	}
	marked, _ := req.Context().Value(redirectSensitiveHeadersKey{}).(map[string]struct{})
	initialHost := via[0].URL.Host
	// A Host header a template sets is not a trusted origin: a target can
	// reflect that value into an absolute Location and receive the credentials.
	// A marked -H Host is an origin the user explicitly requested.
	if _, ok := marked["host"]; ok && via[0].Host != "" {
		initialHost = via[0].Host
	}
	initialHostname := initialHost
	if host, _, err := net.SplitHostPort(initialHost); err == nil {
		initialHostname = host
	} else {
		initialHostname = strings.TrimSuffix(strings.TrimPrefix(initialHostname, "["), "]")
	}
	originalScope := isSameOrSubdomain(normalizeHostName(req.URL.Hostname()), normalizeHostName(initialHostname))
	if _, ok := marked["host"]; ok && req.Host != "" {
		overrideHost := req.Host
		if host, _, err := net.SplitHostPort(overrideHost); err == nil {
			overrideHost = host
		} else {
			overrideHost = strings.TrimSuffix(strings.TrimPrefix(overrideHost, "["), "]")
		}
		originalScope = originalScope || isSameOrSubdomain(normalizeHostName(req.URL.Hostname()), normalizeHostName(overrideHost))
	}

	provider, hasProvider := req.Context().Value(redirectAuthProviderKey{}).(authprovider.AuthProvider)
	var strategies []authx.AuthStrategy
	authorized := map[string]struct{}{}
	if hasProvider {
		strategies = provider.LookupURL(req.URL)
		// Inspect declarations before applying any strategy. A strategy may
		// replace or remove inherited values, which must not hide a leak.
		for _, strategy := range strategies {
			for _, name := range authx.HeaderNames(strategy) {
				authorized[strings.ToLower(name)] = struct{}{}
			}
		}
	}
	for name := range req.Header {
		lower := strings.ToLower(name)
		_, isMarked := marked[lower]
		_, isAuthorized := authorized[lower]
		if isMarked && (!originalScope || hasProvider && !isAuthorized) {
			delete(req.Header, name)
		}
	}
	if _, ok := marked["host"]; ok && !originalScope {
		req.Host = ""
	}
	if hasProvider {
		// The destination's credentials are applied after inherited marked
		// values are removed, so its valid header is not deleted by this pass.
		for _, strategy := range strategies {
			strategy.Apply(req)
		}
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
