package httpclientpool

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"

	"github.com/projectdiscovery/nuclei/v3/pkg/authprovider"
	"github.com/projectdiscovery/nuclei/v3/pkg/authprovider/authx"
	httputil "github.com/projectdiscovery/nuclei/v3/pkg/protocols/utils/http"
	"github.com/projectdiscovery/retryablehttp-go"
)

type redirectSensitiveHeadersKey struct{}
type redirectSecretProvenanceKey struct{}
type redirectAuthProviderKey struct{}
type redirectSecretQueryParamsKey struct{}

// redirectSecretQueryParams is shared across a request's redirect chain. Query
// parameters applied by auth strategies are added to it, and generated Referer
// headers are scrubbed of those names on every hop.
type redirectSecretQueryParams struct {
	mu    sync.RWMutex
	names map[string]struct{}
}

func (p *redirectSecretQueryParams) add(names ...string) {
	if p == nil {
		return
	}
	for _, name := range names {
		name = normalizeQueryName(name)
		if name == "" {
			continue
		}
		p.mu.Lock()
		if p.names == nil {
			p.names = make(map[string]struct{})
		}
		p.names[name] = struct{}{}
		p.mu.Unlock()
	}
}

func (p *redirectSecretQueryParams) snapshot() map[string]struct{} {
	if p == nil {
		return nil
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	if len(p.names) == 0 {
		return nil
	}
	names := make(map[string]struct{}, len(p.names))
	for name := range p.names {
		names[name] = struct{}{}
	}
	return names
}

func (p *redirectSecretQueryParams) hasAny() bool {
	if p == nil {
		return false
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	return len(p.names) > 0
}

func normalizeQueryName(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return ""
	}
	if decoded, err := url.QueryUnescape(name); err == nil {
		return decoded
	}
	return name
}

func ensureRedirectSecretQueryParams(ctx context.Context) (context.Context, *redirectSecretQueryParams) {
	if store, ok := ctx.Value(redirectSecretQueryParamsKey{}).(*redirectSecretQueryParams); ok && store != nil {
		return ctx, store
	}
	store := &redirectSecretQueryParams{names: make(map[string]struct{})}
	return context.WithValue(ctx, redirectSecretQueryParamsKey{}, store), store
}

// WithRedirectSecretQueryParams attaches the query parameter names applied by
// auth strategies so Go-generated Referer headers can be scrubbed of them.
func WithRedirectSecretQueryParams(ctx context.Context, names map[string]struct{}) context.Context {
	if len(names) == 0 {
		return ctx
	}
	ctx, store := ensureRedirectSecretQueryParams(ctx)
	for name := range names {
		store.add(name)
	}
	return ctx
}

type redirectSecretProvenance struct {
	headers map[string]struct{}
	cookies map[string]struct{}
}

// WithRedirectAuthProvider attaches the provider that scoped the initial
// request. Redirect destinations get the same host-scoped auth lookup instead
// of either leaking credentials to another host or dropping authorized ones.
func WithRedirectAuthProvider(ctx context.Context, provider authprovider.AuthProvider) context.Context {
	if provider == nil {
		return ctx
	}
	ctx = context.WithValue(ctx, redirectAuthProviderKey{}, provider)
	// Destination strategies can add query credentials on any hop; keep a
	// shared store even when the initial request has none.
	ctx, _ = ensureRedirectSecretQueryParams(ctx)
	return ctx
}

// WithRedirectSensitiveHeaders marks CLI-supplied header names on ctx. Rule
// scope is the original URL host and its subdomains (plus a marked -H Host
// override); template-defined headers are not marked and stay untouched.
func WithRedirectSensitiveHeaders(ctx context.Context, names map[string]struct{}) context.Context {
	normalized := normalizeHeaderNames(names)
	if len(normalized) == 0 {
		return ctx
	}
	return context.WithValue(ctx, redirectSensitiveHeadersKey{}, normalized)
}

// WithRedirectSecretProvenance marks header and cookie names supplied by a
// secrets file. These credentials must be authorized for the destination on
// every redirect, even when the hostname itself stayed in scope.
func WithRedirectSecretProvenance(ctx context.Context, headers, cookies map[string]struct{}) context.Context {
	normalizedHeaders := normalizeHeaderNames(headers)
	normalizedCookies := normalizeCookieNames(cookies)
	if len(normalizedHeaders) == 0 && len(normalizedCookies) == 0 {
		return ctx
	}
	return context.WithValue(ctx, redirectSecretProvenanceKey{}, redirectSecretProvenance{
		headers: normalizedHeaders,
		cookies: normalizedCookies,
	})
}

func normalizeHeaderNames(names map[string]struct{}) map[string]struct{} {
	if len(names) == 0 {
		return nil
	}
	normalized := make(map[string]struct{}, len(names))
	for name := range names {
		name = strings.ToLower(strings.TrimSpace(name))
		if name != "" {
			normalized[name] = struct{}{}
		}
	}
	return normalized
}

func normalizeCookieNames(names map[string]struct{}) map[string]struct{} {
	if len(names) == 0 {
		return nil
	}
	normalized := make(map[string]struct{}, len(names))
	for name := range names {
		if name = strings.TrimSpace(name); name != "" {
			normalized[name] = struct{}{}
		}
	}
	return normalized
}

func secretProvenance(ctx context.Context) redirectSecretProvenance {
	provenance, _ := ctx.Value(redirectSecretProvenanceKey{}).(redirectSecretProvenance)
	return provenance
}

// stripRedirectSensitiveHeaders removes CLI headers outside the trusted origin
// scope and strips every inherited secrets-file credential before applying the
// destination's own scoped strategies. Secret cookies are filtered by cookie
// name so template and CLI cookies sharing the header remain intact.
func stripRedirectSensitiveHeaders(req *http.Request, via []*http.Request) {
	if req == nil || req.URL == nil || len(via) == 0 || via[0] == nil || via[0].URL == nil {
		return
	}
	ctx := req.Context()
	cliMarked, _ := ctx.Value(redirectSensitiveHeadersKey{}).(map[string]struct{})
	provenance := secretProvenance(ctx)
	provider, hasProvider := ctx.Value(redirectAuthProviderKey{}).(authprovider.AuthProvider)
	queryStore, _ := ctx.Value(redirectSecretQueryParamsKey{}).(*redirectSecretQueryParams)
	if queryStore == nil && hasProvider {
		_, queryStore = ensureRedirectSecretQueryParams(ctx)
	}
	if len(cliMarked) == 0 && len(provenance.headers) == 0 && len(provenance.cookies) == 0 && !hasProvider && !queryStore.hasAny() {
		return
	}

	stripQueryAuthFromReferer(req, via, queryStore)

	_, hostOverrideMarked := cliMarked["host"]
	inOriginScope := redirectOriginInScope(req.URL.Hostname(), via[0], hostOverrideMarked)

	if !inOriginScope {
		for name := range req.Header {
			if _, ok := cliMarked[strings.ToLower(name)]; ok {
				delete(req.Header, name)
			}
		}
		if hostOverrideMarked {
			req.Host = ""
		}
	}

	for name := range req.Header {
		lower := strings.ToLower(name)
		if lower == "cookie" {
			continue
		}
		if _, ok := provenance.headers[lower]; ok {
			delete(req.Header, name)
		}
	}
	_, secretCookieHeaderMarked := provenance.headers["cookie"]
	if len(provenance.cookies) > 0 {
		stripSecretCookiePairs(req, provenance.cookies)
	} else if secretCookieHeaderMarked {
		deleteCookieHeaders(req)
	}

	if hasProvider {
		// The destination's credentials are applied after inherited secret
		// values are removed, so its valid header or cookie is not deleted by
		// this pass and no unauthorized inherited credential survives.
		for _, strategy := range provider.LookupURL(req.URL) {
			queryStore.add(authx.QueryNames(strategy)...)
			strategy.Apply(req)
		}
	}
}

// stripQueryAuthFromReferer scrubs auth-strategy query parameters from a
// Referer that Go generated from the previous hop URL. A Referer set explicitly
// by the template or CLI is left untouched (Go carries it through unchanged).
func stripQueryAuthFromReferer(req *http.Request, via []*http.Request, store *redirectSecretQueryParams) {
	if req == nil || req.Header == nil || len(via) == 0 || store == nil || !store.hasAny() {
		return
	}
	if via[0] != nil && via[0].Header.Get("Referer") != "" {
		return
	}
	previous := via[len(via)-1]
	if previous == nil || previous.URL == nil || req.URL == nil {
		return
	}
	auto := generatedReferer(previous.URL, req.URL)
	if auto == "" || req.Header.Get("Referer") != auto {
		return
	}
	referer, err := url.Parse(auto)
	if err != nil {
		return
	}
	values := referer.Query()
	changed := false
	for name := range store.snapshot() {
		if values.Has(name) {
			values.Del(name)
			changed = true
		}
	}
	if !changed {
		return
	}
	referer.RawQuery = values.Encode()
	if referer.String() == "" {
		req.Header.Del("Referer")
		return
	}
	req.Header.Set("Referer", referer.String())
}

// generatedReferer mirrors net/http's refererForURL for a request with no
// explicit Referer header.
func generatedReferer(previous, next *url.URL) string {
	if previous.Scheme == "https" && next.Scheme == "http" {
		return ""
	}
	if previous.User == nil {
		return previous.String()
	}
	copyURL := *previous
	copyURL.User = nil
	return copyURL.String()
}

func redirectOriginInScope(destination string, initial *http.Request, hostOverrideMarked bool) bool {
	destination = normalizeHostName(destination)
	if isSameOrSubdomain(destination, normalizeHostName(initial.URL.Hostname())) {
		return true
	}
	if hostOverrideMarked && initial.Host != "" {
		return isSameOrSubdomain(destination, normalizeHostName(hostnameOnly(initial.Host)))
	}
	return false
}

func hostnameOnly(hostport string) string {
	hostport = strings.TrimSpace(hostport)
	if host, _, err := net.SplitHostPort(hostport); err == nil {
		return host
	}
	return strings.TrimSuffix(strings.TrimPrefix(hostport, "["), "]")
}

func stripSecretCookiePairs(req *http.Request, secretCookies map[string]struct{}) {
	cookieKeys := cookieHeaderKeys(req)
	if len(cookieKeys) == 0 {
		return
	}
	var values []string
	for _, key := range cookieKeys {
		values = append(values, req.Header[key]...)
		delete(req.Header, key)
	}
	var kept []string
	for _, value := range values {
		for _, part := range httputil.SplitCookieHeader(value) {
			if part = strings.TrimSpace(part); part == "" {
				continue
			}
			name, _, _ := strings.Cut(part, "=")
			if _, secret := secretCookies[strings.TrimSpace(name)]; secret {
				continue
			}
			kept = append(kept, part)
		}
	}
	if len(kept) > 0 {
		req.Header.Set("Cookie", strings.Join(kept, "; "))
	}
}

func deleteCookieHeaders(req *http.Request) {
	for _, key := range cookieHeaderKeys(req) {
		delete(req.Header, key)
	}
}

func cookieHeaderKeys(req *http.Request) []string {
	keys := make([]string, 0, 1)
	for key := range req.Header {
		if strings.EqualFold(key, "Cookie") {
			keys = append(keys, key)
		}
	}
	return keys
}

// RedirectSensitiveHeaderNames returns the CLI-marked names carried by a
// request, for analyzers rebuilding probes. An unmarked request returns nil.
func RedirectSensitiveHeaderNames(req *retryablehttp.Request) map[string]struct{} {
	if req == nil {
		return nil
	}
	marked, _ := req.Context().Value(redirectSensitiveHeadersKey{}).(map[string]struct{})
	return marked
}

// RedirectSecretHeaderNames returns secrets-file header names carried by a
// request, for analyzers rebuilding probes.
func RedirectSecretHeaderNames(req *retryablehttp.Request) map[string]struct{} {
	if req == nil {
		return nil
	}
	return secretProvenance(req.Context()).headers
}

// RedirectSecretCookieNames returns secrets-file cookie names carried by a
// request, for analyzers rebuilding probes.
func RedirectSecretCookieNames(req *retryablehttp.Request) map[string]struct{} {
	if req == nil {
		return nil
	}
	return secretProvenance(req.Context()).cookies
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
