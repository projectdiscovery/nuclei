package authx

import (
	"net/http"
	"net/url"
	"strings"

	httputil "github.com/projectdiscovery/nuclei/v3/pkg/protocols/utils/http"
	"github.com/projectdiscovery/retryablehttp-go"
)

var (
	_ AuthStrategy = &CookiesAuthStrategy{}
)

// CookiesAuthStrategy is a strategy for cookies auth
type CookiesAuthStrategy struct {
	Data *Secret
}

// NewCookiesAuthStrategy creates a new cookies auth strategy
func NewCookiesAuthStrategy(data *Secret) *CookiesAuthStrategy {
	return &CookiesAuthStrategy{Data: data}
}

// Apply applies the cookies auth strategy to the request
func (s *CookiesAuthStrategy) Apply(req *http.Request) {
	applyCookies(req, req.URL, s.Data.Cookies)
}

// ApplyOnRR applies the cookies auth strategy to the retryable request
func (s *CookiesAuthStrategy) ApplyOnRR(req *retryablehttp.Request) {
	var reqURL *url.URL
	if req.URL != nil {
		reqURL = req.URL.URL
	}
	applyCookies(req.Request, reqURL, s.Data.Cookies)
}

// applyCookies sets the configured cookies that are in scope for reqURL and
// drops any same-name cookies already on the request.
func applyCookies(req *http.Request, reqURL *url.URL, cookies []Cookie) {
	var inScope []Cookie
	configured := make(map[string]struct{}, len(cookies))
	for _, cookie := range cookies {
		if !cookieAppliesToRequest(cookie, reqURL) {
			continue
		}
		inScope = append(inScope, cookie)
		configured[cookie.Key] = struct{}{}
	}

	// Filter raw header parts so differently cased Cookie headers are found
	// and unrelated values that net/http cannot parse survive unchanged.
	var retained []string
	for key, values := range req.Header {
		if !strings.EqualFold(key, "Cookie") {
			continue
		}
		delete(req.Header, key)
		for _, value := range values {
			for _, part := range httputil.SplitCookieHeader(value) {
				name, _, _ := strings.Cut(part, "=")
				name = strings.TrimSpace(name)
				if _, ok := configured[name]; ok {
					continue
				}
				if part = strings.TrimSpace(part); part != "" {
					retained = append(retained, part)
				}
			}
		}
	}

	var names []string
	for _, cookie := range inScope {
		retained = append(retained, (&http.Cookie{
			Name:  cookie.Key,
			Value: cookie.Value,
		}).String())
		names = append(names, cookie.Key)
	}
	if len(retained) > 0 {
		req.Header.Set("Cookie", strings.Join(retained, "; "))
	}
	markCookieAuth(req, names)
}

// cookieAppliesToRequest reports whether a captured/configured cookie should be
// attached to reqURL. Unscoped cookies (empty Domain) always apply, preserving
// backward compatibility for hand-written secrets.
func cookieAppliesToRequest(cookie Cookie, reqURL *url.URL) bool {
	if reqURL == nil {
		return cookie.Domain == ""
	}
	if cookie.Secure && !strings.EqualFold(reqURL.Scheme, "https") {
		return false
	}
	if cookie.Domain != "" && !cookieDomainMatchesHost(cookie.Domain, reqURL.Hostname()) {
		return false
	}
	path := cookie.Path
	if path == "" {
		path = "/"
	}
	reqPath := reqURL.EscapedPath()
	if reqPath == "" {
		reqPath = "/"
	}
	return cookiePathMatches(path, reqPath)
}

// cookieDomainMatchesHost implements a conservative Domain attribute match:
// exact host equality, or a leading-dot domain matching a subdomain suffix.
func cookieDomainMatchesHost(domain, host string) bool {
	domain = strings.TrimSpace(strings.ToLower(domain))
	host = strings.TrimSpace(strings.ToLower(host))
	if domain == "" || host == "" {
		return false
	}
	domain = strings.TrimPrefix(domain, ".")
	if host == domain {
		return true
	}
	return strings.HasSuffix(host, "."+domain)
}

// cookiePathMatches implements the RFC 6265 path-match algorithm.
func cookiePathMatches(cookiePath, reqPath string) bool {
	if !strings.HasPrefix(reqPath, cookiePath) {
		return false
	}
	if len(reqPath) == len(cookiePath) || strings.HasSuffix(cookiePath, "/") {
		return true
	}
	return reqPath[len(cookiePath)] == '/'
}
