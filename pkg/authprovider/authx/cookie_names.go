package authx

import (
	"strings"

	httputil "github.com/projectdiscovery/nuclei/v3/pkg/protocols/utils/http"
)

// CookieNames returns the cookie names written by strategy when it declares
// Cookie-based credentials. Strategies that do not write cookies return nil.
func CookieNames(strategy AuthStrategy) []string {
	if strategy == nil {
		return nil
	}
	provider, ok := strategy.(interface{ CookieNames() []string })
	if !ok {
		return nil
	}
	return provider.CookieNames()
}

// CookieNames returns the configured cookie names written by the strategy.
func (s *CookiesAuthStrategy) CookieNames() []string {
	if s == nil || s.Data == nil {
		return nil
	}
	names := make([]string, 0, len(s.Data.Cookies))
	for _, cookie := range s.Data.Cookies {
		if name := strings.TrimSpace(cookie.Key); name != "" {
			names = append(names, name)
		}
	}
	return names
}

// CookieNames returns cookie names configured through a Cookie header strategy.
func (s *HeadersAuthStrategy) CookieNames() []string {
	if s == nil || s.Data == nil {
		return nil
	}
	var names []string
	for _, header := range s.Data.Headers {
		if !strings.EqualFold(strings.TrimSpace(header.Key), "Cookie") {
			continue
		}
		for _, part := range httputil.SplitCookieHeader(header.Value) {
			name, _, _ := strings.Cut(part, "=")
			if name = strings.TrimSpace(name); name != "" {
				names = append(names, name)
			}
		}
	}
	return names
}

// CookieNames returns cookie names from the resolved dynamic strategies.
func (d *DynamicAuthStrategy) CookieNames() []string {
	if d == nil {
		return nil
	}
	var names []string
	for _, strategy := range d.resolveStrategies() {
		names = append(names, CookieNames(strategy)...)
	}
	return names
}
