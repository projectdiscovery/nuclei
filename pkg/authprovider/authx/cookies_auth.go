package authx

import (
	"net/http"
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
	applyCookies(req, s.Data.Cookies)
}

// ApplyOnRR applies the cookies auth strategy to the retryable request
func (s *CookiesAuthStrategy) ApplyOnRR(req *retryablehttp.Request) {
	applyCookies(req.Request, s.Data.Cookies)
}

func applyCookies(req *http.Request, cookies []Cookie) {
	configured := make(map[string]struct{}, len(cookies))
	for _, cookie := range cookies {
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
	for _, cookie := range cookies {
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
