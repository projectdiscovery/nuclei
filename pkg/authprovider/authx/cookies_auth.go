package authx

import (
	"net/http"
	"slices"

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
	existingCookies := req.Cookies()
	for _, newCookie := range cookies {
		existingCookies = slices.DeleteFunc(existingCookies, func(existing *http.Cookie) bool {
			return existing.Name == newCookie.Key
		})
	}

	// Clear and reset remaining cookies
	req.Header.Del("Cookie")
	for _, cookie := range existingCookies {
		req.AddCookie(cookie)
	}
	// Add new cookies
	var names []string
	for _, cookie := range cookies {
		req.AddCookie(&http.Cookie{
			Name:  cookie.Key,
			Value: cookie.Value,
		})
		names = append(names, cookie.Key)
	}
	markCookieAuth(req, names)
}
