package authx

import (
	"net/http"
	"strings"

	"github.com/projectdiscovery/retryablehttp-go"
)

// setAuthorizationHeader sets the Authorization header, replacing the header
// stored under any other casing first: header names are case-insensitive, so
// a template's "authorization: ..." and the strategy's value must not both
// reach the wire (http.Header.Set only replaces the canonical key).
func setAuthorizationHeader(header http.Header, value string) {
	for k := range header {
		if k != "Authorization" && strings.EqualFold(k, "Authorization") {
			delete(header, k)
		}
	}
	header.Set("Authorization", value)
}

// setSecretHeader sets a secret header under its configured casing,
// replacing the header stored under any other casing first: header names
// are case-insensitive, so a template's "x-api-key" and the secret's
// "X-API-Key" must not both reach the wire (assigning header[key] only
// replaces the exact key).
func setSecretHeader(header http.Header, key, value string) {
	for k := range header {
		if k != key && strings.EqualFold(k, key) {
			delete(header, k)
		}
	}
	header[key] = []string{value}
}

// AuthStrategy is an interface for auth strategies
// basic auth , bearer token, headers, cookies, query
type AuthStrategy interface {
	// Apply applies the strategy to the request
	Apply(*http.Request)
	// ApplyOnRR applies the strategy to the retryable request
	ApplyOnRR(*retryablehttp.Request)
}

// DynamicAuthStrategy is an auth strategy for dynamic secrets
// it implements the AuthStrategy interface
type DynamicAuthStrategy struct {
	// Dynamic is the dynamic secret to use
	Dynamic Dynamic
	// Secret optionally scopes Apply/ApplyOnRR to a single secret entry
	// belonging to Dynamic. When nil, all strategies of Dynamic are applied.
	Secret *Secret
}

func (d *DynamicAuthStrategy) resolveStrategies() []AuthStrategy {
	if d.Secret != nil {
		if s := d.Dynamic.GetStrategyFor(d.Secret); s != nil {
			return []AuthStrategy{s}
		}
		return nil
	}
	return d.Dynamic.GetStrategies()
}

// Apply applies the strategy to the request
func (d *DynamicAuthStrategy) Apply(req *http.Request) {
	for _, s := range d.resolveStrategies() {
		if s == nil {
			continue
		}
		s.Apply(req)
	}
}

// ApplyOnRR applies the strategy to the retryable request
func (d *DynamicAuthStrategy) ApplyOnRR(req *retryablehttp.Request) {
	for _, s := range d.resolveStrategies() {
		if s == nil {
			continue
		}
		s.ApplyOnRR(req)
	}
}
