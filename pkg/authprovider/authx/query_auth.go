package authx

import (
	"net/http"
	"net/url"

	"github.com/projectdiscovery/retryablehttp-go"
	urlutil "github.com/projectdiscovery/utils/url"
)

var (
	_ AuthStrategy = &QueryAuthStrategy{}
)

// QueryAuthStrategy is a strategy for query auth
type QueryAuthStrategy struct {
	Data *Secret
}

// NewQueryAuthStrategy creates a new query auth strategy
func NewQueryAuthStrategy(data *Secret) *QueryAuthStrategy {
	return &QueryAuthStrategy{Data: data}
}

// Apply applies the query auth strategy to the request
func (s *QueryAuthStrategy) Apply(req *http.Request) {
	applyQueryParams(req.URL, s.Data.Params)
}

// ApplyOnRR applies the query auth strategy to the retryable request
func (s *QueryAuthStrategy) ApplyOnRR(req *retryablehttp.Request) {
	applyQueryParams(req.Request.URL, s.Data.Params)
}

// applyQueryParams sets the auth params on the request URL. Like every
// other strategy (headers/bearer/basic Set, cookies replace same-name
// entries), the credential overrides what the request already carries:
// adding a second value would leave a template placeholder or a redirect
// target's stale value in place, and first-value-wins servers would read
// that one instead of the configured credential.
func applyQueryParams(u *url.URL, params []KV) {
	q := urlutil.NewOrderedParams()
	q.Decode(u.RawQuery)
	for _, p := range params {
		// compare keys in decoded form on both sides: a stored entry
		// (e.g. api%5Fkey=old) or a configured key carrying escapes names
		// the same parameter either way, so drop stale entries before
		// setting the new value - otherwise first-value-wins servers
		// keep reading the stale one. The key itself is stored exactly
		// as configured so its encoding survives Encode (ParamEncode
		// leaves %XX sequences untouched and would emit a decoded '+'
		// verbatim, which form parsers read as a space).
		cmp := p.Key
		if decoded, err := url.QueryUnescape(cmp); err == nil {
			cmp = decoded
		}
		stale := []string{}
		q.Iterate(func(k string, _ []string) bool {
			if k != p.Key {
				if decoded, err := url.QueryUnescape(k); err == nil && decoded == cmp {
					stale = append(stale, k)
				}
			}
			return true
		})
		for _, k := range stale {
			q.Del(k)
		}
		q.Set(p.Key, p.Value)
	}
	u.RawQuery = q.Encode()
}
