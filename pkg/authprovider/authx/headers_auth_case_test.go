package authx

import (
	"net/http"
	"strings"
	"testing"

	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

func TestHeadersAuthStrategyReplacesDifferentlyCasedSecretHeader(t *testing.T) {
	newReq := func() *retryablehttp.Request {
		req, err := retryablehttp.NewRequest(http.MethodGet, "https://example.com", nil)
		require.NoError(t, err)
		// a template-set header under a different casing
		req.Header["x-api-key"] = []string{"stale"}
		return req
	}
	strategy := NewHeadersAuthStrategy(&Secret{Headers: []KV{{Key: "X-API-Key", Value: "fresh"}}})

	keysOf := func(req *retryablehttp.Request) []string {
		var ks []string
		for k := range req.Header {
			if strings.EqualFold(k, "x-api-key") {
				ks = append(ks, k)
			}
		}
		return ks
	}

	req := newReq()
	strategy.ApplyOnRR(req)
	ks := keysOf(req)
	require.Equal(t, []string{"X-API-Key"}, ks, "differently cased twin header must be replaced, got headers %v", req.Header)
	require.Equal(t, []string{"fresh"}, req.Header[ks[0]], "secret header keeps its configured casing")

	req = newReq()
	strategy.Apply(req.Request)
	ks = keysOf(req)
	require.Equal(t, []string{"X-API-Key"}, ks, "differently cased twin header must be replaced, got headers %v", req.Header)
	require.Equal(t, []string{"fresh"}, req.Header[ks[0]])
}
