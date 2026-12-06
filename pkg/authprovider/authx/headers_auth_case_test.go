package authx

import (
	"net/http"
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

	req := newReq()
	strategy.ApplyOnRR(req)
	_, hasTwin := req.Header["x-api-key"]
	require.False(t, hasTwin, "differently cased twin header must be replaced, got headers %v", req.Header)
	require.Equal(t, []string{"fresh"}, req.Header["X-API-Key"], "secret header keeps its configured casing")

	req = newReq()
	strategy.Apply(req.Request)
	_, hasTwin = req.Header["x-api-key"]
	require.False(t, hasTwin, "differently cased twin header must be replaced, got headers %v", req.Header)
	require.Equal(t, []string{"fresh"}, req.Header["X-API-Key"])
}
