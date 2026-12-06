package authx

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

// A template header and a secret header of the same name in a different
// case must not both reach the wire: the secret replaces the template's
// value, keeping the secret's exact casing.
func TestHeadersAuthStrategyApplyReplacesDifferentlyCasedHeader(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, "https://example.com", nil)
	require.NoError(t, err)
	req.Header.Set("X-Api-Key", "old")

	s := NewHeadersAuthStrategy(&Secret{Headers: []KV{{Key: "X-API-Key", Value: "new"}}})
	s.Apply(req)

	require.Len(t, req.Header, 1, "the secret header must replace the template's differently-cased header, not add a twin")
	for k, v := range req.Header {
		require.Equal(t, "X-API-Key", k, "the secret's casing must be kept")
		require.Equal(t, []string{"new"}, v)
	}
}
