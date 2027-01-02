package authx

import (
	"encoding/base64"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

// A template header stored under a non-canonical spelling (template headers
// are assigned to the request map directly, preserving their case) must not
// survive next to the strategy's canonical Authorization: header names are
// case-insensitive, and both spellings would reach the wire.
func TestBearerTokenAuthStrategyReplacesDifferentlyCasedAuthorization(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, "https://example.com", nil)
	require.NoError(t, err)
	req.Header["authorization"] = []string{"Basic b2xk"}

	NewBearerTokenAuthStrategy(&Secret{Token: "tok"}).Apply(req)

	require.Len(t, req.Header, 1, "the differently-cased template header must not survive")
	require.Equal(t, "Bearer tok", req.Header.Get("Authorization"))
}

func TestBasicAuthStrategyReplacesDifferentlyCasedAuthorization(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, "https://example.com", nil)
	require.NoError(t, err)
	req.Header["AUTHORIZATION"] = []string{"Bearer stale"}

	NewBasicAuthStrategy(&Secret{Username: "u", Password: "p"}).Apply(req)

	require.Len(t, req.Header, 1, "the differently-cased template header must not survive")
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte("u:p"))
	require.Equal(t, want, req.Header.Get("Authorization"))
}
