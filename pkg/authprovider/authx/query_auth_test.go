package authx

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

// Every other auth strategy overrides a credential the request already
// carries (headers/bearer/basic Set, cookies deletes same-name cookies
// first). Query auth must do the same: when the request URL already has the
// configured key - a template placeholder or a redirect target's param -
// the old value must be replaced, not duplicated, because first-value-wins
// servers would read the stale credential.
func TestQueryAuthStrategyReplacesExistingParams(t *testing.T) {
	strategy := NewQueryAuthStrategy(&Secret{Params: []KV{{Key: "api_key", Value: "new"}}})

	req, err := http.NewRequest(http.MethodGet, "https://example.com/path?api_key=old&other=1", nil)
	require.NoError(t, err)
	strategy.Apply(req)

	values, err := url.ParseQuery(req.URL.RawQuery)
	require.NoError(t, err)
	require.Equal(t, []string{"new"}, values["api_key"], "existing api_key must be replaced, not duplicated")
	require.Equal(t, []string{"1"}, values["other"], "unrelated params must be preserved")
}

func TestQueryAuthStrategyReplacesExistingParamsRetryable(t *testing.T) {
	strategy := NewQueryAuthStrategy(&Secret{Params: []KV{{Key: "api_key", Value: "new"}}})

	req, err := retryablehttp.NewRequest(http.MethodGet, "https://example.com/path?api_key=old&other=1", nil)
	require.NoError(t, err)
	strategy.ApplyOnRR(req)

	values, err := url.ParseQuery(req.Request.URL.RawQuery)
	require.NoError(t, err)
	require.Equal(t, []string{"new"}, values["api_key"], "existing api_key must be replaced, not duplicated")
	require.Equal(t, []string{"1"}, values["other"], "unrelated params must be preserved")
}

func TestQueryAuthStrategyAddsMissingParams(t *testing.T) {
	strategy := NewQueryAuthStrategy(&Secret{Params: []KV{{Key: "api_key", Value: "new"}}})

	req, err := http.NewRequest(http.MethodGet, "https://example.com/path?other=1", nil)
	require.NoError(t, err)
	strategy.Apply(req)

	values, err := url.ParseQuery(req.URL.RawQuery)
	require.NoError(t, err)
	require.Equal(t, []string{"new"}, values["api_key"])
	require.Equal(t, []string{"1"}, values["other"])
}
