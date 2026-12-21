package utils

import (
	"errors"
	"net/http"
	"testing"

	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

func TestNewRemoteRetryableHTTPClientDefaultsAndRedirects(t *testing.T) {
	blocked := errors.New("blocked redirect")
	client := NewRemoteRetryableHTTPClient(func(string) error { return blocked })
	require.NotNil(t, client)
	require.NotNil(t, client.HTTPClient)
	require.NotNil(t, client.HTTPClient2)
	require.Equal(t, retryablehttp.DefaultOptionsSingle.Timeout, client.HTTPClient.Timeout)
	require.Equal(t, retryablehttp.DefaultOptionsSingle.Timeout, client.HTTPClient2.Timeout)

	req, err := http.NewRequest(http.MethodGet, "https://example.com/next", nil)
	require.NoError(t, err)
	via := []*http.Request{{}}
	require.ErrorIs(t, client.HTTPClient.CheckRedirect(req, via), blocked)
	require.ErrorIs(t, client.HTTPClient2.CheckRedirect(req, via), blocked)
}
