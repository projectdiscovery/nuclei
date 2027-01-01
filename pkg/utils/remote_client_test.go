package utils

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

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

type redirectingRoundTripper struct{ requests *atomic.Int32 }

func (rt redirectingRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	rt.requests.Add(1)
	if req.URL.Host == "allowed.example" {
		header := http.Header{}
		header.Set("Location", "https://unlisted.example/template.yaml")
		return &http.Response{StatusCode: http.StatusFound, Header: header, Body: io.NopCloser(strings.NewReader("")), Request: req}, nil
	}
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("id: unlisted")), Request: req}, nil
}

func TestNewRemoteRetryableHTTPClientRejectedRedirectIsNotRetried(t *testing.T) {
	blocked := errors.New("host not in remote-template-domain allowlist")
	client := NewRemoteRetryableHTTPClient(func(rawURL string) error {
		if strings.Contains(rawURL, "unlisted.example") {
			return blocked
		}
		return nil
	})
	require.NotNil(t, client)
	var requests atomic.Int32
	client.HTTPClient.Transport = redirectingRoundTripper{requests: &requests}
	client.HTTPClient2.Transport = redirectingRoundTripper{requests: &requests}

	start := time.Now()
	_, err := client.Get("https://allowed.example/template.yaml")
	require.ErrorIs(t, err, blocked)
	require.Equal(t, int32(1), requests.Load(), "a rejected redirect must not be retried")
	require.Less(t, time.Since(start), 5*time.Second)
}

func TestNewRemoteRetryableHTTPClientDisablesKeepAlives(t *testing.T) {
	client := NewRemoteRetryableHTTPClient(func(string) error { return nil })
	require.NotNil(t, client)
	transport, ok := client.HTTPClient.Transport.(*http.Transport)
	require.True(t, ok)
	require.True(t, transport.DisableKeepAlives, "a client built per fetch must not keep idle connections")
}
