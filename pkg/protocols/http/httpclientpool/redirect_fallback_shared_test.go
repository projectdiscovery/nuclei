package httpclientpool

import (
	"container/list"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

// A template that reuses the response another template already fetched gets the
// same 3xx the sender got, so a Location the client cannot parse is kept for it
// too, and the exchange does not fail with no response.
func TestASharedRedirectItCannotParseIsKeptForTheReuser(t *testing.T) {
	var served atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		served.Add(1)
		w.Header().Set("Location", `\\127.0.0.1:1/x`)
		w.WriteHeader(http.StatusFound)
	}))
	t.Cleanup(server.Close)

	client := &http.Client{Transport: &sharingTransport{
		base: &connTrackingTransport{base: http.DefaultTransport},
		shared: &sharedResponses{
			entries:  make(map[string]*sharedEntry),
			order:    list.New(),
			maxBytes: sharedResponsesMaxBytes,
		},
	}}

	send := func(templateID string) *http.Response {
		ctx := WithRedirectFallback(WithSharedResponse(t.Context(), templateID))
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL, nil)
		require.NoError(t, err)
		resp, err := client.Do(req)
		if resp != nil {
			_ = resp.Body.Close()
		}
		require.Error(t, err, "the client cannot resolve this Location")
		return TakeRedirectFallback(ctx)
	}

	first := send("template-a")
	require.NotNil(t, first)
	require.Equal(t, http.StatusFound, first.StatusCode)

	second := send("template-b")
	require.Equal(t, int32(1), served.Load(), "the second template reuses the stored response")
	require.NotNil(t, second, "the reuser's 3xx was dropped")
	require.Equal(t, http.StatusFound, second.StatusCode)
	require.Equal(t, `\\127.0.0.1:1/x`, second.Header.Get("Location"))
}
