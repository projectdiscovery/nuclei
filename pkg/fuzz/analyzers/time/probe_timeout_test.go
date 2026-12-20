package time

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/retryablehttp-go"
)

// A probe is rebuilt from the original request, so it carries no deadline of its
// own, and the client a scan reuses can carry no timeout either: a redirect
// chain is bounded by the request's send deadline instead. A server that sends
// headers and then leaves the body unfinished therefore held the analyzer, and
// the worker behind it, until the scan ended.
func TestProbeTimeoutBoundsAnUnfinishedResponse(t *testing.T) {
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<html>"))
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(func() { close(release); server.Close() })

	req, err := retryablehttp.NewRequest(http.MethodGet, server.URL, nil)
	require.NoError(t, err)
	client := retryablehttp.NewClient(retryablehttp.DefaultOptionsSingle)

	done := make(chan error, 1)
	go func() {
		_, err := doHTTPRequestWithTimeTracing(req, client, 200*time.Millisecond)
		done <- err
	}()

	select {
	case err := <-done:
		require.Error(t, err, "a probe whose body never ends has to end anyway")
	case <-time.After(5 * time.Second):
		t.Fatal("the probe waited for a response body that never ended")
	}
}
