package httpclientpool

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/utils/httpbody"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

// A request whose body is still being written when the connection drops is
// retried by retryablehttp with the same body reader. nuclei hands it a
// rewinding body (httpbody), which rewinds once a read reaches EOF, so a body
// the failed attempt stopped reading partway is resent from where it stopped.
// The retry then carries fewer bytes than its Content-Length and the request
// fails even though the next attempt was served.
func TestRetriedRequestResendsItsWholeBody(t *testing.T) {
	var attempts atomic.Int32
	var mu sync.Mutex
	var served []int

	// Larger than the socket buffers on both sides, so the write cannot finish
	// before the connection is dropped.
	payload := bytes.Repeat([]byte("a"), 32<<20)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if attempts.Add(1) == 1 {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				return
			}
			// Take a little of the upload and drop the connection while the
			// client is still writing the rest.
			buf := make([]byte, 1024)
			_, _ = conn.Read(buf)
			_ = conn.Close()
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return
		}
		mu.Lock()
		served = append(served, len(body))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	opts := newTestOptions(t, "retry-body")
	opts.Retries = 1
	client, err := Get(opts, &Configuration{}, server.URL)
	require.NoError(t, err)

	req, err := retryablehttp.NewRequest(http.MethodPost, server.URL, nil)
	require.NoError(t, err)
	httpbody.Set(req, payload)

	resp, err := client.Do(req)
	require.NoError(t, err, "the retry has to resend the body the failed attempt did not send")
	_, _ = io.Copy(io.Discard, resp.Body)
	require.NoError(t, resp.Body.Close())

	require.Equal(t, int32(2), attempts.Load(), "the first attempt has to fail and the second be served")
	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, []int{len(payload)}, served, "the served attempt has to carry the whole body")
}
