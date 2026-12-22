package http_test

//nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
import (
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	httpprotocol "github.com/projectdiscovery/nuclei/v3/pkg/protocols/http"
)

// TestRaceRequestKeepsItsGatedBody covers the body a race block is held on: the
// copies wait on a gate in the body reader, and the first send must not replace
// that reader, or every copy goes out at once and the race is not one.
func TestRaceRequestKeepsItsGatedBody(t *testing.T) {
	var firstBodyAt atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		firstBodyAt.CompareAndSwap(0, time.Now().UnixNano())
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	request := &httpprotocol.Request{
		ID:                 "race-gated-body",
		Method:             httpprotocol.HTTPMethodTypeHolder{MethodType: httpprotocol.HTTPPost},
		Raw:                []string{"POST / HTTP/1.1\r\nHost: {{Hostname}}\r\nContent-Length: 3\r\n\r\nx=1"},
		Threads:            5,
		Race:               true,
		RaceNumberRequests: 3,
	}
	compileWithCache(t, request, newDownHostErrorsCache(false))

	started := time.Now()
	_, err := executeSkippable(request, server.URL)
	require.NoError(t, err)

	first := firstBodyAt.Load()
	require.NotZero(t, first, "the server has to receive the body")
	elapsed := time.Duration(first - started.UnixNano())
	require.GreaterOrEqual(t, elapsed, 1500*time.Millisecond,
		"a race body waits on its gate, so the first copy cannot arrive before it opens")
}
