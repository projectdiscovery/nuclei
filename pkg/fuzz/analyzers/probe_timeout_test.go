package analyzers

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/fuzz"
	"github.com/projectdiscovery/nuclei/v3/pkg/fuzz/component"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

// unfinishedResponse is a server that sends headers and then leaves the body
// unfinished until the request is cancelled.
func unfinishedResponse(t *testing.T) *httptest.Server {
	t.Helper()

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
	t.Cleanup(func() {
		close(release)
		server.Close()
	})

	return server
}

// A probe is rebuilt from the original request, so it carries no deadline of its
// own, and the client an analyzer reuses can carry no clock: without the probe
// timeout the analyzer waits on a body that never ends, and the worker behind it
// waits with it.
func TestDoAndReadBodyWithinEndsAProbeAtItsTimeout(t *testing.T) {
	server := unfinishedResponse(t)

	req, err := retryablehttp.NewRequest(http.MethodGet, server.URL, nil)
	require.NoError(t, err)
	client := retryablehttp.NewClient(retryablehttp.DefaultOptionsSingle)

	done := make(chan error, 1)
	go func() {
		_, _, err := DoAndReadBodyWithin(client, req, 200*time.Millisecond)
		done <- err
	}()

	select {
	case err := <-done:
		require.Error(t, err, "a probe whose body never ends has to end anyway")
	case <-time.After(5 * time.Second):
		t.Fatal("the probe waited for a response body that never ended")
	}
}

// The analyzers that only read a body go through the shared path, so the timeout
// they are given is the one their probes get.
func TestSendValueAndReadBodyBoundsItsProbe(t *testing.T) {
	server := unfinishedResponse(t)

	// a real generated request fuzzing the q query parameter
	raw, err := retryablehttp.NewRequest(http.MethodGet, server.URL+"/?q=value", nil)
	require.NoError(t, err)
	query := component.NewQuery()
	parsed, err := query.Parse(raw)
	require.NoError(t, err)
	require.True(t, parsed, "the query component must parse the request")

	options := &Options{
		HttpClient:   retryablehttp.NewClient(retryablehttp.DefaultOptionsSingle),
		ProbeTimeout: 200 * time.Millisecond,
		FuzzGenerated: fuzz.GeneratedRequest{
			Request:       raw,
			Component:     query,
			Parameter:     "q",
			Key:           "q",
			Value:         "value",
			OriginalValue: "value",
		},
	}

	done := make(chan error, 1)
	go func() {
		_, err := SendValueAndReadBody(options, "value")
		done <- err
	}()

	select {
	case err := <-done:
		require.Error(t, err, "the shared probe path bounds its probe")
	case <-time.After(5 * time.Second):
		t.Fatal("the shared probe path waited for a response body that never ended")
	}
}
