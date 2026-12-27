package analyzers

import (
	"io"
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

// The analyzers that only read response headers (cors, crlf, redirect) send
// through DoWithin for the same reason: the client they reuse may carry no clock,
// so a host that never answers would hold the analyzer for good.
func TestDoWithinEndsAProbeAtItsTimeout(t *testing.T) {
	server := unfinishedResponse(t)

	req, err := retryablehttp.NewRequest(http.MethodGet, server.URL, nil)
	require.NoError(t, err)
	client := retryablehttp.NewClient(retryablehttp.DefaultOptionsSingle)

	done := make(chan error, 1)
	go func() {
		resp, err := DoWithin(client, req, 200*time.Millisecond)
		if err != nil {
			done <- err
			return
		}
		defer func() {
			_ = resp.Body.Close()
		}()
		_, err = io.ReadAll(resp.Body)
		done <- err
	}()

	select {
	case err := <-done:
		require.Error(t, err, "a body that never ends has to end at the probe timeout")
	case <-time.After(5 * time.Second):
		t.Fatal("a probe on a host that never finishes its response has to end at its probe timeout")
	}
}

// A probe with no budget is sent as it is, so a caller that has no bound to give
// keeps the behaviour it had.
func TestDoWithinWithoutATimeoutSendsTheProbeAsItIs(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Probe", "answered")
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)

	req, err := retryablehttp.NewRequest(http.MethodGet, server.URL, nil)
	require.NoError(t, err)
	client := retryablehttp.NewClient(retryablehttp.DefaultOptionsSingle)

	resp, err := DoWithin(client, req, 0)
	require.NoError(t, err)
	require.Equal(t, "answered", resp.Header.Get("X-Probe"))
	_ = resp.Body.Close()
}
