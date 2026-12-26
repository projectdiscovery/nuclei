package whois

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolinit"
)

// The scan runs one template against many inputs at once, and every one of
// them shares the request and its client. A query that waits for the previous
// one to finish makes a whois template as slow as the number of inputs times
// the server's latency, so the queries have to overlap.
func TestWhoisQueriesOverlap(t *testing.T) {
	const (
		queries  = 8
		latency  = 150 * time.Millisecond
		maxTotal = 500 * time.Millisecond
	)
	var inFlight sync.Mutex
	var current, highest int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		inFlight.Lock()
		current++
		if current > highest {
			highest = current
		}
		inFlight.Unlock()
		time.Sleep(latency)
		inFlight.Lock()
		current--
		inFlight.Unlock()
		w.Header().Set("Content-Type", "application/rdap+json")
		_, _ = fmt.Fprint(w, `{"objectClassName":"domain","ldhName":"example.com"}`)
	}))
	t.Cleanup(server.Close)

	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { protocolinit.Close(options.ExecutionId) })

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "whois-concurrency"})
	request := &Request{ID: "whois-concurrency", Query: "example.com", Server: server.URL}
	require.NoError(t, request.Compile(executerOpts))

	start := time.Now()
	var wg sync.WaitGroup
	for range queries {
		wg.Add(1)
		go func() {
			defer wg.Done()
			input := contextargs.NewWithInput(context.Background(), "example.com")
			_ = request.ExecuteWithResults(input, nil, nil, func(*output.InternalWrappedEvent) {})
		}()
	}
	wg.Wait()
	elapsed := time.Since(start)

	require.Greater(t, highest, 1, "no two queries were in flight at the same time: %d queries of %s took %s", queries, latency, elapsed)
	require.Less(t, elapsed, maxTotal, "%d queries of %s took %s", queries, latency, elapsed)
}

// A cancelled scan has to stop waiting for the server, not sit out the http
// timeout of the request that is in flight.
func TestWhoisStopsOnCancel(t *testing.T) {
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		<-release
		w.Header().Set("Content-Type", "application/rdap+json")
		_, _ = fmt.Fprint(w, `{"objectClassName":"domain","ldhName":"example.com"}`)
	}))
	t.Cleanup(server.Close)
	t.Cleanup(func() { close(release) })

	options := testutils.DefaultOptions.Copy()
	options.Timeout = 5
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { protocolinit.Close(options.ExecutionId) })

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "whois-cancel"})
	request := &Request{ID: "whois-cancel", Query: "example.com", Server: server.URL}
	require.NoError(t, request.Compile(executerOpts))

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- request.ExecuteWithResults(contextargs.NewWithInput(ctx, "example.com"), nil, nil, func(*output.InternalWrappedEvent) {})
	}()
	time.Sleep(50 * time.Millisecond)
	cancelled := time.Now()
	cancel()

	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)
		require.Less(t, time.Since(cancelled), 500*time.Millisecond, "the request kept running after the scan was cancelled")
	case <-time.After(3 * time.Second):
		t.Fatal("the request was still waiting on the server 3s after the scan was cancelled")
	}
}
