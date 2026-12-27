package whois

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
)

// countingProgress records the request and error counters the scan reports.
type countingProgress struct {
	requests atomic.Uint64
	errors   atomic.Int64
}

func (p *countingProgress) Stop()                         {}
func (p *countingProgress) Init(int64, int, int64)        {}
func (p *countingProgress) AddToTotal(int64)              {}
func (p *countingProgress) IncrementRequests()            { p.requests.Add(1) }
func (p *countingProgress) SetRequests(count uint64)      { p.requests.Add(count) }
func (p *countingProgress) IncrementMatched()             {}
func (p *countingProgress) IncrementErrorsBy(count int64) { p.errors.Add(count) }
func (p *countingProgress) IncrementFailedRequestsBy(count int64) {
	p.requests.Add(uint64(count))
	p.errors.Add(count)
}

// A completed lookup is a finished request and has to show up in the scan
// counters, the way the other protocols report theirs.
func TestWhoisCountsSuccessfulRequest(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/rdap+json")
		_, _ = w.Write([]byte(`{"objectClassName":"domain","ldhName":"example.com"}`))
	}))
	t.Cleanup(server.Close)

	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "whois-progress"})
	progress := &countingProgress{}
	executerOpts.Progress = progress

	request := &Request{ID: "whois-progress", Query: "example.com", Server: server.URL}
	require.NoError(t, request.Compile(executerOpts))

	input := contextargs.NewWithInput(context.Background(), "example.com")
	require.NoError(t, request.ExecuteWithResults(input, nil, nil, func(*output.InternalWrappedEvent) {}))

	require.Equal(t, uint64(1), progress.requests.Load(), "a completed lookup must be counted as a request")
	require.Equal(t, int64(0), progress.errors.Load())
}

// A lookup the server failed is a failed request: the scan counters and the
// request log have to say so instead of the query disappearing from both.
func TestWhoisCountsFailedRequest(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(server.Close)

	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "whois-progress-failure"})
	progress := &countingProgress{}
	executerOpts.Progress = progress

	request := &Request{ID: "whois-progress-failure", Query: "example.com", Server: server.URL}
	require.NoError(t, request.Compile(executerOpts))

	input := contextargs.NewWithInput(context.Background(), "example.com")
	require.Error(t, request.ExecuteWithResults(input, nil, nil, func(*output.InternalWrappedEvent) {}))

	require.EqualValues(t, 1, progress.requests.Load(), "a failed lookup must be counted as a request")
	require.EqualValues(t, 1, progress.errors.Load(), "a failed lookup must be counted as an error")
}

// A cancelled scan sends nothing and reports the cancellation, not a failure.
func TestWhoisDoesNotQueryWhenCancelled(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		hits.Add(1)
	}))
	t.Cleanup(server.Close)

	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "whois-cancelled"})
	progress := &countingProgress{}
	executerOpts.Progress = progress

	request := &Request{ID: "whois-cancelled", Query: "example.com", Server: server.URL}
	require.NoError(t, request.Compile(executerOpts))

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	input := contextargs.NewWithInput(ctx, "example.com")
	require.ErrorIs(t, request.ExecuteWithResults(input, nil, nil, func(*output.InternalWrappedEvent) {}), context.Canceled)

	require.Zero(t, hits.Load(), "a cancelled scan still queried the server")
	require.EqualValues(t, 0, progress.errors.Load(), "a cancellation is not a failed request")
}
