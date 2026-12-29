package http

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/fuzz"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/stretchr/testify/require"
)

type countingProgress struct {
	testutils.MockProgressClient
	total    atomic.Int64
	requests atomic.Int64
}

func (p *countingProgress) AddToTotal(delta int64) { p.total.Add(delta) }

func (p *countingProgress) IncrementRequests() { p.requests.Add(1) }

func TestFuzzingRequestsAreCountedInProgressTotal(t *testing.T) {
	var received atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received.Add(1)
	}))
	defer server.Close()

	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	options.DAST = true
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })
	executorOptions := testutils.NewMockExecuterOptions(options, nil)
	t.Cleanup(executorOptions.RateLimiter.Stop)
	progress := &countingProgress{}
	executorOptions.Progress = progress
	request := &Request{Fuzzing: []*fuzz.Rule{
		{Part: "query", Type: "postfix", Mode: "single", Fuzz: fuzz.SliceOrMapSlice{Value: []string{"x1", "x2", "x3"}}},
	}}
	require.NoError(t, request.Compile(executorOptions))
	require.Zero(t, request.Requests())

	input := contextargs.NewWithInput(context.Background(), server.URL+"/?a=1&b=2")
	err := request.executeFuzzingRule(input, nil, func(*output.InternalWrappedEvent) {})
	require.NoError(t, err)

	require.EqualValues(t, 6, received.Load())
	require.EqualValues(t, 6, progress.requests.Load())
	require.EqualValues(t, 6, progress.total.Load())
}

func TestFuzzingRequestWithRawAndPayloadsCountsNothingUpFront(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	options.DAST = true
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })
	executorOptions := testutils.NewMockExecuterOptions(options, nil)
	t.Cleanup(executorOptions.RateLimiter.Stop)

	// like dast/vulnerabilities/sqli/time-based-sqli.yaml: execution takes the
	// fuzzing branch, so the raw requests and payloads are never sent as such
	request := &Request{
		Raw:      []string{"GET /?q={{p}} HTTP/1.1\nHost: {{Hostname}}\n\n"},
		Payloads: map[string]interface{}{"p": []string{"1", "2", "3"}},
		Fuzzing: []*fuzz.Rule{
			{Part: "query", Type: "postfix", Mode: "single", Fuzz: fuzz.SliceOrMapSlice{Value: []string{"{{p}}"}}},
		},
	}
	require.NoError(t, request.Compile(executorOptions))
	require.Zero(t, request.Requests())
}

// A URL input carries no User-Agent, so the fuzzing path picks one per
// template. Two templates that send the same mutated request share one
// response, the way templates that set no User-Agent do outside fuzzing.
func TestFuzzingRequestsFromAURLShareAResponseAcrossTemplates(t *testing.T) {
	var received atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received.Add(1)
	}))
	defer server.Close()

	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	options.DAST = true
	// other tests in the package leave a custom User-Agent in the defaults
	options.CustomHeaders = nil
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	send := func(templateID string, headers map[string]string) {
		executorOptions := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: templateID})
		t.Cleanup(executorOptions.RateLimiter.Stop)
		request := &Request{Headers: headers, Fuzzing: []*fuzz.Rule{
			{Part: "query", Type: "postfix", Mode: "single", Fuzz: fuzz.SliceOrMapSlice{Value: []string{"x1"}}},
		}}
		require.NoError(t, request.Compile(executorOptions))
		require.True(t, request.sharesResponse)

		input := contextargs.NewWithInput(context.Background(), server.URL+"/?a=1")
		require.NoError(t, request.executeFuzzingRule(input, nil, func(*output.InternalWrappedEvent) {}))
	}

	send("fuzz-one", nil)
	send("fuzz-two", nil)
	require.EqualValues(t, 1, received.Load(), "the User-Agent nuclei picked is not part of the request")

	send("fuzz-three", map[string]string{"User-Agent": "myprop/one"})
	send("fuzz-four", map[string]string{"User-Agent": "myprop/two"})
	require.EqualValues(t, 3, received.Load(), "one a template sets replaces the pick and is")
}
