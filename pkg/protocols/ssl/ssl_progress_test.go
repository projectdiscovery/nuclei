package ssl

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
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

// A successful handshake is a completed request and has to show up in the
// scan counters, the way the other protocols report theirs.
func TestSSLCountsSuccessfulRequest(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(server.Close)
	address := strings.TrimPrefix(server.URL, "https://")

	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "ssl-progress"})
	executerOpts.IsMultiProtocol = true
	progress := &countingProgress{}
	executerOpts.Progress = progress

	request := &Request{ID: "ssl-progress", Address: "{{Hostname}}"}
	require.NoError(t, request.Compile(executerOpts))

	input := contextargs.NewWithInput(context.Background(), address)
	require.NoError(t, request.ExecuteWithResults(input, nil, nil, func(*output.InternalWrappedEvent) {}))

	require.Equal(t, uint64(1), progress.requests.Load(), "a successful handshake must be counted as a request")
	require.Equal(t, int64(0), progress.errors.Load())
}
