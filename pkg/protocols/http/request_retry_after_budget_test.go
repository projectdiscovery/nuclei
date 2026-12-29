package http

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
)

// A resend gets the send budget again, not what is left of the attempt that was
// refused. The first attempt spends most of its budget on the response that
// asks for the resend, and the resend then needs its own time to arrive.
func TestRetryAfterResendGetsTheSendBudget(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	timeouts := *options.GetTimeouts()
	timeouts.HttpTimeout = 2 * time.Second
	options.SetTimeouts(&timeouts)
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		// Each attempt takes most of the budget before it answers.
		time.Sleep(1200 * time.Millisecond)
		if requests.Add(1) == 1 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)

			return
		}

		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("resend answered"))
	}))
	t.Cleanup(server.Close)

	request := &Request{ //nolint:exhaustruct,exhaustruct_v5 // zero values are the template defaults
		Raw:        []string{"GET /first HTTP/1.1\nHost: {{Hostname}}"},
		RetryAfter: true,
	}

	executerOpts := testutils.NewMockExecuterOptions(options, nil)
	require.NoError(t, request.Compile(executerOpts))

	err := request.ExecuteWithResults(
		contextargs.NewWithInput(t.Context(), server.URL),
		make(output.InternalEvent),
		make(output.InternalEvent),
		func(*output.InternalWrappedEvent) {},
	)

	require.NoError(t, err, "the resend keeps the budget, so the slow answer still arrives")
	require.Equal(t, int32(2), requests.Load(), "the refused attempt and its resend both reached the server")
}
