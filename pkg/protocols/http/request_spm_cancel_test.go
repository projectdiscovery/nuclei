package http_test

//nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	httpprotocol "github.com/projectdiscovery/nuclei/v3/pkg/protocols/http"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/httpbody"
)

//nolint:paralleltest // testutils.Init state is shared
func TestStopAtFirstMatchPreservesErrorsOnUnresponsiveHost(t *testing.T) {
	cases := []struct {
		name    string
		request func() *httpprotocol.Request
	}{
		{
			name: "parallel",
			request: func() *httpprotocol.Request {
				return &httpprotocol.Request{
					ID:               "spm-unresponsive-parallel",
					Method:           methodGet(),
					Path:             []string{skipPathPayload},
					Payloads:         map[string]any{"v": numberedPayloads(4)},
					Threads:          2,
					StopAtFirstMatch: true,
					Operators:        matchStatusOK(),
				}
			},
		},
		{
			name: "race",
			request: func() *httpprotocol.Request {
				return &httpprotocol.Request{
					ID:                 "spm-unresponsive-race",
					Method:             methodGet(),
					Path:               []string{skipPathA},
					Race:               true,
					RaceNumberRequests: 2,
					StopAtFirstMatch:   true,
					Operators:          matchStatusOK(),
				}
			},
		},
		{
			name: "pipeline",
			request: func() *httpprotocol.Request {
				req := pipelined("spm-unresponsive-pipeline", map[string]any{"v": numberedPayloads(4)}, skipPathPayload)
				req.StopAtFirstMatch = true
				req.Operators = matchStatusOK()
				return req
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addr := closedAddress(t)
			req := tc.request()
			compileWithCache(t, req, newDownHostErrorsCache(true))

			matches, err := executeSkippable(req, "http://"+addr)
			require.Zero(t, matches)
			require.Error(t, err)
		})
	}
}

//nolint:paralleltest // testutils.Init state is shared
func TestStopAtFirstMatchPreservesParentCancelError(t *testing.T) {
	cases := []struct {
		name    string
		request func() *httpprotocol.Request
	}{
		{
			name: "parallel",
			request: func() *httpprotocol.Request {
				return &httpprotocol.Request{
					ID:               "spm-cancel-parallel",
					Method:           methodGet(),
					Path:             []string{skipPathPayload},
					Payloads:         map[string]any{"v": numberedPayloads(2)},
					Threads:          2,
					StopAtFirstMatch: true,
					Operators:        matchStatusOK(),
				}
			},
		},
		{
			name: "race",
			request: func() *httpprotocol.Request {
				return &httpprotocol.Request{
					ID:                 "spm-cancel-race",
					Method:             methodGet(),
					Path:               []string{skipPathA},
					Race:               true,
					RaceNumberRequests: 2,
					StopAtFirstMatch:   true,
					Operators:          matchStatusOK(),
				}
			},
		},
		{
			name: "pipeline",
			request: func() *httpprotocol.Request {
				req := pipelined("spm-cancel-pipeline", map[string]any{"v": numberedPayloads(2)}, skipPathPayload)
				req.StopAtFirstMatch = true
				req.Operators = matchStatusOK()
				return req
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addr := closedAddress(t)
			req := tc.request()
			compileWithCache(t, req, newDownHostErrorsCache(false))

			ctx, cancel := context.WithCancel(t.Context())
			cancel()

			var matches atomic.Int32
			err := req.ExecuteWithResults(
				contextargs.NewWithInput(ctx, "http://"+addr),
				make(output.InternalEvent),
				make(output.InternalEvent),
				func(event *output.InternalWrappedEvent) {
					if event != nil && event.HasOperatorResult() {
						matches.Add(1)
					}
				},
			)
			require.Zero(t, matches.Load())
			require.ErrorIs(t, err, context.Canceled)
		})
	}
}

//nolint:paralleltest // testutils.Init state is shared
func TestPipelineStopAtFirstMatchPreservesInFlightCancelError(t *testing.T) {
	address, arrived, release := holdingServer(t)

	req := pipelined("spm-inflight-cancel-pipeline", map[string]any{"v": numberedPayloads(1)}, skipPathPayload)
	req.StopAtFirstMatch = true
	req.Operators = operators.Operators{
		Matchers: []*matchers.Matcher{{Type: matchers.MatcherTypeHolder{MatcherType: matchers.StatusMatcher}, Status: []int{201}}},
	}
	compileWithCache(t, req, newDownHostErrorsCache(false))

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	go func() {
		select {
		case <-arrived:
			cancel()
			release()
		case <-time.After(10 * time.Second):
			release()
		}
	}()

	var matches atomic.Int32
	err := req.ExecuteWithResults(
		contextargs.NewWithInput(ctx, "http://"+address),
		make(output.InternalEvent),
		make(output.InternalEvent),
		func(event *output.InternalWrappedEvent) {
			if event != nil && event.HasOperatorResult() {
				matches.Add(1)
			}
		},
	)
	require.Zero(t, matches.Load())
	require.ErrorIs(t, err, context.Canceled)
}

//nolint:paralleltest // testutils.Init state is shared
func TestParallelStopAtFirstMatchDoesNotWaitForBudgetAfterCancel(t *testing.T) {
	const size = httpbody.MinBudgetedBody

	addr := closedAddress(t)
	req := &httpprotocol.Request{
		ID:               "spm-parallel-cancel-budget",
		Method:           httpprotocol.HTTPMethodTypeHolder{MethodType: httpprotocol.HTTPPost},
		Path:             []string{skipPathPayload},
		Body:             `{{repeat("A", 1048576)}}`,
		Payloads:         map[string]any{"v": numberedPayloads(2)},
		Threads:          1,
		StopAtFirstMatch: true,
		Operators:        matchStatusOK(),
	}

	budget := httpbody.NewBudget(size)
	progress := compileWithBudget(t, req, newDownHostErrorsCache(true), budget)

	// On the second iteration, acquire the entire budget. That blocks until the
	// worker finishes the first request against the closed address, marks it
	// unresponsive (calling spmHandler.Cancel), and releases its reservation.
	// Holding the budget simulates an unrelated block occupying it when the
	// producer reaches its pre-reservation guard.
	var holdRelease func()
	t.Cleanup(func() {
		if holdRelease != nil {
			holdRelease()
		}
	})
	progress.onRequest = func(count int64) {
		if count != 2 {
			return
		}
		release, err := budget.Acquire(t.Context(), size)
		require.NoError(t, err)
		holdRelease = release
	}

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()

	var matches atomic.Int32
	err := req.ExecuteWithResults(
		contextargs.NewWithInput(ctx, "http://"+addr),
		make(output.InternalEvent),
		make(output.InternalEvent),
		func(event *output.InternalWrappedEvent) {
			if event != nil && event.HasOperatorResult() {
				matches.Add(1)
			}
		},
	)
	require.Zero(t, matches.Load())
	require.Error(t, err)
	require.NotErrorIs(t, err, context.DeadlineExceeded)
}

// A parallel worker cancelled while it waits for a rate-limit token may leave
// no result, so the input's cancel has to be reported after Wait. The worker
// picks its way out at random, so the case runs several times.
//
//nolint:paralleltest // testutils.Init state is shared
func TestParallelPreservesCancelWhileWaitingForRateLimit(t *testing.T) {
	for _, stop := range []bool{true, false} {
		name := "stop_at_first_match_disabled"
		if stop {
			name = "stop_at_first_match"
		}
		t.Run(name, func(t *testing.T) {
			for range 4 {
				require.ErrorIs(t, executeCancelledWhileRateLimited(t, stop), context.Canceled)
			}
		})
	}
}

//nolint:exhaustruct,exhaustruct_v5 // fixtures keep zero-value defaults
func executeCancelledWhileRateLimited(t *testing.T, stop bool) error {
	t.Helper()

	arrived := make(chan struct{}, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		arrived <- struct{}{}
	}))
	defer server.Close()

	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	// one token a minute: the second request waits on the limiter
	options.RateLimit = 1
	options.RateLimitDuration = time.Minute
	testutils.Init(options)
	defer testutils.Cleanup(options)

	req := &httpprotocol.Request{
		ID:               "spm-parallel-cancel-rate-limit",
		Method:           methodGet(),
		Path:             []string{skipPathPayload},
		Payloads:         map[string]any{"v": numberedPayloads(2)},
		Threads:          1,
		StopAtFirstMatch: stop,
		Operators:        matchStatusOK(),
	}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   req.ID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: skipTestName},
	})
	defer executerOpts.RateLimiter.Stop()
	executerOpts.HostErrorsCache = newDownHostErrorsCache(false)
	require.NoError(t, req.Compile(executerOpts))

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() {
		select {
		case <-arrived:
			time.Sleep(100 * time.Millisecond)
		case <-time.After(10 * time.Second):
		}
		cancel()
	}()

	return req.ExecuteWithResults(contextargs.NewWithInput(ctx, server.URL),
		make(output.InternalEvent), make(output.InternalEvent), func(*output.InternalWrappedEvent) {})
}
