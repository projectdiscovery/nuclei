package http_test

//nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	httpprotocol "github.com/projectdiscovery/nuclei/v3/pkg/protocols/http"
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
