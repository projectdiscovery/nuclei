package network //nolint:testpackage // it uses the unexported request helpers of this package

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolinit"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

// A conversation the cancellation cut short is not an answer: the command the
// template would have sent never went out, so a negative matcher on the data
// that was never sent reports a finding for a host that was never asked.
func TestACancelledMultiStepRequestWritesNoResult(t *testing.T) {
	address, received := networkCancelServer(t, func(conn net.Conn) {
		_, _ = conn.Write([]byte("pong"))
		<-t.Context().Done()
	})

	request := newTwoStepRequest(t, []*matchers.Matcher{{
		Type:     matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
		Words:    []string{"NOAUTH"},
		Negative: true,
	}})

	var results atomic.Int32
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- request.ExecuteWithResults(contextargs.NewWithInput(ctx, address), nil, nil, func(event *output.InternalWrappedEvent) {
			if event.OperatorsResult != nil && event.OperatorsResult.Matched {
				results.Add(1)
			}
		})
	}()

	select {
	case <-received:
	case <-time.After(5 * time.Second):
		t.Fatal("the peer did not receive the request")
	}
	cancel()

	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)
		require.Zero(t, results.Load(), "a command the scan never sent must not produce a result")
	case <-time.After(8 * time.Second):
		t.Fatal("the read did not end with the scan")
	}
}

// A reply the cancellation cut before the bytes the step asked for is a fragment:
// matching it answers a question about a response that never finished arriving,
// and a negative matcher reads the rest as absent.
func TestACancelledStepWithAPartialReplyWritesNoResult(t *testing.T) {
	address, received := networkCancelServer(t, func(conn net.Conn) {
		_, _ = conn.Write([]byte("NOAU"))
		<-t.Context().Done()
	})

	request := newCancelledStepRequest(t, []*matchers.Matcher{{
		Type:     matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
		Words:    []string{"NOAUTH"},
		Negative: true,
	}}, &Input{Data: "ping", Read: 8})

	var results atomic.Int32
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- request.ExecuteWithResults(contextargs.NewWithInput(ctx, address), nil, nil, func(event *output.InternalWrappedEvent) {
			if event.OperatorsResult != nil && event.OperatorsResult.Matched {
				results.Add(1)
			}
		})
	}()

	select {
	case <-received:
	case <-time.After(5 * time.Second):
		t.Fatal("the peer did not receive the request")
	}
	// let the four bytes the peer sent reach the read before the cancel cuts it
	time.Sleep(100 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)
		require.Zero(t, results.Load(), "a reply cut before its bytes must not produce a result")
	case <-time.After(8 * time.Second):
		t.Fatal("the read did not end with the scan")
	}
}

// newTwoStepRequest builds a request whose second step only runs if the scan is
// still live after the first step's reply.
func newTwoStepRequest(t *testing.T, matcherList []*matchers.Matcher) *Request {
	t.Helper()

	options := testutils.DefaultOptions.Copy()
	options.Timeout = 1
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { protocolinit.Close(options.ExecutionId) })

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: t.Name()})
	request := &Request{
		ID:       t.Name(),
		Address:  []string{"{{Hostname}}"},
		Inputs:   []*Input{{Data: "ping", Read: 4, Name: "banner"}, {Data: "cmd", Read: 4}},
		Matchers: matcherList,
	}
	require.NoError(t, request.Compile(executerOpts))
	request.options.Options.SetTimeouts(&types.Timeouts{TcpReadTimeout: time.Second})

	return request
}
