package network //nolint:testpackage // it uses the unexported request helpers of this package

import (
	"context"
	"io"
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

// networkCancelServer starts a listener that reads one "ping" and then runs
// answer, so a test can control when (or whether) a reply arrives.
func networkCancelServer(t *testing.T, answer func(conn net.Conn)) (string, <-chan struct{}) {
	t.Helper()

	var listenConfig net.ListenConfig
	listener, err := listenConfig.Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })

	received := make(chan struct{})
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
			return
		}
		var data [4]byte
		if _, err := io.ReadFull(conn, data[:]); err != nil {
			return
		}
		close(received)
		answer(conn)
	}()

	return listener.Addr().String(), received
}

func newCancelledStepRequest(t *testing.T, matcherList []*matchers.Matcher, input *Input) *Request {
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
		Inputs:   []*Input{input},
		Matchers: matcherList,
	}
	require.NoError(t, request.Compile(executerOpts))
	request.options.Options.SetTimeouts(&types.Timeouts{TcpReadTimeout: time.Second})

	return request
}

// A scan cancelled before the target answered has no reply to match. Building
// the event on an empty response matches a length-based or negative matcher for
// a host that sent nothing, which is a finding the base never wrote.
func TestCancelledScanWithoutAReplyWritesNoResult(t *testing.T) {
	address, received := networkCancelServer(t, func(conn net.Conn) {
		<-t.Context().Done()
	})

	request := newCancelledStepRequest(t, []*matchers.Matcher{{
		Type: matchers.MatcherTypeHolder{MatcherType: matchers.DSLMatcher},
		DSL:  []string{"len(data) == 0"},
	}}, &Input{Data: "ping", Read: 4, Name: "first"})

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
		require.Zero(t, results.Load(), "a host that never answered must not produce a result")
	case <-time.After(8 * time.Second):
		t.Fatal("the read did not end with the scan")
	}
}

// An answer that arrives just after the cancel, collected by the final read,
// belongs to the step that was cut before its first byte: a matcher on that
// step's name has to see it.
func TestReplyCollectedAfterCancelIsNotMatched(t *testing.T) {
	address, received := networkCancelServer(t, func(conn net.Conn) {
		time.Sleep(100 * time.Millisecond)
		_, _ = conn.Write([]byte("pong"))
		<-t.Context().Done()
	})

	request := newCancelledStepRequest(t, []*matchers.Matcher{{
		Part:  "banner",
		Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
		Words: []string{"pong"},
	}}, &Input{Data: "ping", Read: 4, Name: "banner"})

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
		require.ErrorIs(t, err, context.Canceled, "the request did not end with the cancellation")
		require.Zero(t, results.Load(), "a conversation the cancel cut short was matched")
	case <-time.After(8 * time.Second):
		t.Fatal("the read did not end with the scan")
	}
}

// a step whose read is satisfied as the cancel lands is not the whole answer:
// the final read still runs, so a negative matcher on the data part does not
// report content that never arrived
func TestCancelledRequestDoesNotMatchAnEmptyDataPart(t *testing.T) {
	address, received := networkCancelServer(t, func(conn net.Conn) {
		_, _ = conn.Write([]byte("pong"))
		time.Sleep(50 * time.Millisecond)
		_, _ = conn.Write([]byte("NOAUTH"))
		<-t.Context().Done()
	})

	request := newCancelledStepRequest(t, []*matchers.Matcher{{
		Type:     matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
		Words:    []string{"NOAUTH"},
		Negative: true,
	}}, &Input{Data: "ping", Read: 4})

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
		require.ErrorIs(t, err, context.Canceled, "the request did not end with the cancellation")
		require.Zero(t, results.Load(), "a negative matcher on the data part matched a conversation the cancel cut short")
	case <-time.After(8 * time.Second):
		t.Fatal("the read did not end with the scan")
	}
}

// The cancel can land while the final read is in flight: the step's own read is
// satisfied, the peer has said all it will, and the scan is cancelled before
// that last read returns. The request has to report the cancellation instead of
// nil, which is what a final read without the scan's context produced.
func TestCancelDuringTheFinalReadEndsTheRequest(t *testing.T) {
	address, received := networkCancelServer(t, func(conn net.Conn) {
		_, _ = conn.Write([]byte("pong"))
		<-t.Context().Done()
	})

	request := newCancelledStepRequest(t, nil, &Input{Data: "ping", Read: 4})

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- request.ExecuteWithResults(contextargs.NewWithInput(ctx, address), nil, nil, func(*output.InternalWrappedEvent) {})
	}()

	select {
	case <-received:
	case <-time.After(5 * time.Second):
		t.Fatal("the peer did not receive the request")
	}
	// the step's read takes the answer above; this leaves the final read in flight
	time.Sleep(150 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled, "the request did not end with the cancellation")
	case <-time.After(8 * time.Second):
		t.Fatal("the read did not end with the scan")
	}
}
