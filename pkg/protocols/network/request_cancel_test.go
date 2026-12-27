package network //nolint:testpackage // it uses the unexported request helpers of this package

import (
	"context"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
)

// stepData are the steps of the request these tests use. Each asks for one byte
// of reply, so a step the client sent is a step the server sees.
var stepData = []string{"one\n", "two\n", "three\n"}

// newCancelRequest builds a three-step request against address, with a read
// timeout far longer than these tests wait: a step that sits on the timeout is
// exactly what they look for.
func newCancelRequest(t *testing.T, address string) (*Request, *skipProgress) {
	t.Helper()
	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })
	options.Timeout = 30

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "network-cancel"})
	request := &Request{ID: "network-cancel", Address: []string{address}}
	for _, data := range stepData {
		request.Inputs = append(request.Inputs, &Input{Data: data, Read: 1})
	}
	require.NoError(t, request.Compile(executerOpts))

	return request, countRequests(request)
}

// cancelServer accepts one connection and records every byte the client sends.
// It answers each segment it receives with one byte when reply is set, which is
// what a step asking for one byte needs.
type cancelServer struct {
	listener net.Listener
	mu       sync.Mutex
	received []string
	seen     chan struct{}
	once     sync.Once
	// gate holds every reply until it is closed, so a test can cancel before the
	// reply that would let the client send its next step arrives
	gate chan struct{}
}

func newCancelServer(t *testing.T, reply bool, gate chan struct{}) *cancelServer {
	t.Helper()
	var listenConfig net.ListenConfig
	listener, err := listenConfig.Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })

	// the gate is set before the goroutine starts, so the handler reads it
	// without a race
	server := &cancelServer{listener: listener, seen: make(chan struct{}), gate: gate}
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()

		buffer := make([]byte, 64)
		for {
			read, err := conn.Read(buffer)
			if read > 0 {
				server.mu.Lock()
				server.received = append(server.received, string(buffer[:read]))
				server.mu.Unlock()
				server.once.Do(func() { close(server.seen) })
				if reply {
					if server.gate != nil {
						<-server.gate
					}
					_, _ = conn.Write([]byte("A"))
				}
			}
			if err != nil {
				return
			}
		}
	}()

	return server
}

func (s *cancelServer) sent() string {
	s.mu.Lock()
	defer s.mu.Unlock()

	return strings.Join(s.received, "")
}

// executeCancel runs the request in the background with a cancellable context and
// returns the cancel function, the channel the request returns on, and a wait for
// the server to see the first step.
func executeCancel(t *testing.T, request *Request, server *cancelServer) (context.CancelFunc, <-chan error) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	input := contextargs.NewWithInput(ctx, server.listener.Addr().String())
	done := make(chan error, 1)
	go func() {
		done <- request.ExecuteWithResults(input, output.InternalEvent{}, output.InternalEvent{}, func(*output.InternalWrappedEvent) {})
	}()

	select {
	case <-server.seen:
	case <-time.After(5 * time.Second):
		t.Fatal("the first step never reached the server")
	}

	return cancel, done
}

// Without a cancel every step is sent: the harness has to show that before the
// cancel tests mean anything.
func TestEveryStepIsSentWithoutACancel(t *testing.T) {
	server := newCancelServer(t, true, nil)
	request, progress := newCancelRequest(t, server.listener.Addr().String())

	_, done := executeCancel(t, request, server)
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("the request never returned")
	}
	require.Contains(t, server.sent(), "three", "the last step was not sent")
	require.Zero(t, progress.errors.Load())
}

// A cancelled scan sends no further step, and returns without waiting out the
// read timeout of the step it was in.
func TestCancelStopsTheStepsLeft(t *testing.T) {
	// The reply to the first step is held until the cancel is in place: otherwise
	// the client can receive it and send the second step before the cancel lands,
	// and the assertions below would fail on a working cancel.
	gate := make(chan struct{})
	server := newCancelServer(t, true, gate)
	request, progress := newCancelRequest(t, server.listener.Addr().String())

	cancel, done := executeCancel(t, request, server)
	cancel()
	close(gate)

	var err error
	select {
	case err = <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the request did not return within 3s of the cancel, so it waited out a read timeout")
	}
	require.ErrorIs(t, err, context.Canceled)
	sent := server.sent()
	require.NotContains(t, sent, "two", "a step was sent after the scan was cancelled")
	require.NotContains(t, sent, "three", "a step was sent after the scan was cancelled")
	require.Zero(t, progress.errors.Load(), "a cancel was counted as a failed request")
}

// A read that is waiting when the scan is cancelled ends then, not at its
// timeout, and is not counted as a failed request.
func TestCancelEndsAReadThatIsWaiting(t *testing.T) {
	server := newCancelServer(t, false, nil)
	request, progress := newCancelRequest(t, server.listener.Addr().String())

	cancel, done := executeCancel(t, request, server)
	cancel()

	var err error
	select {
	case err = <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the read waited out its timeout after the cancel")
	}
	require.ErrorIs(t, err, context.Canceled)
	require.Zero(t, progress.errors.Load(), "a read cut by the cancel was counted as a failed request")
	require.EqualValues(t, 1, progress.requests.Load(), "a cancelled request is a processed request, not a failure")
}

// A cancel that lands after a step has been answered keeps the reply the
// request already has: the steps left are not sent, and the response is still
// matched and reported instead of the request coming back empty.
func TestCancelKeepsTheReplyItAlreadyHas(t *testing.T) {
	var listenConfig net.ListenConfig
	listener, err := listenConfig.Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	server := &cancelServer{listener: listener, seen: make(chan struct{})}
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()

		buffer := make([]byte, 64)
		replied := false
		for {
			read, err := conn.Read(buffer)
			if read > 0 {
				server.mu.Lock()
				server.received = append(server.received, string(buffer[:read]))
				// TCP does not keep write boundaries, so the step is looked for in
				// everything that arrived, not in this read
				sent := strings.Join(server.received, "")
				server.mu.Unlock()
				server.once.Do(func() { close(server.seen) })
				if !replied {
					// the first step is answered, the second is not: the cancel
					// lands while the request waits for its reply
					replied = true
					_, _ = conn.Write([]byte("A"))
					continue
				}
				if strings.Contains(sent, "two") {
					cancel()
				}
			}
			if err != nil {
				return
			}
		}
	}()

	request, progress := newCancelRequest(t, listener.Addr().String())
	input := contextargs.NewWithInput(ctx, listener.Addr().String())
	events := make(chan *output.InternalWrappedEvent, 4)
	done := make(chan error, 1)
	go func() {
		done <- request.ExecuteWithResults(input, output.InternalEvent{}, output.InternalEvent{}, func(event *output.InternalWrappedEvent) {
			events <- event
		})
	}()

	var execErr error
	select {
	case execErr = <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the request did not return after the cancel")
	}
	require.ErrorIs(t, execErr, context.Canceled)
	require.NotContains(t, server.sent(), "three", "a step was sent after the cancel")

	select {
	case event := <-events:
		require.NotNil(t, event)
		// the reply the first step was answered with is in the transaction: data
		// holds the last read, and the cancel skipped the final read, which has no
		// reply to hold
		require.Contains(t, event.InternalEvent["raw"], "A", "the reply in hand was not reported")
	default:
		t.Fatal("the reply the request already had was not reported")
	}
	// the reply is reported once; anything after it carries no reply
	for len(events) > 0 {
		extra := <-events
		require.Empty(t, extra.InternalEvent["raw"], "a second event carried a reply for the cancel")
	}
	require.Zero(t, progress.errors.Load(), "a cancel was counted as a failed request")
}

// The bytes a cancel leaves in a step's read are that step's reply: a named
// input keeps them, so a matcher on the name still matches.
func TestCancelKeepsThePartialReplyOfAStep(t *testing.T) {
	var listenConfig net.ListenConfig
	listener, err := listenConfig.Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	server := &cancelServer{listener: listener, seen: make(chan struct{})}
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()

		buffer := make([]byte, 64)
		answered := false
		for {
			read, err := conn.Read(buffer)
			if read > 0 {
				server.mu.Lock()
				server.received = append(server.received, string(buffer[:read]))
				server.mu.Unlock()
				server.once.Do(func() { close(server.seen) })
				if !answered {
					// one byte of the four the step asked for, then nothing more
					answered = true
					_, _ = conn.Write([]byte("A"))
				}
			}
			if err != nil {
				return
			}
		}
	}()

	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })
	options.Timeout = 30

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "network-cancel-partial"})
	request := &Request{
		ID:      "network-cancel-partial",
		Address: []string{listener.Addr().String()},
		Inputs:  []*Input{{Data: "one\n", Name: "banner", Read: 4}},
	}
	require.NoError(t, request.Compile(executerOpts))
	progress := countRequests(request)

	input := contextargs.NewWithInput(ctx, listener.Addr().String())
	events := make(chan *output.InternalWrappedEvent, 4)
	done := make(chan error, 1)
	go func() {
		done <- request.ExecuteWithResults(input, output.InternalEvent{}, output.InternalEvent{}, func(event *output.InternalWrappedEvent) {
			events <- event
		})
	}()

	select {
	case <-server.seen:
	case <-time.After(5 * time.Second):
		t.Fatal("the step never reached the server")
	}
	// the byte arrives, the step waits for the other three, and the cancel lands
	time.Sleep(100 * time.Millisecond)
	cancel()

	var execErr error
	select {
	case execErr = <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the request did not return within 3s of the cancel")
	}
	require.ErrorIs(t, execErr, context.Canceled)

	select {
	case event := <-events:
		require.NotNil(t, event)
		require.Equal(t, "A", event.InternalEvent["banner"], "the bytes the cancel left in the step were not kept as the step's reply")
	default:
		t.Fatal("the partial reply was not reported")
	}
	for len(events) > 0 {
		extra := <-events
		require.Empty(t, extra.InternalEvent["banner"], "a second event carried a reply for the cancel")
	}
	require.Zero(t, progress.errors.Load(), "a cancel was counted as a failed request")
}

// A scan deadline that expires during a step read ends the request the way a
// cancel does: the bytes the step got are reported, once, and no empty event
// follows them.
func TestADeadlineKeepsThePartialReplyOfAStep(t *testing.T) {
	var listenConfig net.ListenConfig
	listener, err := listenConfig.Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })

	server := &cancelServer{listener: listener, seen: make(chan struct{})}
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()

		buffer := make([]byte, 64)
		answered := false
		for {
			read, err := conn.Read(buffer)
			if read > 0 {
				server.mu.Lock()
				server.received = append(server.received, string(buffer[:read]))
				server.mu.Unlock()
				server.once.Do(func() { close(server.seen) })
				if !answered {
					answered = true
					_, _ = conn.Write([]byte("A"))
				}
			}
			if err != nil {
				return
			}
		}
	}()

	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })
	options.Timeout = 30

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "network-deadline-partial"})
	request := &Request{
		ID:      "network-deadline-partial",
		Address: []string{listener.Addr().String()},
		Inputs:  []*Input{{Data: "one\n", Name: "banner", Read: 4}},
	}
	require.NoError(t, request.Compile(executerOpts))
	progress := countRequests(request)

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	t.Cleanup(cancel)

	input := contextargs.NewWithInput(ctx, listener.Addr().String())
	events := make(chan *output.InternalWrappedEvent, 4)
	done := make(chan error, 1)
	go func() {
		done <- request.ExecuteWithResults(input, output.InternalEvent{}, output.InternalEvent{}, func(event *output.InternalWrappedEvent) {
			events <- event
		})
	}()

	var execErr error
	select {
	case execErr = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the request did not return when the deadline expired")
	}
	require.ErrorIs(t, execErr, context.DeadlineExceeded)

	event := <-events
	require.Equal(t, "A", event.InternalEvent["banner"], "the bytes the deadline left in the step were not kept as the step's reply")
	for len(events) > 0 {
		extra := <-events
		require.Empty(t, extra.InternalEvent["banner"], "a deadline reported the reply twice")
	}
	require.Zero(t, progress.errors.Load(), "a deadline was counted as a failed request")
}
