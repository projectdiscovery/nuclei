package websocket

import (
	"context"
	"net"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gobwas/ws/wsutil"
	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/progress"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
)

// silentWebsocketServer completes the upgrade, reads the client's first message
// and then answers nothing until release is closed.
func silentWebsocketServer(t *testing.T) (*httptest.Server, func()) {
	t.Helper()

	release := make(chan struct{})
	server := testutils.NewWebsocketServer("", func(conn net.Conn) {
		if _, _, err := wsutil.ReadClientData(conn); err != nil {
			return
		}
		<-release
	}, func(string) bool { return true })
	return server, func() { close(release) }
}

func newCancelRequest(t *testing.T, target string) *Request {
	t.Helper()

	options := testutils.DefaultOptions.Copy()
	// the exchange must outlive the assertions by far: the connection timeout is
	// what a stopped scan used to wait out
	options.Timeout = 30
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	request := &Request{ID: "cancel-ws", Address: target, Inputs: []*Input{{Data: "ping", Name: "first"}}}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "cancel-ws"})
	require.NoError(t, request.Compile(executerOpts))
	return request
}

// A canceled scan must end a websocket exchange that is waiting on the server.
// The read blocks on the connection, so a cancel has to unblock it instead of
// leaving the request to hold until -timeout.
func TestWebSocketCancelInterruptsBlockedRead(t *testing.T) {
	server, release := silentWebsocketServer(t)
	defer server.Close()
	defer release()

	target := strings.ReplaceAll(server.URL, "http", "ws")
	request := newCancelRequest(t, target)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- request.ExecuteWithResults(contextargs.NewWithInput(ctx, target), nil, nil, func(*output.InternalWrappedEvent) {})
	}()

	// let the request reach the blocked read before the cancel
	time.Sleep(500 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(3 * time.Second):
		t.Fatal("a canceled scan is still waiting on the server")
	}
}

// A scan deadline ends the same exchange with the deadline error, not with the
// connection timeout of a message the server never sent.
func TestWebSocketContextDeadlineInterruptsBlockedRead(t *testing.T) {
	server, release := silentWebsocketServer(t)
	defer server.Close()
	defer release()

	target := strings.ReplaceAll(server.URL, "http", "ws")
	request := newCancelRequest(t, target)

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- request.ExecuteWithResults(contextargs.NewWithInput(ctx, target), nil, nil, func(*output.InternalWrappedEvent) {})
	}()

	select {
	case err := <-done:
		require.ErrorIs(t, err, context.DeadlineExceeded)
	case <-time.After(3 * time.Second):
		t.Fatal("a request whose scan deadline passed is still waiting on the server")
	}
}

// countingProgress records what the exchange reports to the scan's progress, so a
// test can tell a request apart from a failed one.
type countingProgress struct {
	progress.Progress
	requests atomic.Int64
	failed   atomic.Int64
}

func (p *countingProgress) IncrementRequests() { p.requests.Add(1) }

func (p *countingProgress) IncrementFailedRequestsBy(count int64) { p.failed.Add(count) }

// A canceled exchange is not a failed request: the scan was stopped, the server
// did not fail, so the cancel is reported without counting one or the other.
func TestWebSocketCancelDoesNotCountAFailedRequest(t *testing.T) {
	server, release := silentWebsocketServer(t)
	defer server.Close()
	defer release()

	target := strings.ReplaceAll(server.URL, "http", "ws")
	request := newCancelRequest(t, target)
	counter := &countingProgress{Progress: request.options.Progress}
	request.options.Progress = counter

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- request.ExecuteWithResults(contextargs.NewWithInput(ctx, target), nil, nil, func(*output.InternalWrappedEvent) {})
	}()

	// let the request reach the blocked read before the cancel
	time.Sleep(500 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(3 * time.Second):
		t.Fatal("a canceled scan is still waiting on the server")
	}
	require.Zero(t, counter.failed.Load(), "a canceled exchange counted as a failed request")
	require.Zero(t, counter.requests.Load(), "a canceled exchange counted as a sent request")
}

// A scan already cancelled when the request reaches rate limit admission is not
// a failed request, even though no exchange started.
func TestWebSocketCancelAtRateLimitDoesNotCountAFailedRequest(t *testing.T) {
	request := newCancelRequest(t, "ws://127.0.0.1:1")
	counter := &countingProgress{Progress: request.options.Progress}
	request.options.Progress = counter

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := request.ExecuteWithResults(contextargs.NewWithInput(ctx, "ws://127.0.0.1:1"), nil, nil, func(*output.InternalWrappedEvent) {})
	require.ErrorIs(t, err, context.Canceled)
	require.Zero(t, counter.failed.Load(), "a canceled admission counted as a failed request")
	require.Zero(t, counter.requests.Load(), "a canceled admission counted as a sent request")
}

// A scan cancelled while the request dials is not a failed request either.
func TestWebSocketCancelAtDialDoesNotCountAFailedRequest(t *testing.T) {
	request := newCancelRequest(t, "ws://127.0.0.1:1")
	// With no rate limiter the request reaches the dial while cancelled.
	request.options.RateLimiter = nil
	counter := &countingProgress{Progress: request.options.Progress}
	request.options.Progress = counter

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := request.ExecuteWithResults(contextargs.NewWithInput(ctx, "ws://127.0.0.1:1"), nil, nil, func(*output.InternalWrappedEvent) {})
	require.ErrorIs(t, err, context.Canceled)
	require.Zero(t, counter.failed.Load(), "a canceled dial counted as a failed request")
	require.Zero(t, counter.requests.Load(), "a canceled dial counted as a sent request")
}
