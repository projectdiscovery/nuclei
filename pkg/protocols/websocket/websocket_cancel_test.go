package websocket

import (
	"context"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gobwas/ws/wsutil"
	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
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
