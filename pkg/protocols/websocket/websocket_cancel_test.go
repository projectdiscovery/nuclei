package websocket //nolint:testpackage // it builds the unexported Request

//nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gobwas/ws"
	"github.com/gobwas/ws/wsutil"
	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
)

// silentWebsocketServer completes the upgrade, reads the client's first frame and
// then answers nothing, so the client's next read can only end at the deadline it
// sets on the connection. The returned channel is closed once that first frame is
// in, which is the state the cancellation has to end.
func silentWebsocketServer(t *testing.T) (string, <-chan struct{}, *atomic.Int32) {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	upgraded := &atomic.Int32{}
	ready := make(chan struct{})
	var readyOnce sync.Once
	var mu sync.Mutex
	var conns []net.Conn
	var readers sync.WaitGroup

	// acceptDone lets cleanup wait until the loop can no longer append a
	// connection, so no accepted connection is left open behind it.
	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			if _, err := ws.Upgrade(conn); err != nil {
				_ = conn.Close()
				continue
			}
			upgraded.Add(1)
			mu.Lock()
			conns = append(conns, conn)
			mu.Unlock()

			readers.Add(1)
			go func() {
				defer readers.Done()
				if _, _, err := wsutil.ReadClientData(conn); err != nil {
					return
				}
				readyOnce.Do(func() { close(ready) })
			}()
		}
	}()

	t.Cleanup(func() {
		_ = listener.Close()
		<-acceptDone
		mu.Lock()
		for _, conn := range conns {
			_ = conn.Close()
		}
		mu.Unlock()
		readers.Wait()
	})

	return "ws://" + listener.Addr().String() + "/", ready, upgraded
}

// TestWebsocketScanStopsOnCancel covers a cancelled scan that is waiting for a
// server which accepted the upgrade and then stays silent. The read is bounded
// only by the deadline the request sets on the connection, so a cancel used to
// wait that deadline out.
//
//nolint:exhaustruct,exhaustruct_v5,paralleltest // fixtures keep zero-value defaults; the test options are global
func TestWebsocketScanStopsOnCancel(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	// The read is only bounded by this timeout: a scan that waits it out cannot
	// pass the bound below.
	options.Timeout = 10
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	// Registered after the options cleanup, so the connections are closed first.
	address, ready, upgraded := silentWebsocketServer(t)

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "websocket-cancel"})
	request := &Request{ID: "websocket-cancel", Address: address, Inputs: []*Input{{Data: "hello"}}}
	require.NoError(t, request.Compile(executerOpts))

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	input := contextargs.NewWithInput(ctx, address)

	done := make(chan error, 1)
	go func() {
		done <- request.ExecuteWithResults(input, nil, nil, func(*output.InternalWrappedEvent) {})
	}()

	// Cancel only once the server holds the client's frame: from there the
	// client is blocked reading, which is the state the cancel has to end.
	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		t.Fatal("the server never received the client's first frame, so the test proves nothing about cancelling the read")
	}

	cancel()
	cancelledAt := time.Now()

	select {
	case err := <-done:
		require.Positive(t, upgraded.Load(), "the upgrade never completed, so the test proves nothing about cancelling the read")
		require.ErrorIs(t, err, context.Canceled)
		require.Less(t, time.Since(cancelledAt), 2*time.Second, "the cancelled scan waited out the read deadline")
	case <-time.After(5 * time.Second):
		t.Fatal("the cancelled scan did not return")
	}
}
