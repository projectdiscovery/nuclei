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
	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
)

// silentWebsocketServer completes the upgrade and then answers nothing, so the
// client's read can only end at the deadline it sets on the connection.
func silentWebsocketServer(t *testing.T) (string, *atomic.Int32) {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	var upgraded *atomic.Int32 = &atomic.Int32{}
	var mu sync.Mutex
	var conns []net.Conn

	go func() {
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
		}
	}()

	t.Cleanup(func() {
		_ = listener.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, conn := range conns {
			_ = conn.Close()
		}
	})

	return "ws://" + listener.Addr().String() + "/", upgraded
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
	address, upgraded := silentWebsocketServer(t)

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "websocket-cancel"})
	request := &Request{ID: "websocket-cancel", Address: address, Inputs: []*Input{{Data: "hello"}}}
	require.NoError(t, request.Compile(executerOpts))

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	input := contextargs.NewWithInput(ctx, address)

	go func() {
		time.Sleep(200 * time.Millisecond)
		cancel()
	}()

	startedAt := time.Now()
	err := request.ExecuteWithResults(input, nil, nil, func(*output.InternalWrappedEvent) {})
	elapsed := time.Since(startedAt)

	require.Positive(t, upgraded.Load(), "the upgrade never completed, so the test proves nothing about cancelling the read")
	require.ErrorIs(t, err, context.Canceled)
	require.Less(t, elapsed, 2*time.Second, "the cancelled scan waited out the read deadline")
}
