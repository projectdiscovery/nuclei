package ssl //nolint:testpackage // it builds the unexported Request

//nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
)

// silentListener accepts connections and answers nothing, so the TLS handshake
// can only end at the deadline tlsx sets on the connection.
func silentListener(t *testing.T) (net.Listener, *atomic.Int32) {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	var accepted atomic.Int32
	var mu sync.Mutex
	var conns []net.Conn

	closed := make(chan struct{})
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			mu.Lock()
			conns = append(conns, conn)
			mu.Unlock()
		}
	}()

	t.Cleanup(func() {
		close(closed)
		_ = listener.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, conn := range conns {
			_ = conn.Close()
		}
	})

	return listener, &accepted
}

// TestSSLScanStopsOnCancel covers a cancelled scan against a host that accepts the
// connection and never finishes the handshake. tlsx exposes no context, so the
// scan used to sit in the handshake until the configured timeout ran out, and
// with cipher enumeration until it ran out once per cipher. Cancelling has to
// return the scan at once instead.
//
//nolint:exhaustruct,exhaustruct_v5,paralleltest // fixtures keep zero-value defaults; the test options are global
func TestSSLScanStopsOnCancel(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	// The handshake is only bounded by this timeout: a scan that waits it out
	// cannot pass the bound below.
	options.Timeout = 10
	options.Retries = 1
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	// Registered after the options cleanup, so the connections are closed first and
	// the attempt the cancelled scan leaves behind ends before the dialer does.
	listener, accepted := silentListener(t)

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "ssl-cancel"})
	request := &Request{ID: "ssl-cancel", Address: dialedAddress}
	require.NoError(t, request.Compile(executerOpts))

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	input := contextargs.NewWithInput(ctx, listener.Addr().String())

	go func() {
		time.Sleep(200 * time.Millisecond)
		cancel()
	}()

	startedAt := time.Now()
	err := request.ExecuteWithResults(input, nil, nil, func(*output.InternalWrappedEvent) {})
	elapsed := time.Since(startedAt)

	require.Positive(t, accepted.Load(), "the scan never reached the handshake, so it proves nothing about cancelling it")
	require.ErrorIs(t, err, context.Canceled)
	require.Less(t, elapsed, 2*time.Second, "the cancelled scan waited out the handshake timeout")
}
