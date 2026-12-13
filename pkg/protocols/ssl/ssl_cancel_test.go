package ssl //nolint:testpackage // it builds the unexported Request

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolinit"
)

// A server that accepts the connection and then says nothing keeps the
// handshake waiting until the request timeout. When the scan is cancelled
// first, the request has to return then, not sit out that timeout.
func TestSSLStopsOnCancel(t *testing.T) {
	var listenConfig net.ListenConfig

	listener, err := listenConfig.Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			// hold the connection open without a byte of TLS
			t.Cleanup(func() { _ = conn.Close() })
		}
	}()

	options := testutils.DefaultOptions.Copy()
	options.Timeout = 3
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { protocolinit.Close(options.ExecutionId) })

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "ssl-cancel"})
	request := &Request{ID: "ssl-cancel", Address: "{{Hostname}}"}
	require.NoError(t, request.Compile(executerOpts))

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		input := contextargs.NewWithInput(ctx, listener.Addr().String())
		done <- request.ExecuteWithResults(input, nil, nil, func(*output.InternalWrappedEvent) {})
	}()
	time.Sleep(50 * time.Millisecond)
	cancelled := time.Now()
	cancel()

	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)
		require.Less(t, time.Since(cancelled), 500*time.Millisecond, "the handshake kept running after the scan was cancelled")
	case <-time.After(2500 * time.Millisecond):
		t.Fatal("the handshake was still waiting 2.5s after the scan was cancelled")
	}
}
