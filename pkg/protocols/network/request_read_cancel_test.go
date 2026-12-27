package network //nolint:testpackage // it uses the unexported request helpers of this package

import (
	"context"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolinit"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

// A read that ends because the scan was cancelled reports the cancellation, and
// counts as a processed request instead of a failed one: the scan is over, the
// target did not fail.
func TestCanceledScanReportsTheCancellation(t *testing.T) {
	var listenConfig net.ListenConfig

	listener, err := listenConfig.Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })

	received := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			received <- err
			return
		}
		defer func() { _ = conn.Close() }()
		if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
			received <- err
			return
		}
		var data [len("ping")]byte
		if _, err := io.ReadFull(conn, data[:]); err != nil {
			received <- err
			return
		}
		if string(data[:]) != "ping" {
			received <- fmt.Errorf("expected ping, got %q", data[:])
			return
		}
		received <- nil
		// Leave the client waiting for a reply until the test ends.
		<-t.Context().Done()
	}()

	options := testutils.DefaultOptions.Copy()
	options.Timeout = 1
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { protocolinit.Close(options.ExecutionId) })

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "network-read-cancel"})
	request := &Request{
		ID:      "network-read-cancel",
		Address: []string{"{{Hostname}}"},
		Inputs:  []*Input{{Data: "ping", Read: 4, Name: "first"}},
	}
	require.NoError(t, request.Compile(executerOpts))
	// the dial timeout does not bound the read: the read runs to TcpReadTimeout,
	// which the default puts at five seconds on every run
	request.options.Options.SetTimeouts(&types.Timeouts{TcpReadTimeout: time.Second})
	progress := countRequests(request)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		input := contextargs.NewWithInput(ctx, listener.Addr().String())
		done <- request.ExecuteWithResults(input, nil, nil, func(*output.InternalWrappedEvent) {})
	}()
	select {
	case err := <-received:
		require.NoError(t, err, "the peer must receive the request before cancellation")
	case err := <-done:
		t.Fatalf("request ended before the peer received it: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("the peer did not receive the request")
	}
	cancel()

	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled, "the read failure was reported instead of the cancellation")
		require.EqualValues(t, 0, progress.errors.Load(), "a cancellation is not a failed request")
		require.EqualValues(t, 1, progress.requests.Load(), "a cancelled request is a processed request")
	case <-time.After(8 * time.Second):
		t.Fatal("the read did not end with the scan")
	}
}
