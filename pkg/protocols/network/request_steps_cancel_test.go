package network //nolint:testpackage // it uses the unexported request helpers of this package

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

// A request of several steps stops between them once the scan is cancelled.
// The step in flight is allowed to finish, because it has already been sent,
// but the steps after it are not started: each of them would wait out the read
// timeout of a scan that is already over.
func TestCanceledScanStopsBetweenSteps(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	var listenConfig net.ListenConfig

	listener, err := listenConfig.Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })

	// The first step arrives, the scan is cancelled, and only then is that step
	// answered: the answer reaches the step in flight, and the step after it
	// would start on a scan that is already over.
	received := make(chan string, 2)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()

		buffer := make([]byte, 16)
		read, err := conn.Read(buffer)
		if err != nil {
			return
		}
		received <- string(buffer[:read])

		cancel()
		_, _ = conn.Write([]byte("abc"))

		// the step after the cancellation must never arrive.
		read, err = conn.Read(buffer)
		if err != nil {
			return
		}
		received <- string(buffer[:read])
	}()

	options := testutils.DefaultOptions.Copy()
	options.Timeout = 1
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { protocolinit.Close(options.ExecutionId) })

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "network-steps-cancel"})
	request := &Request{
		ID:      "network-steps-cancel",
		Address: []string{"{{Hostname}}"},
		Inputs: []*Input{
			{Data: "one", Read: 3, Name: "first"},
			{Data: "two", Read: 3, Name: "second"},
		},
	}
	require.NoError(t, request.Compile(executerOpts))
	progress := countRequests(request)

	input := contextargs.NewWithInput(ctx, listener.Addr().String())
	start := time.Now()
	err = request.ExecuteWithResults(input, nil, nil, func(*output.InternalWrappedEvent) {})
	elapsed := time.Since(start)

	require.ErrorIs(t, err, context.Canceled, "the request reported a read failure instead of the cancellation")
	require.Less(t, elapsed, 2*time.Second, "the request kept sending its steps after the scan was cancelled")
	require.EqualValues(t, 1, progress.requests.Load(), "a skipped request is a processed request")

	select {
	case step := <-received:
		require.Equal(t, "one", step, "the step in flight is the one that was sent")
	case <-time.After(2 * time.Second):
		t.Fatal("the first step was never sent")
	}
	select {
	case step := <-received:
		t.Fatalf("the step after the cancellation was sent: %q", step)
	case <-time.After(200 * time.Millisecond):
	}
}
