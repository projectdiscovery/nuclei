package network

import (
	"context"
	"net"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hostlimit"
)

// A network request to example.com pinned to a loopback address observes its
// dial under that pinned address, so the queue scheduler's limit for it grows.
func TestDialObservationUsesPinnedIP(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_, _ = conn.Write([]byte("ok"))
			_ = conn.Close()
		}
	}()
	_, port, err := net.SplitHostPort(listener.Addr().String())
	require.NoError(t, err)

	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	limit := hostlimit.NewController(hostlimit.Config{MaxLimit: 5})
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "network-pinned-ip"})
	executerOpts.QueueHostLimit = limit
	request := &Request{ID: "network-pinned-ip", Address: []string{"{{Hostname}}"}, ReadSize: 2}
	require.NoError(t, request.Compile(executerOpts))

	meta := contextargs.NewMetaInput()
	meta.Input = "example.com:" + port
	meta.CustomIP = "127.0.0.1"
	input := contextargs.NewWithMetaInput(contextargs.WithCustomIP(context.Background(), meta), meta)
	require.NoError(t, request.ExecuteWithResults(input, output.InternalEvent{}, output.InternalEvent{}, func(*output.InternalWrappedEvent) {}))

	require.Equal(t, 3, limit.Limit("127.0.0.1"), "the dial raised the pinned address's limit")
	require.Equal(t, hostlimit.DefaultInitialLimit, limit.Limit("example.com"), "the hostname's state was untouched")
}
