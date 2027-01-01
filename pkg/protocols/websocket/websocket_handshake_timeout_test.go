package websocket

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
)

// A server that accepts the TCP connection and never answers the upgrade must
// not hold the request past -timeout when the scan context has a later
// deadline (-sa, SDK contexts).
func TestWebSocketSilentUpgradeHonorsTimeoutWithContextDeadline(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = listener.Close() }()

	release := make(chan struct{})
	defer close(release)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				<-release
			}()
		}
	}()

	options := testutils.DefaultOptions.Copy()
	options.Timeout = 1
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	target := "ws://" + listener.Addr().String()
	request := &Request{
		ID:      "silent-upgrade",
		Address: target,
		Inputs:  []*Input{{Data: "ping", Name: "first"}},
	}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "silent-upgrade"})
	require.NoError(t, request.Compile(executerOpts))

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- request.ExecuteWithResults(contextargs.NewWithInput(ctx, target), nil, nil, func(*output.InternalWrappedEvent) {})
	}()
	select {
	case err := <-done:
		require.Error(t, err)
	case <-time.After(6 * time.Second):
		t.Fatal("silent upgrade was not bounded by -timeout")
	}
}
