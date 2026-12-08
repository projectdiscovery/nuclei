package websocket

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/gobwas/ws/wsutil"
	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
)

// A server that completes the handshake and then never answers must not hold
// the request past the template timeout.
func TestWebSocketSilentServerHonorsTimeout(t *testing.T) {
	release := make(chan struct{})
	connHandler := func(conn net.Conn) {
		if _, _, err := wsutil.ReadClientData(conn); err != nil {
			return
		}
		<-release
	}
	server := testutils.NewWebsocketServer("", connHandler, func(string) bool { return true })
	defer server.Close()
	defer close(release)

	options := testutils.DefaultOptions.Copy()
	options.Timeout = 1
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	target := strings.ReplaceAll(server.URL, "http", "ws")
	request := &Request{
		ID:      "silent-ws",
		Address: target,
		Inputs:  []*Input{{Data: "ping", Name: "first"}},
	}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "silent-ws"})
	require.NoError(t, request.Compile(executerOpts))

	done := make(chan error, 1)
	go func() {
		done <- request.ExecuteWithResults(contextargs.NewWithInput(context.Background(), target), nil, nil, func(*output.InternalWrappedEvent) {})
	}()
	select {
	case err := <-done:
		require.Error(t, err)
		var nerr net.Error
		require.True(t, errors.As(err, &nerr) && nerr.Timeout(), "expected a read timeout, got: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("request still blocked reading from a silent server after 5x the 1s timeout")
	}
}
