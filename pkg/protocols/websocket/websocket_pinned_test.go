package websocket

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gobwas/ws"
	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hostlimit"
)

// A websocket request to example.com pinned to a loopback address observes its
// dial under that pinned address, so the queue scheduler's limit for it grows.
func TestDialObservationUsesPinnedIP(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upgrader := ws.HTTPUpgrader{}
		conn, _, _, err := upgrader.Upgrade(r, w)
		if err == nil {
			_ = conn.Close()
		}
	}))
	t.Cleanup(server.Close)
	_, port, err := net.SplitHostPort(strings.TrimPrefix(server.URL, "http://"))
	require.NoError(t, err)

	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	limit := hostlimit.NewController(hostlimit.Config{MaxLimit: 5})
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "websocket-pinned-ip"})
	executerOpts.QueueHostLimit = limit
	request := &Request{ID: "websocket-pinned-ip", Address: "ws://{{Hostname}}"}
	require.NoError(t, request.Compile(executerOpts))

	meta := contextargs.NewMetaInput()
	meta.Input = "ws://example.com:" + port
	meta.CustomIP = "127.0.0.1"
	input := contextargs.NewWithMetaInput(contextargs.WithCustomIP(context.Background(), meta), meta)
	require.NoError(t, request.ExecuteWithResults(input, output.InternalEvent{}, output.InternalEvent{}, func(*output.InternalWrappedEvent) {}))

	require.Equal(t, 3, limit.Limit("127.0.0.1"), "the dial raised the pinned address's limit")
	require.Equal(t, hostlimit.DefaultInitialLimit, limit.Limit("example.com"), "the hostname's state was untouched")
}
