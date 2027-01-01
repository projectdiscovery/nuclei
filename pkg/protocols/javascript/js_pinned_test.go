package javascript_test

import (
	"context"
	"fmt"
	"net"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hostlimit"
	javascript "github.com/projectdiscovery/nuclei/v3/pkg/protocols/javascript"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
)

// A javascript request to example.com pinned to a loopback address reports the
// dial its script makes under that pinned address, so the queue scheduler's
// limit for it grows.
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
			_ = conn.Close()
		}
	}()
	port := listener.Addr().(*net.TCPAddr).Port

	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	limit := hostlimit.NewController(hostlimit.Config{MaxLimit: 5})
	executorOptions := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "javascript-pinned-ip"})
	executorOptions.JsCompiler = templates.GetJsCompiler()
	executorOptions.Verified = true
	executorOptions.QueueHostLimit = limit

	script := fmt.Sprintf(`const net = require('nuclei/net');
function run() {
  const conn = net.Open('tcp', 'example.com:%d');
  conn.Close();
  return { success: true, response: "ok" };
}
run();`, port)
	request := &javascript.Request{Code: script}
	require.NoError(t, request.Compile(executorOptions))

	meta := contextargs.NewMetaInput()
	meta.Input = fmt.Sprintf("http://example.com:%d/", port)
	meta.CustomIP = "127.0.0.1"
	input := contextargs.NewWithMetaInput(contextargs.WithCustomIP(context.Background(), meta), meta)
	require.NoError(t, request.ExecuteWithResults(input, nil, nil, func(*output.InternalWrappedEvent) {}))

	require.Equal(t, 3, limit.Limit("127.0.0.1"), "the dial raised the pinned address's limit")
	require.Equal(t, hostlimit.DefaultInitialLimit, limit.Limit("example.com"), "the hostname's state was untouched")
}
