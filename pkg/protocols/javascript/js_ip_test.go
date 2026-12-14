package javascript_test

import (
	"context"
	"fmt"
	"net"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	javascript "github.com/projectdiscovery/nuclei/v3/pkg/protocols/javascript"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
)

// TestIPForIPv6Targets checks the ip a javascript result reports for IPv4,
// IPv6, and hostname targets, with and without a scheme or port.
func TestIPForIPv6Targets(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	// the js libraries read the execution id from the runtime, and a dial is
	// only recorded when it has one
	options.ExecutionId = "javascript-ip"
	testutils.Init(options)
	t.Cleanup(func() {
		testutils.Cleanup(options)
	})

	// A listener the script can dial, so the dialer history holds an entry for
	// the hostname the input names.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	port := listener.Addr().(*net.TCPAddr).Port
	dialTarget := fmt.Sprintf("http://localhost:%d/", port)
	dialScript := fmt.Sprintf(`const net = require('nuclei/net');
function run() {
  const conn = net.Open('tcp', 'localhost:%d');
  conn.Close();
  return { success: true, response: "ok" };
}
run();`, port)

	tests := []struct {
		name    string
		input   string
		want    string
		wantIP  bool
		skipWin bool
		script  string
	}{
		{name: "ipv6 with a port", input: "http://[::1]:8080/", want: "::1"},
		{name: "ipv6 url without a port", input: "http://[::1]/", want: "::1"},
		{name: "bracketed ipv6", input: "[::1]", want: "::1"},
		{name: "bare ipv6", input: "::1", want: "::1"},
		{name: "ipv4 with a port", input: "http://127.0.0.1:8080/", want: "127.0.0.1"},
		{name: "ipv4 without a port", input: "127.0.0.1", want: "127.0.0.1"},
		// a URL target is not resolved: the ip comes from a dial the script
		// made, so a target it never dialed has none
		{name: "url target is not resolved", input: "http://localhost:8080/", want: ""},
		// the ip of a URL target is the address the script dialed, not the
		// name it dialed by
		{name: "url target reports the dialed address", input: dialTarget, want: "127.0.0.1", script: dialScript, skipWin: true},
		// a bare host keeps the dns fallback this block was written for, and the
		// dial above names localhost too. The windows runner answers localhost
		// through neither its hosts file nor its resolvers, so neither the
		// fallback nor the dial has anything to report there.
		{name: "bare host is resolved", input: "localhost", wantIP: true, skipWin: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.skipWin && runtime.GOOS == "windows" {
				t.Skip("the windows runner does not resolve localhost")
			}

			executorOptions := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "javascript-ip"})
			executorOptions.JsCompiler = templates.GetJsCompiler()
			executorOptions.Verified = true

			code := tt.script
			if code == "" {
				code = "function run() { return { success: true, response: \"ok\" }; }\nrun();"
			}
			request := &javascript.Request{Code: code}
			require.NoError(t, request.Compile(executorOptions))

			var got output.InternalEvent
			target := contextargs.NewWithInput(context.Background(), tt.input)
			require.NoError(t, request.ExecuteWithResults(target, nil, nil, func(event *output.InternalWrappedEvent) {
				got = event.InternalEvent
			}))
			t.Logf("input=%s Host=%v Hostname=%v ip=%v", tt.input, got["Host"], got["Hostname"], got["ip"])
			if tt.wantIP {
				require.NotEmpty(t, got["ip"])
				return
			}
			require.Equal(t, tt.want, got["ip"])
		})
	}
}
