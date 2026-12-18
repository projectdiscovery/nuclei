package javascript_test

import (
	"context"
	"net"
	"testing"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	javascript "github.com/projectdiscovery/nuclei/v3/pkg/protocols/javascript"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/stretchr/testify/require"
)

func TestJavascriptEventIPForIDNAndURLTargets(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() {
		testutils.Cleanup(options)
	})

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = listener.Close() }()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	_, listenPort, err := net.SplitHostPort(listener.Addr().String())
	require.NoError(t, err)

	dialers := protocolstate.GetDialersWithId(options.ExecutionId)
	require.NotNil(t, dialers)
	require.NotNil(t, dialers.Fastdialer)

	// Record dialed IPs in Fastdialer history under their ASCII/punycode hostnames,
	// matching how fastdialer stores dialed targets at runtime.
	for _, host := range []string{"xn--bcher-kva.de", "example.invalid"} {
		ctx := fastdialer.WithResolveOverride(context.Background(), host, "127.0.0.1")
		conn, dialErr := dialers.Fastdialer.Dial(ctx, "tcp", net.JoinHostPort(host, listenPort))
		require.NoError(t, dialErr)
		_ = conn.Close()
		require.Equal(t, "127.0.0.1", dialers.Fastdialer.GetDialedIP(host))
	}

	tests := []struct {
		name   string
		input  string
		wantIP string
	}{
		{
			name:   "idn http url",
			input:  "http://bücher.de/",
			wantIP: "127.0.0.1",
		},
		{
			name:   "idn https url with port and path",
			input:  "https://bücher.de:8443/login",
			wantIP: "127.0.0.1",
		},
		{
			name:   "idn host with port",
			input:  "bücher.de:443",
			wantIP: "127.0.0.1",
		},
		{
			name:   "ascii http url",
			input:  "http://example.invalid/",
			wantIP: "127.0.0.1",
		},
		{
			name:   "ipv4 url",
			input:  "http://127.0.0.1:8080/",
			wantIP: "127.0.0.1",
		},
		{
			name:   "ipv6 url",
			input:  "http://[::1]:8080/",
			wantIP: "::1",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			executorOptions := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "javascript-idn-ip"})
			executorOptions.JsCompiler = templates.GetJsCompiler()
			executorOptions.Verified = true

			request := &javascript.Request{
				Code: "function run() { return { success: true, response: \"ok\" }; }\nrun();",
			}
			require.NoError(t, request.Compile(executorOptions))

			var got output.InternalEvent
			target := contextargs.NewWithInput(context.Background(), tt.input)
			require.NoError(t, request.ExecuteWithResults(target, nil, nil, func(event *output.InternalWrappedEvent) {
				got = event.InternalEvent
			}))
			require.NotNil(t, got)
			require.Equal(t, tt.wantIP, got["ip"])
		})
	}
}
