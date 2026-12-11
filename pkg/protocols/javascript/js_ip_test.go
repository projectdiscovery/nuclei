package javascript_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	javascript "github.com/projectdiscovery/nuclei/v3/pkg/protocols/javascript"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
)

// TestIPForIPv6Targets pins the ip a javascript result carries for an IPv6
// target.
//
// The event's ip is resolved by splitting the target into host and port, and an
// IPv6 literal carries colons of its own, so the split has to be told apart
// from the address. Only a target that names a port in host:port form reached
// the address; a portless "http://[::1]/", a bracketed "[::1]" and a bare "::1"
// were read as a host with a port and reported no ip at all.
func TestIPForIPv6Targets(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() {
		testutils.Cleanup(options)
	})

	tests := []struct {
		name   string
		input  string
		want   string
		wantIP bool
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
		// a bare host keeps the dns fallback this block was written for
		{name: "bare host is resolved", input: "localhost", wantIP: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			executorOptions := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "javascript-ip"})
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
			t.Logf("input=%s Host=%v Hostname=%v ip=%v", tt.input, got["Host"], got["Hostname"], got["ip"])
			if tt.wantIP {
				require.NotEmpty(t, got["ip"])
				return
			}
			require.Equal(t, tt.want, got["ip"])
		})
	}
}
