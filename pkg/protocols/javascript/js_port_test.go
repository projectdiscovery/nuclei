package javascript_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	javascript "github.com/projectdiscovery/nuclei/v3/pkg/protocols/javascript"
	protocolutils "github.com/projectdiscovery/nuclei/v3/pkg/protocols/utils"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
)

// TestPortFollowsTheScheme pins the port a javascript template is given for a
// target that names none.
//
// Every other protocol reads {{Port}} from protocolutils.generateVariables,
// which fills the scheme's default for a portless http or https URL. The
// javascript protocol derived it from the input's explicit port only, so the
// same template text built a different address in a javascript template than in
// a network one: {{Host}}:{{Port}} became "127.0.0.1:" and Go reads the empty
// port as port 0, which the dialer now refuses outright.
func TestPortFollowsTheScheme(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() {
		testutils.Cleanup(options)
	})

	tests := []struct {
		name     string
		input    string
		wantAddr string
		wantPort string
	}{
		{name: "https without a port", input: "https://127.0.0.1/", wantAddr: "127.0.0.1:443", wantPort: "443"},
		{name: "http without a port", input: "http://127.0.0.1/", wantAddr: "127.0.0.1:80", wantPort: "80"},
		{name: "https with an explicit port", input: "https://127.0.0.1:8443/", wantAddr: "127.0.0.1:8443", wantPort: "8443"},
		// a scheme-less target has no scheme default to take, so its port stays
		// empty, exactly as it does for every other protocol
		{name: "scheme-less host", input: "127.0.0.1", wantAddr: "127.0.0.1:", wantPort: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			executorOptions := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "javascript-port-default"})
			executorOptions.JsCompiler = templates.GetJsCompiler()
			executorOptions.Verified = true

			// the response carries both the rendered template text and the
			// variable the script itself reads
			request := &javascript.Request{
				Args: map[string]interface{}{"addr": "{{Host}}:{{Port}}"},
				Code: "function run() { return { success: true, response: addr + \"|\" + Port }; }\nrun();",
			}
			require.NoError(t, request.Compile(executorOptions))

			var got output.InternalEvent
			target := contextargs.NewWithInput(context.Background(), tt.input)
			require.NoError(t, request.ExecuteWithResults(target, nil, nil, func(event *output.InternalWrappedEvent) {
				got = event.InternalEvent
			}))
			// a script that returns an object reaches the event as its export
			response := got["response"]
			if fields, ok := response.(map[string]interface{}); ok {
				response = fields["response"]
			}
			require.Equal(t, tt.wantAddr+"|"+tt.wantPort, response)

			// and it is the same port the shared variable generator gives every
			// other protocol for this input
			require.Equal(t, tt.wantPort, protocolutils.GenerateVariables(tt.input, false, nil)["Port"])
		})
	}
}
