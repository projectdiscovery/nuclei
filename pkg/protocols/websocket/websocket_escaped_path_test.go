package websocket

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gobwas/ws"
	"github.com/gobwas/ws/wsutil"
	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/generators"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/render"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/variables"
	protocolutils "github.com/projectdiscovery/nuclei/v3/pkg/protocols/utils"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils"
	urlutil "github.com/projectdiscovery/utils/url"
)

// A target path carries its own escapes, and %2F addresses a different resource
// than /. A template address without a path takes the target's path, so it has
// to take it raw: dialing /a/b instead of /a%2Fb sends the request to a resource
// the target never named. BaseURL and Input render the decoded path unless the
// address keeps the input escapes.
func TestWebSocketInputEscapedPathIsDialed(t *testing.T) {
	paths := make(chan string, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case paths <- r.RequestURI:
		default:
		}
		conn, _, _, err := ws.HTTPUpgrader{}.Upgrade(r, w)
		if err != nil {
			return
		}
		go func() {
			defer func() { _ = conn.Close() }()
			if _, op, err := wsutil.ReadClientData(conn); err == nil {
				_ = wsutil.WriteServerMessage(conn, op, []byte("ok"))
			}
		}()
	}))
	defer server.Close()

	address := strings.Replace(server.URL, "http://", "ws://", 1)
	input := address + "/a%2Fb"
	for _, tc := range []struct {
		name            string
		templateAddress string
		varName         string
		varValue        string
	}{
		{"no path", address, "", ""},
		{"base url", "{{BaseURL}}", "", ""},
		{"input", "{{Input}}", "", ""},
		{"base url template variable", "{{target}}", "target", "{{BaseURL}}"},
		{"input template variable", "{{target}}", "target", "{{Input}}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			options := testutils.DefaultOptions.Copy()
			options.SetExecutionID(t.Name())
			testutils.Init(options)
			t.Cleanup(func() { testutils.Cleanup(options) })

			request := &Request{ID: "escaped-path-ws", Address: tc.templateAddress, Inputs: []*Input{{Data: "ping", Name: "first"}}}
			executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "escaped-path-ws"})
			if tc.varName != "" {
				requestVars := variables.Variable{InsertionOrderedStringMap: *utils.NewEmptyInsertionOrderedStringMap(1)}
				requestVars.Set(tc.varName, tc.varValue)
				executerOpts.Variables = requestVars
			}
			require.NoError(t, request.Compile(executerOpts))

			require.NoError(t, request.ExecuteWithResults(contextargs.NewWithInput(context.Background(), input), nil, nil, func(*output.InternalWrappedEvent) {}))
			require.Equal(t, "/a%2Fb", <-paths)
		})
	}
}

func TestResolveDialAddressEscapedInputPath(t *testing.T) {
	tests := []struct {
		name             string
		rendered         string
		inputEscapedPath string
		expected         string
	}{
		{"rendered escaped path preserved", "ws://host/a%2Fb", "/a%2Fb", "ws://host/a%2Fb"},
		{"explicit decoded path preserved", "ws://host/a/b", "/a%2Fb", "ws://host/a/b"},
		{"rendered BaseURL path keeps query", "ws://host/a%2Fb?x=1", "/a%2Fb", "ws://host/a%2Fb?x=1"},
		{"different template path preserved", "ws://host/ws", "/a%2Fb", "ws://host/ws"},
		{"no template path keeps input escape", "ws://host", "/a%2Fb", "ws://host/a%2Fb"},
		{"rendered escaped slash and space preserved", "ws://host/a%2Fb%20c", "/a%2Fb%20c", "ws://host/a%2Fb%20c"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := resolveDialAddress(tt.rendered, tt.inputEscapedPath)
			require.NoError(t, err)
			require.Equal(t, tt.expected, result)
		})
	}
}

func renderAndResolveAddress(t *testing.T, input, address string, requestVars map[string]interface{}, overrides ...map[string]interface{}) string {
	t.Helper()
	parsed, err := urlutil.ParseAbsoluteURL(input, false)
	require.NoError(t, err)
	parsed.Fragment = ""
	parsed.RawFragment = ""
	defaultVars := escapedInputVariables(protocolutils.GenerateVariables(parsed, false, nil), parsed)
	executerOpts := testutils.NewMockExecuterOptions(testutils.DefaultOptions.Copy(), &testutils.TemplateInfo{ID: "escaped-address"})
	scope := executerOpts.NewVariablesScope(defaultVars)
	for _, override := range overrides {
		scope.AddData(override)
	}
	vars := variables.Variable{InsertionOrderedStringMap: *utils.NewEmptyInsertionOrderedStringMap(len(requestVars))}
	for key, value := range requestVars {
		vars.Set(key, value)
	}
	evaluated := vars.EvaluateScope(scope).Values
	payloadValues := generators.MergeMaps(evaluated, defaultVars)
	for _, override := range overrides {
		payloadValues = generators.MergeMaps(payloadValues, override)
	}
	rendered, err := render.Render(render.Input{Text: address, Values: payloadValues})
	require.NoError(t, err)
	dial, err := resolveDialAddress(rendered.Text, parsed.EscapedPath())
	require.NoError(t, err)
	return dial
}

func TestEscapedInputVariablesReachDialAddress(t *testing.T) {
	tests := []struct {
		name      string
		address   string
		input     string
		variables map[string]interface{}
		overrides []map[string]interface{}
		expected  string
	}{
		{name: "BaseURL escaped slash", address: "{{BaseURL}}", input: "ws://host/a%2Fb", expected: "ws://host/a%2Fb"},
		{name: "Input escaped slash", address: "{{Input}}", input: "ws://host/a%2Fb", expected: "ws://host/a%2Fb"},
		{name: "BaseURL escaped percent", address: "{{BaseURL}}", input: "ws://host/100%25", expected: "ws://host/100%25"},
		{name: "BaseURL escaped hash", address: "{{BaseURL}}", input: "ws://host/a%23b", expected: "ws://host/a%23b"},
		{name: "BaseURL escaped question mark", address: "{{BaseURL}}", input: "ws://host/a%3Fb", expected: "ws://host/a%3Fb"},
		{name: "BaseURL escaped slash and space", address: "{{BaseURL}}", input: "ws://host/a%2Fb%20c", expected: "ws://host/a%2Fb%20c"},
		{name: "BaseURL query stays out of path", address: "{{BaseURL}}", input: "ws://host/a%2Fb?x=1", expected: "ws://host/a%2Fb"},
		{name: "BaseURL escaped path with query", address: "{{BaseURL}}?y=2", input: "ws://host/a%2Fb?x=1", expected: "ws://host/a%2Fb?y=2"},
		{name: "literal template path kept", address: "ws://host/a/b", input: "ws://host/a%2Fb", expected: "ws://host/a/b"},
		{name: "BaseURL template variable", address: "{{target}}", input: "ws://host/a%2Fb", variables: map[string]interface{}{"target": "{{BaseURL}}"}, expected: "ws://host/a%2Fb"},
		{name: "Input template variable", address: "{{target}}", input: "ws://host/a%2Fb", variables: map[string]interface{}{"target": "{{Input}}"}, expected: "ws://host/a%2Fb"},
		{name: "BaseURL template variable with suffix", address: "{{target}}/ws", input: "ws://host/a%2Fb", variables: map[string]interface{}{"target": "{{BaseURL}}"}, expected: "ws://host/a%2Fb/ws"},
		{name: "BaseURL template variable escaped slash and space", address: "{{target}}", input: "ws://host/a%2Fb%20c", variables: map[string]interface{}{"target": "{{BaseURL}}"}, expected: "ws://host/a%2Fb%20c"},
		{name: "constant BaseURL override", address: "{{BaseURL}}", input: "ws://host/a%2Fb", overrides: []map[string]interface{}{{"BaseURL": "ws://other.example/ws"}}, expected: "ws://other.example/ws"},
		{name: "constant Input override", address: "{{Input}}", input: "ws://host/a%2Fb", overrides: []map[string]interface{}{{"Input": "ws://other.example/input"}}, expected: "ws://other.example/input"},
		{name: "template variable with constant BaseURL override", address: "{{target}}", input: "ws://host/a%2Fb", variables: map[string]interface{}{"target": "{{BaseURL}}"}, overrides: []map[string]interface{}{{"BaseURL": "ws://other.example/ws"}}, expected: "ws://other.example/ws"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.expected, renderAndResolveAddress(t, tt.input, tt.address, tt.variables, tt.overrides...))
		})
	}
}

func TestResolveDialAddressInvalidInputEscape(t *testing.T) {
	_, err := resolveDialAddress("ws://host", "/a%zz")
	require.Error(t, err)
}
