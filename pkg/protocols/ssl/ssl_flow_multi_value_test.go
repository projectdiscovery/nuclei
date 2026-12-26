package ssl

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/variables"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils"
)

// A flow request renders the first value of a multi-value extract instead of
// the whole list kept in the template context.
//
//nolint:paralleltest // fixtures keep zero-value defaults; the test options are global
func TestFlowSSLRequestRendersFirstValueOfMultiValueExtract(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "ssl-flow-multi-value"})
	executerOpts.Flow = "ssl();"

	request := &Request{ID: "ssl-flow-multi-value", Address: "{{token}}"}
	require.NoError(t, request.Compile(executerOpts))

	target := contextargs.NewWithInput(context.Background(), "example.com:443")
	executerOpts.GetTemplateCtx(target.MetaInput).Set("token", []string{"alpha", "beta"})

	err := request.ExecuteWithResults(target, output.InternalEvent{"token": "alpha"}, nil, func(*output.InternalWrappedEvent) {})
	require.ErrorContains(t, err, "address alpha: missing port in address")
	require.NotContains(t, err.Error(), "beta")
}

func TestFlowSSLRequestEvaluatesTemplateVariables(t *testing.T) {
	modes := []struct {
		name  string
		multi bool
		flow  string
	}{
		{name: "flow", flow: "ssl();"},
		{name: "multiproto", multi: true},
	}
	tests := []struct {
		name      string
		value     string
		extracted string
		wantHost  string
	}{
		{name: "request value", value: "{{Host}}", wantHost: "example.com"},
		{name: "extracted value", value: "{{extracted}}", extracted: "alpha", wantHost: "alpha"},
	}
	for _, mode := range modes {
		for _, tt := range tests {
			t.Run(mode.name+"/"+tt.name, func(t *testing.T) {
				options := testutils.DefaultOptions.Copy()
				options.SetExecutionID(t.Name())
				testutils.Init(options)
				t.Cleanup(func() { testutils.Cleanup(options) })

				executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "ssl-flow-template-vars"})
				executerOpts.IsMultiProtocol = mode.multi
				executerOpts.Flow = mode.flow
				templateVars := variables.Variable{
					LazyEval:                  true,
					InsertionOrderedStringMap: *utils.NewEmptyInsertionOrderedStringMap(1),
				}
				templateVars.Set("addr", tt.value)
				executerOpts.Variables = templateVars

				request := &Request{ID: "ssl-flow-template-vars", Address: "{{addr}}"}
				require.NoError(t, request.Compile(executerOpts))

				target := contextargs.NewWithInput(context.Background(), "example.com:443")
				ctx := executerOpts.GetTemplateCtx(target.MetaInput)
				if tt.extracted != "" {
					ctx.Set("extracted", tt.extracted)
				}
				stale := map[string]interface{}{"addr": tt.value}
				ctx.Merge(stale)
				ctx.MergeTemplateVariables(stale)
				metadata := output.InternalEvent(ctx.GetAll())

				err := request.ExecuteWithResults(target, metadata, nil, func(*output.InternalWrappedEvent) {})
				require.ErrorContains(t, err, "address "+tt.wantHost+": missing port in address")
			})
		}
	}
}

//nolint:paralleltest // fixtures keep zero-value defaults; the test options are global
func TestSSLOutputEventPreservesPortAndMultiValueExtract(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(server.Close)

	host, port, err := net.SplitHostPort(server.Listener.Addr().String())
	require.NoError(t, err)

	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "ssl-event-vars"})
	executerOpts.Flow = "ssl();"

	templateVars := variables.Variable{
		LazyEval:                  true,
		InsertionOrderedStringMap: *utils.NewEmptyInsertionOrderedStringMap(3),
	}
	templateVars.Set("expected", "{{Hostname}}")
	templateVars.Set("Port", "from-var")
	templateVars.Set("token", "default")
	executerOpts.Variables = templateVars

	request := &Request{
		ID:      "ssl-event-vars",
		Address: server.Listener.Addr().String(),
	}
	require.NoError(t, request.Compile(executerOpts))

	// Use a portless input so payloadValues["Port"] starts empty while the
	// dialed address supplies the actual port.
	target := contextargs.NewWithInput(context.Background(), host)
	ctx := executerOpts.GetTemplateCtx(target.MetaInput)
	stale := map[string]interface{}{
		"expected": "{{Hostname}}",
		"Port":     "from-var",
	}
	ctx.Merge(stale)
	ctx.MergeTemplateVariables(stale)
	ctx.Set("token", []string{"alpha", "beta"})

	dynamicValues := ctx.GetAll()
	dynamicValues["token"] = "alpha"

	var gotEvent output.InternalEvent
	err = request.ExecuteWithResults(target, output.InternalEvent(dynamicValues), nil, func(event *output.InternalWrappedEvent) {
		gotEvent = event.InternalEvent
	})
	require.NoError(t, err)
	require.Equal(t, host, gotEvent["expected"], "event must keep evaluated template variable")
	require.Equal(t, port, gotEvent["Port"], "response Port must not be clobbered by template variable")
	require.Equal(t, []string{"alpha", "beta"}, gotEvent["token"], "multi-value extract list must stay intact in event")
}
