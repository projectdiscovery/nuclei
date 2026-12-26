package websocket

import (
	"context"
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
func TestFlowWebsocketRequestRendersFirstValueOfMultiValueExtract(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "websocket-flow-multi-value"})
	executerOpts.Flow = "websocket();"

	request := &Request{ID: "websocket-flow-multi-value", Address: "{{token}}"}
	require.NoError(t, request.Compile(executerOpts))

	target := contextargs.NewWithInput(context.Background(), "ws://example.com")
	executerOpts.GetTemplateCtx(target.MetaInput).Set("token", []string{"ws://[bad", "ws://[also"})

	err := request.ExecuteWithResults(target, output.InternalEvent{"token": "ws://[bad"}, nil, func(*output.InternalWrappedEvent) {})
	require.Error(t, err)
	require.Contains(t, err.Error(), `parse "ws://[bad"`)
	require.NotContains(t, err.Error(), "ws://[also")
}

func TestFlowWebsocketRequestEvaluatesTemplateVariables(t *testing.T) {
	modes := []struct {
		name  string
		multi bool
		flow  string
	}{
		{name: "flow", flow: "websocket();"},
		{name: "multiproto", multi: true},
	}
	tests := []struct {
		name        string
		value       string
		extracted   string
		wantAddress string
	}{
		{name: "request value", value: "ws://{{Host}}[", wantAddress: "ws://example.com["},
		{name: "extracted value", value: "ws://{{extracted}}[", extracted: "alpha", wantAddress: "ws://alpha["},
	}
	for _, mode := range modes {
		for _, tt := range tests {
			t.Run(mode.name+"/"+tt.name, func(t *testing.T) {
				options := testutils.DefaultOptions.Copy()
				options.SetExecutionID(t.Name())
				testutils.Init(options)
				t.Cleanup(func() { testutils.Cleanup(options) })

				executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "websocket-flow-template-vars"})
				executerOpts.IsMultiProtocol = mode.multi
				executerOpts.Flow = mode.flow
				templateVars := variables.Variable{
					LazyEval:                  true,
					InsertionOrderedStringMap: *utils.NewEmptyInsertionOrderedStringMap(1),
				}
				templateVars.Set("addr", tt.value)
				executerOpts.Variables = templateVars

				request := &Request{ID: "websocket-flow-template-vars", Address: "{{addr}}"}
				require.NoError(t, request.Compile(executerOpts))

				target := contextargs.NewWithInput(context.Background(), "ws://example.com")
				ctx := executerOpts.GetTemplateCtx(target.MetaInput)
				if tt.extracted != "" {
					ctx.Set("extracted", tt.extracted)
				}
				stale := map[string]interface{}{"addr": tt.value}
				ctx.Merge(stale)
				ctx.MergeTemplateVariables(stale)
				metadata := output.InternalEvent(ctx.GetAll())

				err := request.ExecuteWithResults(target, metadata, nil, func(*output.InternalWrappedEvent) {})
				require.Error(t, err)
				require.Contains(t, err.Error(), tt.wantAddress)
				require.NotContains(t, err.Error(), "{{")
			})
		}
	}
}
