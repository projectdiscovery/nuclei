package network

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
func TestFlowNetworkRequestRendersFirstValueOfMultiValueExtract(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "network-flow-multi-value"})
	executerOpts.Flow = "network();"

	request := &Request{
		ID:      "network-flow-multi-value",
		Address: []string{"{{token}}"},
		Inputs:  []*Input{{Data: "ping"}},
	}
	require.NoError(t, request.Compile(executerOpts))

	target := contextargs.NewWithInput(context.Background(), "example.com:80")
	executerOpts.GetTemplateCtx(target.MetaInput).Set("token", []string{"alpha", "beta]:0"})

	err := request.ExecuteWithResults(target, output.InternalEvent{"token": "alpha:0"}, nil, func(*output.InternalWrappedEvent) {})
	require.ErrorContains(t, err, `address "alpha:0" names port 0`)
	require.NotContains(t, err.Error(), "beta")
}

func TestFlowNetworkRequestEvaluatesTemplateVariables(t *testing.T) {
	modes := []struct {
		name  string
		multi bool
		flow  string
	}{
		{name: "flow", flow: "network();"},
		{name: "multiproto", multi: true},
	}
	tests := []struct {
		name        string
		value       string
		extracted   string
		wantAddress string
	}{
		{name: "request value", value: "{{Host}}", wantAddress: "example.com:0"},
		{name: "extracted value", value: "{{extracted}}", extracted: "alpha", wantAddress: "alpha:0"},
	}
	for _, mode := range modes {
		for _, tt := range tests {
			t.Run(mode.name+"/"+tt.name, func(t *testing.T) {
				options := testutils.DefaultOptions.Copy()
				options.SetExecutionID(t.Name())
				testutils.Init(options)
				t.Cleanup(func() { testutils.Cleanup(options) })

				executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "network-flow-template-vars"})
				executerOpts.IsMultiProtocol = mode.multi
				executerOpts.Flow = mode.flow
				templateVars := variables.Variable{
					LazyEval:                  true,
					InsertionOrderedStringMap: *utils.NewEmptyInsertionOrderedStringMap(1),
				}
				templateVars.Set("addr", tt.value)
				executerOpts.Variables = templateVars

				request := &Request{
					ID:      "network-flow-template-vars",
					Address: []string{"{{addr}}:0"},
					Inputs:  []*Input{{Data: "ping"}},
				}
				require.NoError(t, request.Compile(executerOpts))

				target := contextargs.NewWithInput(context.Background(), "example.com:80")
				ctx := executerOpts.GetTemplateCtx(target.MetaInput)
				if tt.extracted != "" {
					ctx.Set("extracted", tt.extracted)
				}
				stale := map[string]interface{}{"addr": tt.value}
				ctx.Merge(stale)
				ctx.MergeTemplateVariables(stale)
				metadata := output.InternalEvent(ctx.GetAll())

				err := request.ExecuteWithResults(target, metadata, nil, func(*output.InternalWrappedEvent) {})
				require.ErrorContains(t, err, `address "`+tt.wantAddress+`" names port 0`)
			})
		}
	}
}
