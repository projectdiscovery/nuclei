package dns

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/variables"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils"
)

type storeDebugWriter struct {
	*testutils.MockOutputWriter
	last string
}

func (w *storeDebugWriter) WriteStoreDebugData(host, templateID, eventType string, data string) {
	w.last = data
}

// A flow request queries the first value of a multi-value extract instead of
// the whole list kept in the template context.
//
//nolint:paralleltest // fixtures keep zero-value defaults; the test options are global
func TestFlowDNSRequestRendersFirstValueOfMultiValueExtract(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	options.StoreResponse = true
	options.PerHostRateLimit = true
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "dns-flow-multi-value"})
	executerOpts.Flow = "dns();"
	store := &storeDebugWriter{MockOutputWriter: testutils.NewMockOutputWriter(options.OmitTemplate)}
	executerOpts.Output = store

	recursion := false
	request := &Request{
		ID:          "dns-flow-multi-value",
		RequestType: DNSRequestTypeHolder{DNSRequestType: A},
		Class:       "INET",
		Retries:     1,
		Recursion:   &recursion,
		Name:        "{{token}}",
	}
	require.NoError(t, request.Compile(executerOpts))

	target := contextargs.NewWithInput(context.Background(), "example.com")
	executerOpts.GetTemplateCtx(target.MetaInput).Set("token", []string{"alpha", "beta"})

	// Stopping the dialers after compile keeps the request from sending a
	// packet. The rate limiter rejects it after the request is rendered.
	protocolstate.Close(options.ExecutionId)
	err := request.ExecuteWithResults(target, output.InternalEvent{"token": "alpha"}, nil, func(*output.InternalWrappedEvent) {})
	require.ErrorContains(t, err, "could not take rate limit")
	require.Contains(t, store.last, ";alpha.")
	require.NotContains(t, store.last, "beta")
}

func TestFlowDNSRequestEvaluatesTemplateVariables(t *testing.T) {
	tests := []struct {
		name      string
		value     string
		extracted string
		wantName  string
	}{
		{name: "request value", value: "{{FQDN}}", wantName: "example.com"},
		{name: "extracted value", value: "{{extracted}}", extracted: "alpha", wantName: "alpha"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			options := testutils.DefaultOptions.Copy()
			options.SetExecutionID(t.Name())
			options.StoreResponse = true
			options.PerHostRateLimit = true
			testutils.Init(options)
			t.Cleanup(func() { testutils.Cleanup(options) })

			executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "dns-flow-template-vars"})
			executerOpts.Flow = "dns();"
			templateVars := variables.Variable{
				LazyEval:                  true,
				InsertionOrderedStringMap: *utils.NewEmptyInsertionOrderedStringMap(1),
			}
			templateVars.Set("addr", tt.value)
			executerOpts.Variables = templateVars
			store := &storeDebugWriter{MockOutputWriter: testutils.NewMockOutputWriter(options.OmitTemplate)}
			executerOpts.Output = store

			recursion := false
			request := &Request{
				ID:          "dns-flow-template-vars",
				RequestType: DNSRequestTypeHolder{DNSRequestType: A},
				Class:       "INET",
				Retries:     1,
				Recursion:   &recursion,
				Name:        "{{addr}}",
			}
			require.NoError(t, request.Compile(executerOpts))

			target := contextargs.NewWithInput(context.Background(), "example.com")
			ctx := executerOpts.GetTemplateCtx(target.MetaInput)
			if tt.extracted != "" {
				ctx.Set("extracted", tt.extracted)
			}
			stale := map[string]interface{}{"addr": tt.value}
			ctx.Merge(stale)
			ctx.MergeTemplateVariables(stale)
			metadata := output.InternalEvent(ctx.GetAll())

			protocolstate.Close(options.ExecutionId)
			err := request.ExecuteWithResults(target, metadata, nil, func(*output.InternalWrappedEvent) {})
			require.ErrorContains(t, err, "could not take rate limit")
			require.Contains(t, store.last, ";"+tt.wantName+".")
		})
	}
}
