package network

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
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
