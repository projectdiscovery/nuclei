package websocket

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
