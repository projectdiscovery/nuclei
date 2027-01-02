package network

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/variables"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils"
	"github.com/stretchr/testify/require"
)

// Compile pre-renders inputs with the raw variable values. A variable whose
// value still holds template markers is only resolved per request, so baking
// the render at compile time would freeze the unresolved text into the input.
func TestNetworkCompileDefersUnresolvedVariablesToRuntime(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })

	captured, serverErr := captureNetworkRequest(t, listener)

	request := &Request{
		ID:       "network-lazy-var",
		Address:  []string{"{{Hostname}}"},
		ReadSize: 2,
		Inputs:   []*Input{{Data: "{{base64(a)}}"}},
	}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "network-lazy-var"})
	templateVars := variables.Variable{
		InsertionOrderedStringMap: *utils.NewEmptyInsertionOrderedStringMap(1),
	}
	templateVars.Set("a", "{{to_upper(\"one\")}}")
	executerOpts.Variables = templateVars

	require.NoError(t, request.Compile(executerOpts))
	require.Equal(t, "{{base64(a)}}", request.Inputs[0].Data, "compile must not bake an unresolved variable into the input")

	ctxArgs := contextargs.NewWithInput(context.Background(), listener.Addr().String())
	err = request.ExecuteWithResults(ctxArgs, nil, nil, func(*output.InternalWrappedEvent) {})
	require.NoError(t, err)

	select {
	case got := <-captured:
		require.Equal(t, "T05F", got, "expected base64 of the request-time value ONE")
	case err := <-serverErr:
		require.NoError(t, err, "server failed")
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for network request")
	}
}
