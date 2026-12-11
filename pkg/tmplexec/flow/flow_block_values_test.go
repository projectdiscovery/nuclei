package flow_test

//nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/js/compiler"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	templateTypes "github.com/projectdiscovery/nuclei/v3/pkg/templates/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/tmplexec/flow"
)

// blockValueRequest is a request that sends nothing, records the previous event
// it was given and emits one event with the values it "produced".
type blockValueRequest struct {
	protocols.Request

	id       string
	host     string
	ran      bool
	previous output.InternalEvent
}

func (r *blockValueRequest) Type() templateTypes.ProtocolType { return templateTypes.HTTPProtocol }

func (r *blockValueRequest) GetID() string { return r.id }

func (r *blockValueRequest) GetCompiledOperators() []*operators.Operators { return nil }

func (r *blockValueRequest) ExecuteWithResults(
	_ *contextargs.Context, _ output.InternalEvent, previous output.InternalEvent, callback protocols.OutputEventCallback,
) error {
	r.ran = true
	r.previous = previous
	callback(&output.InternalWrappedEvent{InternalEvent: output.InternalEvent{"host": r.host}})

	return nil
}

// A flow request gets the values of the blocks that ran before it, under the id
// of the block that produced them, as a request of the generic and
// multiprotocol engines does. On dev the flow executor passed an empty previous
// event, so a flow template was the only kind that lost them.
//
//nolint:paralleltest // setup() fills a package-level executerOpts
func TestFlowSharesBlockValues(t *testing.T) {
	setup()

	first := &blockValueRequest{id: "one", host: "from-one"}
	second := &blockValueRequest{id: "two", host: "from-two"}

	program, err := compiler.SourceAutoMode(`http(1); http(2);`, false)
	require.NoError(t, err)

	ctx := scan.NewScanContext(context.Background(), contextargs.NewWithInput(context.Background(), "https://example.com"))
	ctx.OnResult = func(*output.InternalWrappedEvent) {}

	executor, err := flow.NewFlowExecutor([]protocols.Request{first, second}, ctx, executerOpts, &atomic.Bool{}, program)
	require.NoError(t, err)
	require.NoError(t, executor.Compile())
	require.NoError(t, executor.ExecuteWithResults(ctx))

	require.Equal(t, "from-one", second.previous["one_host"], "the second block did not get the values of the first")
}
