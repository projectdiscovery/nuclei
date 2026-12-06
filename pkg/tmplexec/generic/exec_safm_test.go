package generic_test

//nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	templateTypes "github.com/projectdiscovery/nuclei/v3/pkg/templates/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/tmplexec/generic"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

// countingRequest emits a match only for the input named in matchOn and
// records every input it ran against.
type countingRequest struct {
	protocols.Request

	matchOn string
	ran     []string
}

func (r *countingRequest) Type() templateTypes.ProtocolType { return templateTypes.HTTPProtocol }

func (r *countingRequest) GetID() string { return "counting" }

func (r *countingRequest) ExecuteWithResults(
	ctx *contextargs.Context, _ output.InternalEvent, _ output.InternalEvent, cb protocols.OutputEventCallback,
) error {
	r.ran = append(r.ran, ctx.MetaInput.Input)
	if ctx.MetaInput.Input == r.matchOn {
		cb(&output.InternalWrappedEvent{OperatorsResult: &operators.Result{Matched: true}})
	}
	return nil
}

// stop-at-first-match stops the remaining requests of the input that matched.
// The engine's results flag lives for the whole executer, so a match against
// one target must not truncate the request chain of the next target: with two
// requests and two targets, the second target must still run both requests.
//
//nolint:exhaustruct,exhaustruct_v5 // fixtures keep zero-value defaults
func TestStopAtFirstMatchIsPerTarget(t *testing.T) {
	first := &countingRequest{matchOn: "http://one"}
	second := &countingRequest{}

	engine := generic.NewGenericEngine(
		[]protocols.Request{first, second},
		&protocols.ExecutorOptions{TemplateID: "t", Options: &types.Options{StopAtFirstMatch: true}},
		nil,
	)

	ctxOne := scan.NewScanContext(context.Background(), contextargs.NewWithInput(context.Background(), "http://one"))
	require.NoError(t, engine.ExecuteWithResults(ctxOne))

	ctxTwo := scan.NewScanContext(context.Background(), contextargs.NewWithInput(context.Background(), "http://two"))
	require.NoError(t, engine.ExecuteWithResults(ctxTwo))

	// the first target matched on its first request, so its second request is
	// skipped; the second target matched nothing and must run both
	require.Equal(t, []string{"http://one", "http://two"}, first.ran)
	require.Equal(t, []string{"http://two"}, second.ran, "second target lost its remaining requests to a match on the first target")
}
