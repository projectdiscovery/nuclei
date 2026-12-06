package generic_test

//nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
import (
	"context"
	"sync"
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

// concurrentMatchRequest fires matching callbacks from several goroutines at
// once, like parallel payload or race requests do.
type concurrentMatchRequest struct {
	protocols.Request
}

func (r *concurrentMatchRequest) Type() templateTypes.ProtocolType { return templateTypes.HTTPProtocol }

func (r *concurrentMatchRequest) GetID() string { return "concurrent" }

func (r *concurrentMatchRequest) ExecuteWithResults(
	_ *contextargs.Context, _, _ output.InternalEvent, cb protocols.OutputEventCallback,
) error {
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cb(&output.InternalWrappedEvent{OperatorsResult: &operators.Result{Matched: true}})
		}()
	}
	wg.Wait()
	return nil
}

// With stop-at-first-match disabled the matching callback is not serialized,
// so concurrent matching events must not race on the per-execution matched
// flag. Under -race this fails before the flag was made atomic.
//
//nolint:exhaustruct,exhaustruct_v5 // fixtures keep zero-value defaults
func TestConcurrentMatchCallbacksDoNotRaceOnMatched(t *testing.T) {
	engine := generic.NewGenericEngine(
		[]protocols.Request{&concurrentMatchRequest{}},
		&protocols.ExecutorOptions{TemplateID: "t", Options: &types.Options{}},
		nil,
	)

	ctx := scan.NewScanContext(context.Background(), contextargs.NewWithInput(context.Background(), "http://one"))
	require.NoError(t, engine.ExecuteWithResults(ctx))
}
