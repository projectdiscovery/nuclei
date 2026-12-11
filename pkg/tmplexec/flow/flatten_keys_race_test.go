package flow

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
)

type noOperatorsRequest struct{ protocols.Request }

func (noOperatorsRequest) GetCompiledOperators() []*operators.Operators { return nil }

// A request that sends in parallel (payload threads, race) calls the result
// callback from several goroutines. The callback records the keys of dynamic
// values that must be flattened before the next request, so it has to be safe
// to run concurrently and must not record a key once per result.
func TestProtocolResultCallbackConcurrentDynamicValues(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "flow-flatten-keys"})

	input := contextargs.NewWithInput(context.Background(), "https://example.com")
	f := &FlowExecutor{
		ctx:     scan.NewScanContext(context.Background(), input),
		options: executerOpts,
		results: &atomic.Bool{},
		matched: &atomic.Bool{},
	}
	callback := f.protocolResultCallback(noOperatorsRequest{}, &atomic.Bool{}, nil)

	const workers, results = 8, 50
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < results; i++ {
				callback(&output.InternalWrappedEvent{
					InternalEvent: output.InternalEvent{},
					OperatorsResult: &operators.Result{
						Matched:       true,
						DynamicValues: map[string][]string{fmt.Sprintf("token%d", w): {"v"}, "shared": {"v"}},
					},
				})
			}
		}(w)
	}
	wg.Wait()

	// one entry per key: the 8 worker keys and "shared"
	require.Len(t, f.flattenKeys, workers+1)
}
