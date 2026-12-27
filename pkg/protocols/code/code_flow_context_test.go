//go:build linux || darwin

package code

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

func newFlowRequest(t *testing.T, id string, timeout time.Duration) (*Request, *protocols.ExecutorOptions) {
	t.Helper()
	request, info := newTestRequest(t, []string{"sh"}, `if [ "$i" = slow ]; then sleep 5; fi; echo "out-$i"; echo "err-$i" >&2`)
	request.ID = id
	options := testutils.DefaultOptions.Copy()
	options.EnableCodeTemplates = true
	options.SetTimeouts(&types.Timeouts{CodeExecutionTimeout: timeout})
	testutils.Init(options)
	executerOpts := testutils.NewMockExecuterOptions(options, info)
	executerOpts.Verified = true
	executerOpts.Flow = "code(1)"
	require.NoError(t, request.Compile(executerOpts))
	return request, executerOpts
}

// run 1 answers and run 2 times out: nothing of run 1 is left, as a key, in the
// template context or in the event of run 2, with and without a request id
func TestCodeProtocolTimedOutRunLeavesNoEarlierOutput(t *testing.T) {
	for _, id := range []string{"", "step"} {
		t.Run("id="+id, func(t *testing.T) {
			request, opts := newFlowRequest(t, id, 500*time.Millisecond)
			prefix := "code"
			if id != "" {
				prefix = id
			}
			input := contextargs.NewWithInput(context.Background(), "target")
			require.NoError(t, request.ExecuteWithResults(input, map[string]interface{}{"i": "fast"}, nil, func(*output.InternalWrappedEvent) {}))
			templateCtx := opts.GetTemplateCtx(input.MetaInput)
			first, _ := templateCtx.Get(prefix + "_response")
			require.Equal(t, "out-fast", first)

			var got output.InternalEvent
			err := request.ExecuteWithResults(input, map[string]interface{}{"i": "slow"}, nil, func(e *output.InternalWrappedEvent) { got = e.InternalEvent })
			require.ErrorIs(t, err, context.DeadlineExceeded)
			require.Empty(t, got)
			for _, key := range []string{"code_response", "code_stderr", prefix + "_response", prefix + "_stderr"} {
				require.False(t, templateCtx.Has(key), "template context kept %s of the earlier run", key)
			}
		})
	}
}

// each of 20 finished runs reads its own output, never the inherited one
func TestCodeProtocolFinishedRunsReadTheirOwnOutput(t *testing.T) {
	for _, id := range []string{"", "step"} {
		t.Run("id="+id, func(t *testing.T) {
			request, opts := newFlowRequest(t, id, 10*time.Second)
			prefix := "code"
			if id != "" {
				prefix = id
			}
			input := contextargs.NewWithInput(context.Background(), "target")
			for n := 0; n < 20; n++ {
				var got output.InternalEvent
				require.NoError(t, request.ExecuteWithResults(input, map[string]interface{}{"i": fmt.Sprint(n)}, nil, func(e *output.InternalWrappedEvent) { got = e.InternalEvent }))
				response, _ := opts.GetTemplateCtx(input.MetaInput).Get(prefix + "_response")
				require.Equal(t, fmt.Sprintf("out-%d", n), response)
				require.Equal(t, fmt.Sprintf("out-%d", n), got["response"])
			}
		})
	}
}
