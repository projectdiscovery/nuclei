//go:build linux || darwin

package code

import (
	"testing"

	"github.com/projectdiscovery/gologger"
	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
)

// TestCodeProtocolUnavailableEngineReportsError covers a request that -validate
// compiled without its engine: validation skips the engine availability check on
// purpose, so the request has no runner. Executing it must report the missing
// engine. It dereferenced the nil runner inside the execution goroutine instead,
// so the panic could not be recovered by the caller and took the process down.
func TestCodeProtocolUnavailableEngineReportsError(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.EnableCodeTemplates = true
	options.Validate = true
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	request, info := newTestRequest(t, []string{"nuclei-no-such-engine"}, "echo hi")
	executerOpts := testutils.NewMockExecuterOptions(options, info)
	executerOpts.Logger = gologger.DefaultLogger
	executerOpts.Verified = true
	require.NoError(t, request.Compile(executerOpts), "validate mode must not fail to compile without the engine")

	var execErr error
	require.NotPanics(t, func() {
		execErr = request.ExecuteWithResults(contextargs.NewWithInput(t.Context(), "input"), nil, nil, func(*output.InternalWrappedEvent) {})
	})
	require.Error(t, execErr, "executing a request with no engine must report the missing engine")
	require.Contains(t, execErr.Error(), "nuclei-no-such-engine", "the error does not name the engine that is missing")
}

// TestCodeProtocolValidateModeStillRunsWithEngine is the control: -validate only
// changes how a missing engine is treated at compile time. A request whose
// engine is installed still executes and produces its event, so the guard above
// does not turn validation into a reason to skip the request.
func TestCodeProtocolValidateModeStillRunsWithEngine(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.EnableCodeTemplates = true
	options.DisableSandbox = true
	options.Validate = true
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	request, info := newTestRequest(t, []string{"sh"}, "echo validate-mode")
	executerOpts := testutils.NewMockExecuterOptions(options, info)
	executerOpts.Logger = gologger.DefaultLogger
	executerOpts.Verified = true
	require.NoError(t, request.Compile(executerOpts))

	var got output.InternalEvent
	require.NoError(t, request.ExecuteWithResults(contextargs.NewWithInput(t.Context(), "input"), nil, nil, func(event *output.InternalWrappedEvent) {
		got = event.InternalEvent
	}))
	require.Equal(t, "validate-mode", got["response"], "a request with an installed engine did not run under -validate")
}
