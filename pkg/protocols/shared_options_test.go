package protocols

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

// ApplyNewEngineOptions runs once per cache-hit template, from
// parseCompiledTemplateFromCache, so a copy of the whole Options struct made
// there is made once per template. Every template compiled against one run
// shares the same copy instead, and the copy is not the caller's options.
//
//nolint:paralleltest // the shared copy is a per-run guard under test
func TestApplyNewEngineOptionsSharesOneOptionsCopyPerRun(t *testing.T) {
	callerOptions := &types.Options{}
	callerOptions.Templates = []string{"first.yaml"}
	engine := &ExecutorOptions{Options: callerOptions}

	first := &ExecutorOptions{}
	first.ApplyNewEngineOptions(engine)

	// the run's options change between two requests, as an engine that is
	// configured after its first template would
	callerOptions.Templates = append(callerOptions.Templates, "second.yaml")
	second := &ExecutorOptions{}
	second.ApplyNewEngineOptions(engine)

	require.Same(t, first.Options, second.Options, "every template compiled against one run shares one copy of the options")
	require.NotSame(t, callerOptions, first.Options, "the copy is not the caller's options")
	require.Len(t, first.Options.Templates, 1, "the copy is the one the run started with")
	require.Equal(t, "first.yaml", first.Options.Templates[0])
}

// A second run copies its own options.
//
//nolint:paralleltest // the shared copy is a per-run guard under test
func TestApplyNewEngineOptionsCopiesPerRun(t *testing.T) {
	firstEngine := &ExecutorOptions{Options: &types.Options{}}
	first := &ExecutorOptions{}
	first.ApplyNewEngineOptions(firstEngine)

	secondEngine := &ExecutorOptions{Options: &types.Options{}}
	second := &ExecutorOptions{}
	second.ApplyNewEngineOptions(secondEngine)

	require.NotSame(t, first.Options, second.Options, "each run copies the options once for itself")
}
