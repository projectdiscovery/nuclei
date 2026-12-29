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
	engine.ResetSharedOptions()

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
	firstEngine.ResetSharedOptions()
	first := &ExecutorOptions{}
	first.ApplyNewEngineOptions(firstEngine)

	secondEngine := &ExecutorOptions{Options: &types.Options{}}
	secondEngine.ResetSharedOptions()
	second := &ExecutorOptions{}
	second.ApplyNewEngineOptions(secondEngine)

	require.NotSame(t, first.Options, second.Options, "each run copies the options once for itself")
}

// A load that reuses an engine's options after changing them takes a fresh
// copy. The SDK reloads templates through LoadAllTemplates on the same engine
// options, and the templates that load compiles must see the options it was
// given rather than the previous load's.
//
//nolint:paralleltest // the shared copy is a per-run guard under test
func TestResetSharedOptionsTakesAFreshCopy(t *testing.T) {
	callerOptions := &types.Options{}
	engine := &ExecutorOptions{Options: callerOptions}
	engine.ResetSharedOptions()

	first := &ExecutorOptions{}
	first.ApplyNewEngineOptions(engine)

	// the second load changes the engine's options in place, as the SDK does
	callerOptions.Timeout = 1
	engine.ResetSharedOptions()

	second := &ExecutorOptions{}
	second.ApplyNewEngineOptions(engine)

	require.NotSame(t, first.Options, second.Options, "a reload takes a fresh copy of the options")
	require.Equal(t, 1, second.Options.Timeout, "the reloaded copy carries the options the load was given")
	require.Zero(t, first.Options.Timeout, "the previous load keeps its own copy")
}

// A per-template Copy keeps the load's holder, so templates copied from one
// engine still share the single copy of the run's options.
//
//nolint:paralleltest // the shared copy is a per-run guard under test
func TestCopyKeepsTheSharedOptionsHolder(t *testing.T) {
	callerOptions := &types.Options{}
	engine := &ExecutorOptions{Options: callerOptions}
	engine.ResetSharedOptions()

	template := engine.Copy()
	require.Same(t, engine.sharedOptions(), template.sharedOptions(),
		"a template copied from the load shares the load's copy")

	callerOptions.Templates = append(callerOptions.Templates, "later.yaml")
	require.Len(t, template.sharedOptions().Templates, 0,
		"the template sees the copy the load started with")
}
