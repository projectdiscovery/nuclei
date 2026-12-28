package core

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/progress"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/workflows"
)

// A cancelled scan starts no further step: each one would set up its own
// context and warn about work the operator already stopped.
//
//nolint:paralleltest // the workflow engine is exercised on the test's own context
func TestWorkflowStopsStartingStepsAfterCancellation(t *testing.T) {
	progressBar, _ := progress.NewStatsTicker(0, false, false, false, 0)

	cancelled, cancel := context.WithCancel(context.Background())
	var firstRuns, secondRuns atomic.Int64

	workflow := &workflows.Workflow{Options: &protocols.ExecutorOptions{Options: &types.Options{TemplateThreads: 10}}, Workflows: []*workflows.WorkflowTemplate{
		{Executers: []*workflows.ProtocolExecuterPair{{
			Executer: &mockExecuter{result: true, executeHook: func(*contextargs.MetaInput) {
				firstRuns.Add(1)
				cancel()
			}},
			Options: &protocols.ExecutorOptions{Progress: progressBar},
		}}},
		{Executers: []*workflows.ProtocolExecuterPair{{
			Executer: &mockExecuter{result: true, executeHook: func(*contextargs.MetaInput) {
				secondRuns.Add(1)
			}},
			Options: &protocols.ExecutorOptions{Progress: progressBar},
		}}},
	}}

	engine := &Engine{}
	input := contextargs.NewWithInput(cancelled, "https://test.com")
	ctx := scan.NewScanContext(cancelled, input)

	engine.executeWorkflow(ctx, workflow)

	require.EqualValues(t, 1, firstRuns.Load(), "the first step ran")
	require.EqualValues(t, 0, secondRuns.Load(), "the cancelled scan started no further step")
}
