package core

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/stringslice"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/progress"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/workflows"
)

// A step reports one result per response it read, and a workflow matcher runs
// its subtemplates once per match, so each match's extracted value reaches the
// subtemplate. The multimatch-value-share integration case depends on it: two
// responses of one step match the same name, and the subtemplate must see the
// value of both.
//
//nolint:paralleltest // the workflow engine is exercised on the test's own context
func TestWorkflowMatcherStartsItsSubtemplatesPerMatch(t *testing.T) {
	progressBar, _ := progress.NewStatsTicker(0, false, false, false, 0)

	matched := func(value string) *output.InternalWrappedEvent {
		return &output.InternalWrappedEvent{OperatorsResult: &operators.Result{
			Matches:  map[string][]string{"test-matcher": {}},
			Extracts: map[string][]string{"extracted": {value}},
		}}
	}

	var mu sync.Mutex
	var seen []string

	workflow := &workflows.Workflow{Options: &protocols.ExecutorOptions{Options: &types.Options{TemplateThreads: 10}}, Workflows: []*workflows.WorkflowTemplate{
		{
			Executers: []*workflows.ProtocolExecuterPair{{
				Executer: &mockExecuter{result: true, outputs: []*output.InternalWrappedEvent{
					matched("test-value-1"),
					matched("test-value-2"),
				}},
				Options: &protocols.ExecutorOptions{Progress: progressBar},
			}},
			Matchers: []*workflows.Matcher{{
				Name: stringslice.StringSlice{Value: "test-matcher"},
				Subtemplates: []*workflows.WorkflowTemplate{{Executers: []*workflows.ProtocolExecuterPair{{
					Executer: &mockExecuter{result: true, executeScanHook: func(ctx *scan.ScanContext) {
						value, _ := ctx.Input.Get("extracted")
						mu.Lock()
						seen = append(seen, fmt.Sprint(value))
						mu.Unlock()
					}},
					Options: &protocols.ExecutorOptions{Progress: progressBar},
				}}}},
			}},
		},
	}}

	engine := &Engine{}
	input := contextargs.NewWithInput(context.Background(), "https://test.com")
	ctx := scan.NewScanContext(context.Background(), input)

	require.True(t, engine.executeWorkflow(ctx, workflow), "the workflow matched")

	mu.Lock()
	defer mu.Unlock()
	require.Len(t, seen, 2, "the matcher's subtemplate runs once per match")
	require.Contains(t, seen, "test-value-1", "the first match's value reached the subtemplate")
	require.Contains(t, seen, "test-value-2", "the second match's value reached the subtemplate")
}

// Protocols read the values a workflow passes on from the template context of
// their scan, not from the step input. A matcher's children run the same
// subtemplate on the same target, so each needs a template context of its own:
// two children in flight at once must still read their own match's value.
//
//nolint:paralleltest // the workflow engine is exercised on the test's own context
func TestWorkflowMatcherChildrenKeepTheirOwnTemplateContext(t *testing.T) {
	progressBar, _ := progress.NewStatsTicker(0, false, false, false, 0)

	matched := func(value string) *output.InternalWrappedEvent {
		return &output.InternalWrappedEvent{OperatorsResult: &operators.Result{
			Matches:  map[string][]string{"test-matcher": {}},
			Extracts: map[string][]string{"extracted": {value}},
		}}
	}

	subOptions := &protocols.ExecutorOptions{Progress: progressBar, TemplateID: "subtemplate"}
	subOptions.CreateTemplateCtxStore()

	var mu sync.Mutex
	var seen []string
	var started sync.WaitGroup
	started.Add(2)
	bothStarted := make(chan struct{})
	go func() { started.Wait(); close(bothStarted) }()

	workflow := &workflows.Workflow{Options: &protocols.ExecutorOptions{Options: &types.Options{TemplateThreads: 10}}, Workflows: []*workflows.WorkflowTemplate{
		{
			Executers: []*workflows.ProtocolExecuterPair{{
				Executer: &mockExecuter{result: true, outputs: []*output.InternalWrappedEvent{
					matched("test-value-1"),
					matched("test-value-2"),
				}},
				Options: &protocols.ExecutorOptions{Progress: progressBar},
			}},
			Matchers: []*workflows.Matcher{{
				Name: stringslice.StringSlice{Value: "test-matcher"},
				Subtemplates: []*workflows.WorkflowTemplate{{Executers: []*workflows.ProtocolExecuterPair{{
					Executer: &mockExecuter{result: true, executeScanHook: func(ctx *scan.ScanContext) {
						// Both children are in flight, as when each waits on its request.
						started.Done()
						select {
						case <-bothStarted:
						case <-time.After(2 * time.Second):
						}
						value, _ := subOptions.GetTemplateCtx(ctx.Input.MetaInput).Get("extracted")
						mu.Lock()
						seen = append(seen, fmt.Sprint(value))
						mu.Unlock()
					}},
					Options: subOptions,
				}}}},
			}},
		},
	}}

	engine := &Engine{}
	input := contextargs.NewWithInput(context.Background(), "https://test.com")
	ctx := scan.NewScanContext(context.Background(), input)

	require.True(t, engine.executeWorkflow(ctx, workflow), "the workflow matched")

	mu.Lock()
	defer mu.Unlock()
	require.Len(t, seen, 2, "the matcher's subtemplate runs once per match")
	require.Contains(t, seen, "test-value-1", "the first child read its own match's value")
	require.Contains(t, seen, "test-value-2", "the second child read its own match's value")
}
