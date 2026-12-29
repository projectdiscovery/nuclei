package core

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/stringslice"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/progress"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hosterrorscache" //nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/workflows"
	"github.com/stretchr/testify/require"
)

func TestWorkflowsSimple(t *testing.T) {
	progressBar, _ := progress.NewStatsTicker(0, false, false, false, 0)

	workflow := &workflows.Workflow{Options: &protocols.ExecutorOptions{Options: &types.Options{TemplateThreads: 10}}, Workflows: []*workflows.WorkflowTemplate{
		{Executers: []*workflows.ProtocolExecuterPair{{
			Executer: &mockExecuter{result: true}, Options: &protocols.ExecutorOptions{Progress: progressBar}},
		}},
	}}

	engine := &Engine{}
	input := contextargs.NewWithInput(context.Background(), "https://test.com")
	ctx := scan.NewScanContext(context.Background(), input)
	matched := engine.executeWorkflow(ctx, workflow)
	require.True(t, matched, "could not get correct match value")
}

func TestWorkflowsSimpleMultiple(t *testing.T) {
	progressBar, _ := progress.NewStatsTicker(0, false, false, false, 0)

	var firstInput, secondInput string
	workflow := &workflows.Workflow{Options: &protocols.ExecutorOptions{Options: &types.Options{TemplateThreads: 10}}, Workflows: []*workflows.WorkflowTemplate{
		{Executers: []*workflows.ProtocolExecuterPair{{
			Executer: &mockExecuter{result: true, executeHook: func(input *contextargs.MetaInput) {
				firstInput = input.Input
			}}, Options: &protocols.ExecutorOptions{Progress: progressBar}},
		}},
		{Executers: []*workflows.ProtocolExecuterPair{{
			Executer: &mockExecuter{result: true, executeHook: func(input *contextargs.MetaInput) {
				secondInput = input.Input
			}}, Options: &protocols.ExecutorOptions{Progress: progressBar}},
		}},
	}}

	engine := &Engine{}
	input := contextargs.NewWithInput(context.Background(), "https://test.com")
	ctx := scan.NewScanContext(context.Background(), input)
	matched := engine.executeWorkflow(ctx, workflow)
	require.True(t, matched, "could not get correct match value")

	require.Equal(t, "https://test.com", firstInput, "could not get correct first input")
	require.Equal(t, "https://test.com", secondInput, "could not get correct second input")
}

func TestWorkflowsSubtemplates(t *testing.T) {
	progressBar, _ := progress.NewStatsTicker(0, false, false, false, 0)

	var firstInput, secondInput string
	workflow := &workflows.Workflow{Options: &protocols.ExecutorOptions{Options: &types.Options{TemplateThreads: 10}}, Workflows: []*workflows.WorkflowTemplate{
		{Executers: []*workflows.ProtocolExecuterPair{{
			Executer: &mockExecuter{result: true, executeHook: func(input *contextargs.MetaInput) {
				firstInput = input.Input
			}, outputs: []*output.InternalWrappedEvent{
				{OperatorsResult: &operators.Result{}, Results: []*output.ResultEvent{{}}},
			}}, Options: &protocols.ExecutorOptions{Progress: progressBar}},
		}, Subtemplates: []*workflows.WorkflowTemplate{{Executers: []*workflows.ProtocolExecuterPair{{
			Executer: &mockExecuter{result: true, executeHook: func(input *contextargs.MetaInput) {
				secondInput = input.Input
			}}, Options: &protocols.ExecutorOptions{Progress: progressBar}},
		}}}},
	}}

	engine := &Engine{}
	input := contextargs.NewWithInput(context.Background(), "https://test.com")
	ctx := scan.NewScanContext(context.Background(), input)
	matched := engine.executeWorkflow(ctx, workflow)
	require.True(t, matched, "could not get correct match value")

	require.Equal(t, "https://test.com", firstInput, "could not get correct first input")
	require.Equal(t, "https://test.com", secondInput, "could not get correct second input")
}

func TestWorkflowsSubtemplatesNoMatch(t *testing.T) {
	progressBar, _ := progress.NewStatsTicker(0, false, false, false, 0)

	var firstInput, secondInput string
	workflow := &workflows.Workflow{Options: &protocols.ExecutorOptions{Options: &types.Options{TemplateThreads: 10}}, Workflows: []*workflows.WorkflowTemplate{
		{Executers: []*workflows.ProtocolExecuterPair{{
			Executer: &mockExecuter{result: false, executeHook: func(input *contextargs.MetaInput) {
				firstInput = input.Input
			}}, Options: &protocols.ExecutorOptions{Progress: progressBar}},
		}, Subtemplates: []*workflows.WorkflowTemplate{{Executers: []*workflows.ProtocolExecuterPair{{
			Executer: &mockExecuter{result: true, executeHook: func(input *contextargs.MetaInput) {
				secondInput = input.Input
			}}, Options: &protocols.ExecutorOptions{Progress: progressBar}},
		}}}},
	}}

	engine := &Engine{}
	input := contextargs.NewWithInput(context.Background(), "https://test.com")
	ctx := scan.NewScanContext(context.Background(), input)
	matched := engine.executeWorkflow(ctx, workflow)
	require.False(t, matched, "could not get correct match value")

	require.Equal(t, "https://test.com", firstInput, "could not get correct first input")
	require.Equal(t, "", secondInput, "could not get correct second input")
}

func TestWorkflowsSubtemplatesWithMatcher(t *testing.T) {
	progressBar, _ := progress.NewStatsTicker(0, false, false, false, 0)

	var firstInput, secondInput string
	workflow := &workflows.Workflow{Options: &protocols.ExecutorOptions{Options: &types.Options{TemplateThreads: 10}}, Workflows: []*workflows.WorkflowTemplate{
		{Executers: []*workflows.ProtocolExecuterPair{{
			Executer: &mockExecuter{result: true, executeHook: func(input *contextargs.MetaInput) {
				firstInput = input.Input
			}, outputs: []*output.InternalWrappedEvent{
				{OperatorsResult: &operators.Result{
					Matches:  map[string][]string{"tomcat": {}},
					Extracts: map[string][]string{},
				}},
			}}, Options: &protocols.ExecutorOptions{Progress: progressBar}},
		}, Matchers: []*workflows.Matcher{{Name: stringslice.StringSlice{Value: "tomcat"}, Subtemplates: []*workflows.WorkflowTemplate{{Executers: []*workflows.ProtocolExecuterPair{{
			Executer: &mockExecuter{result: true, executeHook: func(input *contextargs.MetaInput) {
				secondInput = input.Input
			}}, Options: &protocols.ExecutorOptions{Progress: progressBar}},
		}}}}}},
	}}

	engine := &Engine{}
	input := contextargs.NewWithInput(context.Background(), "https://test.com")
	ctx := scan.NewScanContext(context.Background(), input)
	matched := engine.executeWorkflow(ctx, workflow)
	require.True(t, matched, "could not get correct match value")

	require.Equal(t, "https://test.com", firstInput, "could not get correct first input")
	require.Equal(t, "https://test.com", secondInput, "could not get correct second input")
}

func TestWorkflowsSubtemplatesWithMatcherNoMatch(t *testing.T) {
	progressBar, _ := progress.NewStatsTicker(0, false, false, false, 0)

	var firstInput, secondInput string
	workflow := &workflows.Workflow{Options: &protocols.ExecutorOptions{Options: &types.Options{TemplateThreads: 10}}, Workflows: []*workflows.WorkflowTemplate{
		{Executers: []*workflows.ProtocolExecuterPair{{
			Executer: &mockExecuter{result: true, executeHook: func(input *contextargs.MetaInput) {
				firstInput = input.Input
			}, outputs: []*output.InternalWrappedEvent{
				{OperatorsResult: &operators.Result{
					Matches:  map[string][]string{"tomcat": {}},
					Extracts: map[string][]string{},
				}},
			}}, Options: &protocols.ExecutorOptions{Progress: progressBar}},
		}, Matchers: []*workflows.Matcher{{Name: stringslice.StringSlice{Value: "apache"}, Subtemplates: []*workflows.WorkflowTemplate{{Executers: []*workflows.ProtocolExecuterPair{{
			Executer: &mockExecuter{result: true, executeHook: func(input *contextargs.MetaInput) {
				secondInput = input.Input
			}}, Options: &protocols.ExecutorOptions{Progress: progressBar}},
		}}}}}},
	}}

	engine := &Engine{}
	input := contextargs.NewWithInput(context.Background(), "https://test.com")
	ctx := scan.NewScanContext(context.Background(), input)
	matched := engine.executeWorkflow(ctx, workflow)
	require.False(t, matched, "could not get correct match value")

	require.Equal(t, "https://test.com", firstInput, "could not get correct first input")
	require.Equal(t, "", secondInput, "could not get correct second input")
}

func TestWorkflowsSubtemplatesPropagateParentContextToChildTemplateCtx(t *testing.T) {
	progressBar, _ := progress.NewStatsTicker(0, false, false, false, 0)

	childOptions := &protocols.ExecutorOptions{TemplateID: "child-template", Progress: progressBar}
	var childWhoami interface{}

	workflow := &workflows.Workflow{
		Options: &protocols.ExecutorOptions{Options: &types.Options{TemplateThreads: 10}},
		Workflows: []*workflows.WorkflowTemplate{{
			Executers: []*workflows.ProtocolExecuterPair{{
				Executer: &mockExecuter{result: true, outputs: []*output.InternalWrappedEvent{{
					OperatorsResult: &operators.Result{Extracts: map[string][]string{"whoami": {"foo"}}},
					Results:         []*output.ResultEvent{{}},
				}}},
				Options: &protocols.ExecutorOptions{TemplateID: "parent-template", Progress: progressBar},
			}},
			Subtemplates: []*workflows.WorkflowTemplate{{
				Executers: []*workflows.ProtocolExecuterPair{{
					Executer: &mockExecuter{result: true, executeScanHook: func(ctx *scan.ScanContext) {
						childWhoami, _ = childOptions.GetTemplateCtx(ctx.Input.MetaInput).Get("whoami")
					}},
					Options: childOptions,
				}},
			}},
		}},
	}

	engine := &Engine{}
	input := contextargs.NewWithInput(context.Background(), "https://test.com")
	ctx := scan.NewScanContext(context.Background(), input)
	matched := engine.executeWorkflow(ctx, workflow)
	require.True(t, matched, "could not get correct match value")

	require.Equal(t, "foo", childWhoami, "could not inherit workflow context into child template context")
}

func TestWorkflowsSubtemplatesDoNotShareSiblingContext(t *testing.T) {
	progressBar, _ := progress.NewStatsTicker(0, false, false, false, 0)

	firstSiblingReady := make(chan struct{})
	var secondSiblingHasSiblingValue bool

	workflow := &workflows.Workflow{
		Options: &protocols.ExecutorOptions{Options: &types.Options{TemplateThreads: 10}},
		Workflows: []*workflows.WorkflowTemplate{{
			Executers: []*workflows.ProtocolExecuterPair{{
				Executer: &mockExecuter{result: true, outputs: []*output.InternalWrappedEvent{{
					OperatorsResult: &operators.Result{},
					Results:         []*output.ResultEvent{{}},
				}}},
				Options: &protocols.ExecutorOptions{TemplateID: "parent-template", Progress: progressBar},
			}},
			Subtemplates: []*workflows.WorkflowTemplate{
				{
					Executers: []*workflows.ProtocolExecuterPair{{
						Executer: &mockExecuter{result: true, executeScanHook: func(ctx *scan.ScanContext) {
							ctx.Input.Set("sibling-only", "from-first-sibling")
							close(firstSiblingReady)
						}},
						Options: &protocols.ExecutorOptions{TemplateID: "first-child-template", Progress: progressBar},
					}},
				},
				{
					Executers: []*workflows.ProtocolExecuterPair{{
						Executer: &mockExecuter{result: true, executeScanHook: func(ctx *scan.ScanContext) {
							<-firstSiblingReady
							_, secondSiblingHasSiblingValue = ctx.Input.Get("sibling-only")
						}},
						Options: &protocols.ExecutorOptions{TemplateID: "second-child-template", Progress: progressBar},
					}},
				},
			},
		}},
	}

	engine := &Engine{}
	input := contextargs.NewWithInput(context.Background(), "https://test.com")
	ctx := scan.NewScanContext(context.Background(), input)
	matched := engine.executeWorkflow(ctx, workflow)
	require.True(t, matched, "could not get correct match value")

	require.False(t, secondSiblingHasSiblingValue, "sibling subtemplate inherited workflow context from another sibling")
}

func TestWorkflowsSameStepExecutersRefreshTemplateContext(t *testing.T) {
	progressBar, _ := progress.NewStatsTicker(0, false, false, false, 0)

	secondOptions := &protocols.ExecutorOptions{TemplateID: "second-template", Progress: progressBar}
	var secondWhoami interface{}

	workflow := &workflows.Workflow{
		Options: &protocols.ExecutorOptions{Options: &types.Options{TemplateThreads: 10}},
		Workflows: []*workflows.WorkflowTemplate{{
			Executers: []*workflows.ProtocolExecuterPair{
				{
					Executer: &mockExecuter{result: true, outputs: []*output.InternalWrappedEvent{{
						OperatorsResult: &operators.Result{Extracts: map[string][]string{"whoami": {"foo"}}},
						Results:         []*output.ResultEvent{{}},
					}}},
					Options: &protocols.ExecutorOptions{TemplateID: "first-template", Progress: progressBar},
				},
				{
					Executer: &mockExecuter{result: true, executeScanHook: func(ctx *scan.ScanContext) {
						secondWhoami, _ = secondOptions.GetTemplateCtx(ctx.Input.MetaInput).Get("whoami")
					}},
					Options: secondOptions,
				},
			},
			Subtemplates: []*workflows.WorkflowTemplate{{
				Executers: []*workflows.ProtocolExecuterPair{{
					Executer: &mockExecuter{result: true},
					Options:  &protocols.ExecutorOptions{TemplateID: "child-template", Progress: progressBar},
				}},
			}},
		}},
	}

	engine := &Engine{}
	input := contextargs.NewWithInput(context.Background(), "https://test.com")
	ctx := scan.NewScanContext(context.Background(), input)
	matched := engine.executeWorkflow(ctx, workflow)
	require.True(t, matched, "could not get correct match value")

	require.Equal(t, "foo", secondWhoami, "could not refresh workflow context into later executers in the same step")
}

func TestWorkflowNestedSubtemplatesDoNotDeadlockAtConcurrencyLimit(t *testing.T) {
	// Repro for #8074: with TemplateThreads equal to the number of matching
	// nested parents, each parent used to hold a waitgroup slot while calling
	// AddWithContext for its children, so every slot was occupied by a parent
	// waiting for another slot and the workflow never finished.
	progressBar, _ := progress.NewStatsTicker(0, false, false, false, 0)
	matchOutputs := []*output.InternalWrappedEvent{{
		OperatorsResult: &operators.Result{},
		Results:         []*output.ResultEvent{{}},
	}}

	const parents = 3
	var entered atomic.Int32
	allHolding := make(chan struct{})
	releaseParents := make(chan struct{})
	leafRuns := &atomic.Int32{}

	leaf := &mockExecuter{result: true, executeScanHook: func(ctx *scan.ScanContext) {
		leafRuns.Add(1)
	}}
	parentExec := &mockExecuter{
		result:  true,
		outputs: matchOutputs,
		executeScanHook: func(ctx *scan.ScanContext) {
			if entered.Add(1) == parents {
				close(allHolding)
			}
			// Stay inside ExecuteWithResults so the parent still owns its
			// waitgroup slot while every peer also holds one.
			<-releaseParents
		},
	}
	mkParent := func() *workflows.WorkflowTemplate {
		return &workflows.WorkflowTemplate{
			Executers: []*workflows.ProtocolExecuterPair{{
				Executer: parentExec,
				Options:  &protocols.ExecutorOptions{Progress: progressBar},
			}},
			Subtemplates: []*workflows.WorkflowTemplate{{
				Executers: []*workflows.ProtocolExecuterPair{{
					Executer: leaf,
					Options:  &protocols.ExecutorOptions{Progress: progressBar},
				}},
			}},
		}
	}

	workflow := &workflows.Workflow{
		Options: &protocols.ExecutorOptions{Options: &types.Options{TemplateThreads: parents}},
		Workflows: []*workflows.WorkflowTemplate{{
			Executers: []*workflows.ProtocolExecuterPair{{
				Executer: &mockExecuter{result: true, outputs: matchOutputs},
				Options:  &protocols.ExecutorOptions{Progress: progressBar},
			}},
			Subtemplates: []*workflows.WorkflowTemplate{mkParent(), mkParent(), mkParent()},
		}},
	}

	engine := &Engine{}
	input := contextargs.NewWithInput(context.Background(), "https://test.com")
	ctx := scan.NewScanContext(context.Background(), input)

	done := make(chan bool, 1)
	go func() {
		done <- engine.executeWorkflow(ctx, workflow)
	}()

	select {
	case <-allHolding:
	case <-time.After(2 * time.Second):
		t.Fatal("nested parents did not all acquire TemplateThreads slots")
	}
	close(releaseParents)

	select {
	case matched := <-done:
		require.True(t, matched, "nested workflow should report a match")
		require.EqualValues(t, parents, leafRuns.Load(), "each nested parent should run its leaf")
	case <-time.After(3 * time.Second):
		t.Fatal("nested workflow deadlocked at TemplateThreads == matching nested parents")
	}
}

func TestWorkflowSubtemplatesUnblockCancelledAcquire(t *testing.T) {
	progressBar, _ := progress.NewStatsTicker(0, false, false, false, 0)
	var started atomic.Int32
	block := &mockExecuter{result: true, executeScanHook: func(ctx *scan.ScanContext) {
		started.Add(1)
		<-ctx.Context().Done()
	}}
	var waitingStarted atomic.Bool
	waiting := &mockExecuter{result: true, executeScanHook: func(ctx *scan.ScanContext) {
		waitingStarted.Store(true)
		<-ctx.Context().Done()
	}}

	// Two slots: the two blockers occupy them so the third AddWithContext waits.
	workflow := &workflows.Workflow{Options: &protocols.ExecutorOptions{Options: &types.Options{TemplateThreads: 2}}, Workflows: []*workflows.WorkflowTemplate{
		{Executers: []*workflows.ProtocolExecuterPair{{
			Executer: &mockExecuter{result: true, outputs: []*output.InternalWrappedEvent{
				{OperatorsResult: &operators.Result{}, Results: []*output.ResultEvent{{}}},
			}}, Options: &protocols.ExecutorOptions{Progress: progressBar}},
		}, Subtemplates: []*workflows.WorkflowTemplate{
			{Executers: []*workflows.ProtocolExecuterPair{{Executer: block, Options: &protocols.ExecutorOptions{Progress: progressBar}}}},
			{Executers: []*workflows.ProtocolExecuterPair{{Executer: block, Options: &protocols.ExecutorOptions{Progress: progressBar}}}},
			{Executers: []*workflows.ProtocolExecuterPair{{Executer: waiting, Options: &protocols.ExecutorOptions{Progress: progressBar}}}},
		}},
	}}

	engine := &Engine{}
	parent, cancel := context.WithCancel(context.Background())
	input := contextargs.NewWithInput(parent, "https://test.com")
	ctx := scan.NewScanContext(parent, input)

	done := make(chan struct{})
	go func() {
		defer close(done)
		engine.executeWorkflow(ctx, workflow)
	}()

	deadline := time.After(2 * time.Second)
	for started.Load() < 2 {
		select {
		case <-deadline:
			t.Fatal("blocking subtemplates did not occupy both slots")
		case <-time.After(10 * time.Millisecond):
		}
	}
	cancel()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("workflow stayed blocked after cancel")
	}
	require.False(t, waitingStarted.Load(), "third subtemplate must not start while slots are held")
}

// errHeaderTimeout is the error of a request to a host that accepts
// connections and never answers.
var errHeaderTimeout = errors.New("net/http: timeout awaiting response headers")

// TestWorkflowStepsKeepHostErrors runs steps whose requests time out, as they
// do against a host that accepts connections and never answers. Each request
// records its failure, and the step itself returns nil, as a template step can
// when its requests fail. The step after the last allowed failure must find the
// host unresponsive (#8177).
//
//nolint:exhaustruct,exhaustruct_v5 // fixtures keep zero-value defaults
func TestWorkflowStepsKeepHostErrors(t *testing.T) {
	t.Parallel()

	const maxHostError = 3

	cache := hosterrorscache.New(maxHostError, hosterrorscache.DefaultMaxHostsCount, nil)
	t.Cleanup(cache.Close)

	progressBar, _ := progress.NewStatsTicker(0, false, false, false, 0)
	stepOptions := &protocols.ExecutorOptions{Progress: progressBar}

	steps := make([]*workflows.WorkflowTemplate, 0, maxHostError+1)
	for range maxHostError {
		steps = append(steps, &workflows.WorkflowTemplate{Executers: []*workflows.ProtocolExecuterPair{{
			Executer: &mockExecuter{executeScanHook: func(ctx *scan.ScanContext) {
				cache.MarkFailedOrRemove("http", ctx.Input, errHeaderTimeout)
			}},
			Options: stepOptions,
		}}})
	}

	var unresponsive bool

	steps = append(steps, &workflows.WorkflowTemplate{Executers: []*workflows.ProtocolExecuterPair{{
		Executer: &mockExecuter{executeScanHook: func(ctx *scan.ScanContext) {
			unresponsive = cache.Check("http", ctx.Input)
		}},
		Options: stepOptions,
	}}})

	workflow := &workflows.Workflow{
		Options:   &protocols.ExecutorOptions{Options: &types.Options{TemplateThreads: 1}, HostErrorsCache: cache},
		Workflows: steps,
	}
	input := contextargs.NewWithInput(t.Context(), "http://127.0.0.1:47321")
	(&Engine{}).executeWorkflow(scan.NewScanContext(t.Context(), input), workflow)

	require.True(t, unresponsive, "the host errors recorded by earlier steps must not be reset")
}

type mockExecuter struct {
	result          bool
	err             error
	executeHook     func(input *contextargs.MetaInput)
	executeScanHook func(ctx *scan.ScanContext)
	outputs         []*output.InternalWrappedEvent
}

// Compile compiles the execution generators preparing any requests possible.
func (m *mockExecuter) Compile() error {
	return nil
}

// Requests returns the total number of requests the rule will perform
func (m *mockExecuter) Requests() int {
	return 1
}

// Execute executes the protocol group and  returns true or false if results were found.
func (m *mockExecuter) Execute(ctx *scan.ScanContext) (bool, error) {
	if m.executeHook != nil {
		m.executeHook(ctx.Input.MetaInput)
	}
	if m.executeScanHook != nil {
		m.executeScanHook(ctx)
	}
	return m.result, m.err
}

// ExecuteWithResults executes the protocol requests and returns results instead of writing them.
func (m *mockExecuter) ExecuteWithResults(ctx *scan.ScanContext) ([]*output.ResultEvent, error) {
	if m.executeHook != nil {
		m.executeHook(ctx.Input.MetaInput)
	}
	if m.executeScanHook != nil {
		m.executeScanHook(ctx)
	}
	for _, output := range m.outputs {
		ctx.LogEvent(output)
	}
	return ctx.GenerateResult(), m.err
}

// A workflow step whose template runs its requests in parallel logs each result
// on the step's context from a different goroutine, so the step's OnResult
// callback runs on all of them at once. That callback writes the step's
// firstMatched flag and the extracts on the shared input, which is only safe
// while the context calls its hooks one at a time.
func TestWorkflowStepCallbacksAreSerialized(t *testing.T) {
	progressBar, _ := progress.NewStatsTicker(0, false, false, false, 0)

	stepExecuter := &mockExecuter{result: true}
	stepExecuter.executeScanHook = func(ctx *scan.ScanContext) {
		var wg sync.WaitGroup
		for i := 0; i < 20; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				ctx.LogEvent(&output.InternalWrappedEvent{
					OperatorsResult: &operators.Result{
						Matches:  map[string][]string{"tomcat": {}},
						Extracts: map[string][]string{"whoami": {strconv.Itoa(i)}},
					},
					Results: []*output.ResultEvent{{}},
				})
			}(i)
		}
		wg.Wait()
	}

	workflow := &workflows.Workflow{
		Options: &protocols.ExecutorOptions{Options: &types.Options{TemplateThreads: 10}},
		Workflows: []*workflows.WorkflowTemplate{{
			Executers: []*workflows.ProtocolExecuterPair{{
				Executer: stepExecuter,
				Options:  &protocols.ExecutorOptions{TemplateID: "step-template", Progress: progressBar},
			}},
			Subtemplates: []*workflows.WorkflowTemplate{{
				Executers: []*workflows.ProtocolExecuterPair{{
					Executer: &mockExecuter{result: true},
					Options:  &protocols.ExecutorOptions{TemplateID: "sub-template", Progress: progressBar},
				}},
			}},
		}},
	}

	engine := &Engine{}
	input := contextargs.NewWithInput(context.Background(), "https://test.com")
	ctx := scan.NewScanContext(context.Background(), input)
	require.True(t, engine.executeWorkflow(ctx, workflow))
}

func TestWorkflowExecutionSkipsNilStepsMatchersAndSubtemplates(t *testing.T) {
	progressBar, _ := progress.NewStatsTicker(0, false, false, false, 0)

	var validStepRan, validSubRan, matcherSubRan atomic.Bool
	stepExecuter := &mockExecuter{
		result: true,
		executeHook: func(_ *contextargs.MetaInput) {
			validStepRan.Store(true)
		},
		outputs: []*output.InternalWrappedEvent{
			{
				OperatorsResult: &operators.Result{
					Matches: map[string][]string{"hit": {}},
				},
				Results: []*output.ResultEvent{{}},
			},
		},
	}

	subStepExecuter := &mockExecuter{
		result: true,
		executeHook: func(_ *contextargs.MetaInput) {
			validSubRan.Store(true)
		},
	}

	matcherSubExecuter := &mockExecuter{
		result: true,
		executeHook: func(_ *contextargs.MetaInput) {
			matcherSubRan.Store(true)
		},
	}

	validMatcher := &workflows.Matcher{
		Name: stringslice.StringSlice{Value: "hit"},
		Subtemplates: []*workflows.WorkflowTemplate{
			nil,
			{
				Executers: []*workflows.ProtocolExecuterPair{{
					Executer: matcherSubExecuter,
					Options:  &protocols.ExecutorOptions{Progress: progressBar},
				}},
			},
		},
	}
	require.NoError(t, validMatcher.Compile())

	workflow := &workflows.Workflow{
		Options: &protocols.ExecutorOptions{Options: &types.Options{TemplateThreads: 4}},
		Workflows: []*workflows.WorkflowTemplate{
			nil,
			{
				Executers: []*workflows.ProtocolExecuterPair{
					nil,
					{
						Executer: stepExecuter,
						Options:  &protocols.ExecutorOptions{Progress: progressBar},
					},
				},
				Matchers: []*workflows.Matcher{
					nil,
					validMatcher,
				},
			},
			{
				Executers: []*workflows.ProtocolExecuterPair{{
					Executer: &mockExecuter{
						result: true,
						outputs: []*output.InternalWrappedEvent{
							{OperatorsResult: &operators.Result{}, Results: []*output.ResultEvent{{}}},
						},
					},
					Options: &protocols.ExecutorOptions{Progress: progressBar},
				}},
				Subtemplates: []*workflows.WorkflowTemplate{
					nil,
					{
						Executers: []*workflows.ProtocolExecuterPair{{
							Executer: subStepExecuter,
							Options:  &protocols.ExecutorOptions{Progress: progressBar},
						}},
					},
				},
			},
		},
	}

	engine := &Engine{}
	input := contextargs.NewWithInput(context.Background(), "https://test.com")
	ctx := scan.NewScanContext(context.Background(), input)

	require.NotPanics(t, func() {
		matched := engine.executeWorkflow(ctx, workflow)
		require.True(t, matched)
	})
	require.True(t, validStepRan.Load())
	require.True(t, validSubRan.Load())
	require.True(t, matcherSubRan.Load())
}

func TestWorkflowExecutionKeepsConfiguredMatcherModeWhenNoMatchersSurvive(t *testing.T) {
	progressBar, _ := progress.NewStatsTicker(0, false, false, false, 0)

	var directSubRan atomic.Bool
	directSubExecuter := &mockExecuter{
		result: true,
		executeHook: func(_ *contextargs.MetaInput) {
			directSubRan.Store(true)
		},
	}

	var stepExecuterRan atomic.Bool
	stepExecuter := &mockExecuter{
		result: true,
		executeHook: func(_ *contextargs.MetaInput) {
			stepExecuterRan.Store(true)
		},
		outputs: []*output.InternalWrappedEvent{
			{
				OperatorsResult: &operators.Result{Matches: map[string][]string{"other": {}}},
				Results:         []*output.ResultEvent{{}},
			},
		},
	}

	workflow := &workflows.Workflow{
		Options: &protocols.ExecutorOptions{Options: &types.Options{TemplateThreads: 2}},
		Workflows: []*workflows.WorkflowTemplate{{
			ConfiguredMatchers: true,
			Executers: []*workflows.ProtocolExecuterPair{{
				Executer: stepExecuter,
				Options:  &protocols.ExecutorOptions{Progress: progressBar},
			}},
			Subtemplates: []*workflows.WorkflowTemplate{{
				Executers: []*workflows.ProtocolExecuterPair{{
					Executer: directSubExecuter,
					Options:  &protocols.ExecutorOptions{Progress: progressBar},
				}},
			}},
		}},
	}

	engine := &Engine{}
	input := contextargs.NewWithInput(context.Background(), "https://test.com")
	ctx := scan.NewScanContext(context.Background(), input)

	require.False(t, engine.executeWorkflow(ctx, workflow))
	require.False(t, stepExecuterRan.Load())
	require.False(t, directSubRan.Load())
}

// TestExecuteWorkflowReportsAnUnpersistedResult guards the workflow path: a step
// whose result never reached a sink was logged and dropped, so the target was
// marked done and a resumed scan skipped the finding.
func TestExecuteWorkflowReportsAnUnpersistedResult(t *testing.T) {
	progressBar, _ := progress.NewStatsTicker(0, false, false, false, 0)
	writeErr := &output.ResultNotPersistedError{Err: errors.New("no space left on device")}

	workflow := &workflows.Workflow{Options: &protocols.ExecutorOptions{Options: &types.Options{TemplateThreads: 10}}, Workflows: []*workflows.WorkflowTemplate{
		{Executers: []*workflows.ProtocolExecuterPair{{
			Executer: &mockExecuter{result: true, err: writeErr}, Options: &protocols.ExecutorOptions{Progress: progressBar}},
		}},
	}}

	engine := &Engine{}
	input := contextargs.NewWithInput(context.Background(), "https://test.com")
	ctx := scan.NewScanContext(context.Background(), input)

	matched, err := engine.executeWorkflowWithError(ctx, workflow)
	require.True(t, matched, "the step matched")
	require.True(t, output.IsResultNotPersisted(err), "the step's lost result was not reported")
}

// TestExecuteWorkflowReportsAnUnpersistedChildResult guards the child path: a
// subtemplate whose result never reached a sink only logged the failure, so the
// workflow completed and a resumed scan skipped the target whose finding was
// never written.
func TestExecuteWorkflowReportsAnUnpersistedChildResult(t *testing.T) {
	progressBar, _ := progress.NewStatsTicker(0, false, false, false, 0)
	writeErr := &output.ResultNotPersistedError{Err: errors.New("no space left on device")}

	var childRan atomic.Bool
	childExecuter := &mockExecuter{result: true, err: writeErr, executeHook: func(_ *contextargs.MetaInput) {
		childRan.Store(true)
	}}

	workflow := &workflows.Workflow{Options: &protocols.ExecutorOptions{Options: &types.Options{TemplateThreads: 10}}, Workflows: []*workflows.WorkflowTemplate{
		{
			Executers: []*workflows.ProtocolExecuterPair{{
				Executer: &mockExecuter{result: true, outputs: []*output.InternalWrappedEvent{{
					OperatorsResult: &operators.Result{Matches: map[string][]string{"other": {}}},
					Results:         []*output.ResultEvent{{}},
				}}}, Options: &protocols.ExecutorOptions{Progress: progressBar}},
			},
			Subtemplates: []*workflows.WorkflowTemplate{{
				Executers: []*workflows.ProtocolExecuterPair{{
					Executer: childExecuter, Options: &protocols.ExecutorOptions{Progress: progressBar}},
				},
			}},
		},
	}}

	engine := &Engine{}
	input := contextargs.NewWithInput(context.Background(), "https://test.com")
	ctx := scan.NewScanContext(context.Background(), input)

	matched, err := engine.executeWorkflowWithError(ctx, workflow)
	require.True(t, childRan.Load(), "the child step still runs")
	require.True(t, matched, "the step that matched is still reported as a match")
	require.True(t, output.IsResultNotPersisted(err), "the child's lost result was not reported")
}

// A matcher-mode step can load several templates through its tags, and each is
// an executer of the step. A refused result from one of them must still reach
// the scan, like one from a step with a single executer.
func TestExecuteWorkflowMatcherStepReportsAnUnpersistedResult(t *testing.T) {
	progressBar, _ := progress.NewStatsTicker(0, false, false, false, 0)
	writeErr := &output.ResultNotPersistedError{Err: errors.New("no space left on device")}

	workflow := &workflows.Workflow{Options: &protocols.ExecutorOptions{Options: &types.Options{TemplateThreads: 10}}, Workflows: []*workflows.WorkflowTemplate{
		{
			ConfiguredMatchers: true,
			Matchers:           []*workflows.Matcher{{Name: stringslice.StringSlice{Value: "x"}}},
			Executers: []*workflows.ProtocolExecuterPair{
				{Executer: &mockExecuter{result: true, err: writeErr}, Options: &protocols.ExecutorOptions{Progress: progressBar}},
				{Executer: &mockExecuter{result: true}, Options: &protocols.ExecutorOptions{Progress: progressBar}},
			},
		},
	}}

	engine := &Engine{}
	input := contextargs.NewWithInput(context.Background(), "https://test.com")
	ctx := scan.NewScanContext(context.Background(), input)

	_, err := engine.executeWorkflowWithError(ctx, workflow)
	require.True(t, output.IsResultNotPersisted(err), "the matcher step's lost result was not reported")
}
