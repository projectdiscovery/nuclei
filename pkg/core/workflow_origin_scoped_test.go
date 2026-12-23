package core

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/stringslice"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/progress"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/workflows"
	"github.com/stretchr/testify/require"
)

type countingWorkflowExecuter struct {
	calls   atomic.Int32
	outputs []*output.InternalWrappedEvent
	result  bool
	errFn   func(call int32) error
	onExec  func(ctx *scan.ScanContext)
}

func (c *countingWorkflowExecuter) Compile() error { return nil }
func (c *countingWorkflowExecuter) Requests() int  { return 1 }

func (c *countingWorkflowExecuter) Execute(ctx *scan.ScanContext) (bool, error) {
	n := c.calls.Add(1)
	if c.onExec != nil {
		c.onExec(ctx)
	}
	if c.errFn != nil {
		if err := c.errFn(n); err != nil {
			return false, err
		}
	}
	return c.result, nil
}

func (c *countingWorkflowExecuter) ExecuteWithResults(ctx *scan.ScanContext) ([]*output.ResultEvent, error) {
	n := c.calls.Add(1)
	if c.onExec != nil {
		c.onExec(ctx)
	}
	if c.errFn != nil {
		if err := c.errFn(n); err != nil {
			return nil, err
		}
	}
	for _, out := range c.outputs {
		if ctx.OnResult != nil {
			ctx.OnResult(out)
		}
	}
	return nil, nil
}

func TestWorkflowOriginScopedStepRunsOncePerOrigin(t *testing.T) {
	progressBar, _ := progress.NewStatsTicker(0, false, false, false, 0)
	leaf := &countingWorkflowExecuter{result: true}

	workflow := &workflows.Workflow{
		Options: &protocols.ExecutorOptions{Options: &types.Options{TemplateThreads: 4}},
		Workflows: []*workflows.WorkflowTemplate{
			{
				Template: "leaf.yaml",
				Executers: []*workflows.ProtocolExecuterPair{{
					TemplateID:   "leaf",
					OriginScoped: true,
					Executer:     leaf,
					Options:      &protocols.ExecutorOptions{Progress: progressBar},
				}},
			},
		},
	}

	engine := &Engine{}
	targets := []string{
		"https://example.com/p1",
		"https://example.com/p2",
		"https://example.com/p3",
		"https://other.example.com/p1",
	}
	for _, target := range targets {
		ctx := scan.NewScanContext(context.Background(), contextargs.NewWithInput(context.Background(), target))
		engine.executeWorkflow(ctx, workflow)
	}

	require.Equal(t, int32(2), leaf.calls.Load(), "origin-scoped workflow step should execute once per origin")
}

func TestWorkflowOriginScopedMatcherSubtemplateRunsOncePerOrigin(t *testing.T) {
	progressBar, _ := progress.NewStatsTicker(0, false, false, false, 0)
	parent := &countingWorkflowExecuter{
		result: true,
		outputs: []*output.InternalWrappedEvent{
			{
				OperatorsResult: &operators.Result{
					Matched: true,
					Matches: map[string][]string{"tech": {"matched"}},
				},
			},
		},
	}
	sub := &countingWorkflowExecuter{result: true}

	workflow := &workflows.Workflow{
		Options: &protocols.ExecutorOptions{Options: &types.Options{TemplateThreads: 4}},
		Workflows: []*workflows.WorkflowTemplate{
			{
				Template: "parent.yaml",
				Executers: []*workflows.ProtocolExecuterPair{{
					TemplateID:   "parent",
					OriginScoped: false,
					Executer:     parent,
					Options:      &protocols.ExecutorOptions{Progress: progressBar},
				}},
				Matchers: []*workflows.Matcher{
					{
						Name: stringslice.StringSlice{Value: "tech"},
						Subtemplates: []*workflows.WorkflowTemplate{
							{
								Template: "leaf-sub.yaml",
								Executers: []*workflows.ProtocolExecuterPair{{
									TemplateID:   "leaf-sub",
									OriginScoped: true,
									Executer:     sub,
									Options:      &protocols.ExecutorOptions{Progress: progressBar},
								}},
							},
						},
					},
				},
			},
		},
	}

	engine := &Engine{}
	for _, target := range []string{
		"https://example.com/p1",
		"https://example.com/p2",
		"https://example.com/p3",
	} {
		ctx := scan.NewScanContext(context.Background(), contextargs.NewWithInput(context.Background(), target))
		engine.executeWorkflow(ctx, workflow)
	}

	require.Equal(t, int32(3), parent.calls.Load(), "path-scoped parent step should run for every target")
	require.Equal(t, int32(1), sub.calls.Load(), "origin-scoped subtemplate should execute once per origin")
}

func TestWorkflowOriginScopedRetryAfterError(t *testing.T) {
	progressBar, _ := progress.NewStatsTicker(0, false, false, false, 0)
	leaf := &countingWorkflowExecuter{
		result: true,
		errFn: func(call int32) error {
			if call == 1 {
				return errors.New("transient failure")
			}
			return nil
		},
	}

	workflow := &workflows.Workflow{
		Options: &protocols.ExecutorOptions{Options: &types.Options{TemplateThreads: 4}},
		Workflows: []*workflows.WorkflowTemplate{
			{
				Template: "leaf.yaml",
				Executers: []*workflows.ProtocolExecuterPair{{
					TemplateID:   "leaf",
					OriginScoped: true,
					Executer:     leaf,
					Options:      &protocols.ExecutorOptions{Progress: progressBar},
				}},
			},
		},
	}

	engine := &Engine{}
	for _, target := range []string{
		"https://example.com/p1",
		"https://example.com/p2",
		"https://example.com/p3",
	} {
		ctx := scan.NewScanContext(context.Background(), contextargs.NewWithInput(context.Background(), target))
		engine.executeWorkflow(ctx, workflow)
	}

	require.Equal(t, int32(2), leaf.calls.Load(), "failed origin-scoped step should release its claim for retry, then settle after succeeding")
}

func TestWorkflowOriginScopedParentWithSubtemplateRunsEveryTarget(t *testing.T) {
	progressBar, _ := progress.NewStatsTicker(0, false, false, false, 0)
	parent := &countingWorkflowExecuter{
		result: true,
		outputs: []*output.InternalWrappedEvent{
			{
				OperatorsResult: &operators.Result{Matched: true},
				Results:         []*output.ResultEvent{{}},
			},
		},
	}
	child := &countingWorkflowExecuter{result: true}

	workflow := &workflows.Workflow{
		Options: &protocols.ExecutorOptions{Options: &types.Options{TemplateThreads: 4}},
		Workflows: []*workflows.WorkflowTemplate{
			{
				Template: "origin-parent.yaml",
				Executers: []*workflows.ProtocolExecuterPair{{
					TemplateID:   "origin-parent",
					OriginScoped: true,
					Executer:     parent,
					Options:      &protocols.ExecutorOptions{Progress: progressBar},
				}},
				Subtemplates: []*workflows.WorkflowTemplate{
					{
						Template: "path-child.yaml",
						Executers: []*workflows.ProtocolExecuterPair{{
							TemplateID:   "path-child",
							OriginScoped: false,
							Executer:     child,
							Options:      &protocols.ExecutorOptions{Progress: progressBar},
						}},
					},
				},
			},
		},
	}

	engine := &Engine{}
	for _, target := range []string{
		"https://example.com/p1",
		"https://example.com/p2",
		"https://example.com/p3",
	} {
		ctx := scan.NewScanContext(context.Background(), contextargs.NewWithInput(context.Background(), target))
		engine.executeWorkflow(ctx, workflow)
	}

	require.Equal(t, int32(3), parent.calls.Load(), "origin-scoped parent with subtemplates must run for every target")
	require.Equal(t, int32(3), child.calls.Load(), "path-scoped child must be scheduled for every target")
	// Verify the parent step did not settle the shared origin claim for standalone runs.
	finish, run := engine.claimOriginScopedKey("origin-parent", true, &contextargs.MetaInput{Input: "https://example.com/p1"})
	require.True(t, run, "non-leaf workflow step must not settle the shared origin claim")
	finish(true)
}

func TestWorkflowOriginScopedLeafWithWorkflowArgsRunsEveryTarget(t *testing.T) {
	progressBar, _ := progress.NewStatsTicker(0, false, false, false, 0)
	leaf := &countingWorkflowExecuter{result: true}

	workflow := &workflows.Workflow{
		Options: &protocols.ExecutorOptions{Options: &types.Options{TemplateThreads: 4}},
		Workflows: []*workflows.WorkflowTemplate{
			{
				Template: "leaf.yaml",
				Executers: []*workflows.ProtocolExecuterPair{{
					TemplateID:   "leaf",
					OriginScoped: true,
					Executer:     leaf,
					Options:      &protocols.ExecutorOptions{Progress: progressBar},
				}},
			},
		},
	}

	engine := &Engine{}
	for _, tc := range []struct {
		target string
		token  string
	}{
		{target: "https://example.com/p1", token: "tok-1"},
		{target: "https://example.com/p2", token: "tok-2"},
	} {
		in := contextargs.NewWithInput(context.Background(), tc.target)
		in.Set("token", tc.token)
		ctx := scan.NewScanContext(context.Background(), in)
		engine.executeWorkflow(ctx, workflow)
	}

	require.Equal(t, int32(2), leaf.calls.Load(), "origin-scoped leaf with workflow-provided variables should run for each target")
}

func TestWorkflowOriginScopedLeafAfterLoginCookieStillRuns(t *testing.T) {
	progressBar, _ := progress.NewStatsTicker(0, false, false, false, 0)
	leaf := &countingWorkflowExecuter{result: true}
	privateURL, err := url.Parse("https://example.com/private")
	require.NoError(t, err)

	login := &countingWorkflowExecuter{
		result: true,
		onExec: func(ctx *scan.ScanContext) {
			if jar := ctx.Input.ActiveCookieJar(); jar != nil {
				jar.SetCookies(privateURL, []*http.Cookie{{Name: "session", Value: "secret", Path: "/private"}})
			}
		},
		outputs: []*output.InternalWrappedEvent{
			{
				OperatorsResult: &operators.Result{Matched: true},
				Results:         []*output.ResultEvent{{}},
			},
		},
	}

	workflow := &workflows.Workflow{
		Options: &protocols.ExecutorOptions{Options: &types.Options{TemplateThreads: 4}},
		Workflows: []*workflows.WorkflowTemplate{
			{
				Template: "leaf.yaml",
				Executers: []*workflows.ProtocolExecuterPair{{
					TemplateID:   "leaf",
					OriginScoped: true,
					Executer:     leaf,
					Options:      &protocols.ExecutorOptions{Progress: progressBar},
				}},
			},
			{
				Template: "login.yaml",
				Executers: []*workflows.ProtocolExecuterPair{{
					TemplateID:   "login",
					OriginScoped: false,
					Executer:     login,
					Options:      &protocols.ExecutorOptions{Progress: progressBar},
				}},
				Subtemplates: []*workflows.WorkflowTemplate{
					{
						Template: "leaf.yaml",
						Executers: []*workflows.ProtocolExecuterPair{{
							TemplateID:   "leaf",
							OriginScoped: true,
							Executer:     leaf,
							Options:      &protocols.ExecutorOptions{Progress: progressBar},
						}},
					},
				},
			},
		},
	}

	engine := &Engine{}
	ctx := scan.NewScanContext(context.Background(), contextargs.NewWithInput(context.Background(), "https://example.com/p1"))
	engine.executeWorkflow(ctx, workflow)

	require.Equal(t, int32(1), login.calls.Load(), "login parent should run once")
	require.Equal(t, int32(2), leaf.calls.Load(), "origin-scoped leaf under login step must still run after session cookies are set")
}

func TestWorkflowOriginScopedLeafSettingCookieDoesNotSettleOrigin(t *testing.T) {
	progressBar, _ := progress.NewStatsTicker(0, false, false, false, 0)
	privateURL, err := url.Parse("https://example.com/private")
	require.NoError(t, err)

	leaf := &countingWorkflowExecuter{
		result: true,
		onExec: func(ctx *scan.ScanContext) {
			if jar := ctx.Input.ActiveCookieJar(); jar != nil {
				jar.SetCookies(privateURL, []*http.Cookie{{Name: "session", Value: "secret", Path: "/private"}})
			}
		},
	}

	workflow := &workflows.Workflow{
		Options: &protocols.ExecutorOptions{Options: &types.Options{TemplateThreads: 4}},
		Workflows: []*workflows.WorkflowTemplate{
			{
				Template: "leaf.yaml",
				Executers: []*workflows.ProtocolExecuterPair{{
					TemplateID:   "leaf",
					OriginScoped: true,
					Executer:     leaf,
					Options:      &protocols.ExecutorOptions{Progress: progressBar},
				}},
			},
		},
	}

	engine := &Engine{}
	for _, target := range []string{"https://example.com/p1", "https://example.com/p2"} {
		ctx := scan.NewScanContext(context.Background(), contextargs.NewWithInput(context.Background(), target))
		engine.executeWorkflow(ctx, workflow)
	}

	require.Equal(t, int32(2), leaf.calls.Load(), "origin-scoped leaf that sets a cookie must not settle the origin for subsequent targets")
}

func TestWorkflowOriginScopedIsolatedFromStandaloneClaim(t *testing.T) {
	progressBar, _ := progress.NewStatsTicker(0, false, false, false, 0)
	leaf := &countingWorkflowExecuter{result: true}

	workflow := &workflows.Workflow{
		Options: &protocols.ExecutorOptions{Options: &types.Options{TemplateThreads: 4}},
		Workflows: []*workflows.WorkflowTemplate{
			{
				Template: "leaf.yaml",
				Executers: []*workflows.ProtocolExecuterPair{{
					TemplateID:   "leaf",
					OriginScoped: true,
					Executer:     leaf,
					Options:      &protocols.ExecutorOptions{Progress: progressBar},
				}},
			},
		},
	}

	engine := &Engine{}
	// Simulate a standalone template run settling the same TemplateID on the origin.
	finishStandalone, runStandalone := engine.claimOriginScopedKey("leaf", true, &contextargs.MetaInput{Input: "https://example.com/p1"})
	require.True(t, runStandalone)
	finishStandalone(true)

	// Workflow execution must use its own claim namespace and still run once per origin.
	for _, target := range []string{"https://example.com/p1", "https://example.com/p2"} {
		ctx := scan.NewScanContext(context.Background(), contextargs.NewWithInput(context.Background(), target))
		engine.executeWorkflow(ctx, workflow)
	}

	require.Equal(t, int32(1), leaf.calls.Load(), "workflow leaf should not be skipped by a standalone claim and should still deduplicate across workflow targets")
}

func TestWorkflowOriginScopedLeafWithLoggedScanErrorDoesNotSettleOrigin(t *testing.T) {
	progressBar, _ := progress.NewStatsTicker(0, false, false, false, 0)
	leaf := &countingWorkflowExecuter{
		result: false,
		onExec: func(ctx *scan.ScanContext) {
			ctx.LogError(errors.New("request failed"))
		},
	}

	workflow := &workflows.Workflow{
		Options: &protocols.ExecutorOptions{Options: &types.Options{TemplateThreads: 4}},
		Workflows: []*workflows.WorkflowTemplate{
			{
				Template: "leaf.yaml",
				Executers: []*workflows.ProtocolExecuterPair{{
					TemplateID:   "leaf",
					OriginScoped: true,
					Executer:     leaf,
					Options:      &protocols.ExecutorOptions{Progress: progressBar},
				}},
			},
		},
	}

	engine := &Engine{}
	for _, target := range []string{"https://example.com/p1", "https://example.com/p2"} {
		ctx := scan.NewScanContext(context.Background(), contextargs.NewWithInput(context.Background(), target))
		engine.executeWorkflow(ctx, workflow)
	}

	require.Equal(t, int32(2), leaf.calls.Load(), "origin-scoped leaf that logs a scan error must not settle the origin")
}
