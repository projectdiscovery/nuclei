package core

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	httpprotocol "github.com/projectdiscovery/nuclei/v3/pkg/protocols/http"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	tmpltypes "github.com/projectdiscovery/nuclei/v3/pkg/templates/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

// countingExecuter answers every attempt at once and records how many ran.
type countingExecuter struct {
	failures int32
	attempts atomic.Int32
}

func (c *countingExecuter) Compile() error { return nil }
func (c *countingExecuter) Requests() int  { return 1 }

func (c *countingExecuter) Execute(*scan.ScanContext) (bool, error) {
	if c.attempts.Add(1) <= c.failures {
		return false, errors.New("timeout")
	}
	return true, nil
}

func (c *countingExecuter) ExecuteWithResults(ctx *scan.ScanContext) ([]*output.ResultEvent, error) {
	ok, err := c.Execute(ctx)
	if err != nil || !ok {
		return nil, err
	}
	return []*output.ResultEvent{{}}, nil
}

func originScopedEngine(t *testing.T, executer protocols.Executer, bulkSize int) (*Engine, *templates.Template) {
	t.Helper()

	options := &types.Options{
		BulkSize:                bulkSize,
		TemplateThreads:         bulkSize,
		HeadlessBulkSize:        bulkSize,
		HeadlessTemplateThreads: bulkSize,
		Logger:                  gologger.DefaultLogger,
	}
	engine := New(options)
	engine.SetExecuterOptions(&protocols.ExecutorOptions{
		Logger:       engine.Logger,
		ResumeCfg:    types.NewResumeCfg(),
		ProtocolType: tmpltypes.HTTPProtocol,
	})

	template := &templates.Template{ID: "origin-scoped", Path: "origin-scoped.yaml", Executer: executer}
	template.RequestsHTTP = []*httpprotocol.Request{{Path: []string{"{{RootURL}}/health"}}}
	if !template.IsOriginScoped() {
		t.Fatal("the template is not origin scoped")
	}

	return engine, template
}

// A cancelled scan releases the workers that are waiting for an origin another
// worker is running, and none of them takes the origin over and runs the
// template on the cancelled context.
func TestCancelledScanReleasesOriginScopedWaiters(t *testing.T) {
	var calls atomic.Int32
	executer := &gatedExecuter{started: make(chan struct{}), release: make(chan struct{}), calls: &calls}
	engine, template := originScopedEngine(t, executer, 2)

	// two targets of one origin: the first runs, the second waits for it
	targets := &fakeTargetProvider{values: []*contextargs.MetaInput{
		{Input: "https://example.com/a"},
		{Input: "https://example.com/b"},
	}}

	ctx, cancel := context.WithCancel(context.Background())
	var matched atomic.Bool
	done := make(chan struct{})
	go func() {
		defer close(done)
		engine.executeTemplateWithTargets(ctx, NewWorkPool(engine.GetWorkPoolConfig()), template, targets, &matched)
	}()

	<-executer.started
	// let the worker of the second target reach the claim before the scan stops
	time.Sleep(200 * time.Millisecond)
	cancel()
	close(executer.release)

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the cancelled scan did not return: a waiter on the origin is still blocked")
	}

	if got := calls.Load(); got != 1 {
		t.Fatalf("%d attempts ran, want 1: a waiter took the origin over and ran the template on the cancelled context", got)
	}
}

// A claim that the cancellation stops before anything ran has to be released as
// unsuccessful: settling the origin would make a later scan of the same origin,
// on an engine that outlives this one, skip a template that never ran.
func TestCancelledClaimDoesNotSettleTheOrigin(t *testing.T) {
	executer := &countingExecuter{}
	engine, template := originScopedEngine(t, executer, 1)
	input := &contextargs.MetaInput{Input: "https://example.com/a"}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	// the claim is free, so it is granted, and the guard in executeTemplateOnInput
	// is what stops the run
	if _, err := engine.executeTemplateOnInput(ctx, template, input, nil); err != nil {
		t.Fatalf("unexpected error: %s", err)
	}
	if got := executer.attempts.Load(); got != 0 {
		t.Fatalf("%d attempts ran on a cancelled scan, want 0", got)
	}

	settled := false
	engine.originScoped.Range(func(_, value any) bool {
		settled = value == settledOrigin
		return false
	})
	if settled {
		t.Fatal("a cancelled, unexecuted claim settled the origin")
	}

	// the same engine, a live run of the same origin: the template has to run
	if _, err := engine.executeTemplateOnInput(context.Background(), template, input, nil); err != nil {
		t.Fatalf("unexpected error on the live run: %s", err)
	}
	if got := executer.attempts.Load(); got != 1 {
		t.Fatalf("%d attempts ran on the live run, want 1: the cancelled claim settled the origin", got)
	}
}

// cancellingExecuter stops the scan while its request is in flight and, as the
// generic executer does with a request error, returns no error.
type cancellingExecuter struct {
	cancel   context.CancelFunc
	attempts atomic.Int32
}

func (c *cancellingExecuter) Compile() error { return nil }
func (c *cancellingExecuter) Requests() int  { return 1 }

func (c *cancellingExecuter) Execute(*scan.ScanContext) (bool, error) {
	if c.attempts.Add(1) == 1 {
		c.cancel()
	}
	return false, nil
}

func (c *cancellingExecuter) ExecuteWithResults(ctx *scan.ScanContext) ([]*output.ResultEvent, error) {
	_, err := c.Execute(ctx)
	return nil, err
}

// A run the cancellation cut short evaluated no response, so it must not settle
// the origin for an engine that outlives the scan.
func TestCancelledRunDoesNotSettleTheOrigin(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	executer := &cancellingExecuter{cancel: cancel}
	engine, template := originScopedEngine(t, executer, 1)
	input := &contextargs.MetaInput{Input: "https://example.com/a"}

	if _, err := engine.executeTemplateOnInput(ctx, template, input, nil); err != nil {
		t.Fatalf("unexpected error: %s", err)
	}
	if _, err := engine.executeTemplateOnInput(context.Background(), template, input, nil); err != nil {
		t.Fatalf("unexpected error on the live run: %s", err)
	}
	if got := executer.attempts.Load(); got != 2 {
		t.Fatalf("%d attempts ran, want 2: the cancelled run settled the origin", got)
	}
}
