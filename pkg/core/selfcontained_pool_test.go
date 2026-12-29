package core

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/headless"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	tmpltypes "github.com/projectdiscovery/nuclei/v3/pkg/templates/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

// overlapExecuter records how many executions ran at the same time.
type overlapExecuter struct {
	inFlight atomic.Int32
	max      atomic.Int32
	hold     time.Duration
	entered  chan<- struct{}
	release  <-chan struct{}
}

func (o *overlapExecuter) Compile() error { return nil }
func (o *overlapExecuter) Requests() int  { return 1 }

func (o *overlapExecuter) Execute(ctx *scan.ScanContext) (bool, error) {
	current := o.inFlight.Add(1)
	defer o.inFlight.Add(-1)
	for {
		max := o.max.Load()
		if current <= max || o.max.CompareAndSwap(max, current) {
			break
		}
	}
	if o.entered == nil {
		time.Sleep(o.hold)
		return true, nil
	}
	select {
	case o.entered <- struct{}{}:
	case <-ctx.Context().Done():
		return false, ctx.Context().Err()
	}
	select {
	case <-o.release:
		return true, nil
	case <-ctx.Context().Done():
		return false, ctx.Context().Err()
	}
}

func (o *overlapExecuter) ExecuteWithResults(ctx *scan.ScanContext) ([]*output.ResultEvent, error) {
	_, err := o.Execute(ctx)
	return nil, err
}

// A self-contained template and a template that runs on targets share the
// template concurrency of the scan: -c 1 means one template at a time, whichever
// kind it is.
func TestSelfContainedAndTargetTemplatesShareTheTemplatePool(t *testing.T) {
	options := &types.Options{
		BulkSize:                1,
		TemplateThreads:         1,
		HeadlessBulkSize:        1,
		HeadlessTemplateThreads: 1,
		Logger:                  gologger.DefaultLogger,
	}
	engine := New(options)
	engine.SetExecuterOptions(&protocols.ExecutorOptions{
		Logger:    engine.Logger,
		ResumeCfg: types.NewResumeCfg(),
	})

	executer := &overlapExecuter{hold: 150 * time.Millisecond}
	selfContained := &templates.Template{ID: "self-contained", Path: "self-contained.yaml", SelfContained: true, Executer: executer}
	targetBound := &templates.Template{ID: "target-bound", Path: "target-bound.yaml", Executer: executer}

	targets := &fakeTargetProvider{values: []*contextargs.MetaInput{{Input: "https://example.com"}}}

	ctx := context.Background()
	var results atomic.Bool
	var selfContainedWg sync.WaitGroup

	// ExecuteScanWithOpts starts the self-contained templates and then runs the
	// strategy for the target-bound ones, so the two overlap.
	// one scan, one pool: the self-contained templates and the ones on targets
	// take slots of the same budget
	pool := engine.GetWorkPool()
	engine.executeAllSelfContained(ctx, pool, []*templates.Template{selfContained}, &results, &selfContainedWg)
	engine.executeTemplateSpray(ctx, pool, []*templates.Template{targetBound}, targets)
	selfContainedWg.Wait()

	if got := executer.max.Load(); got > 1 {
		t.Fatalf("%d templates ran at once with -c 1: a self-contained template takes a slot of its own pool", got)
	}
}

// The headless pool is the other half of the same budget: -headc has to bound a
// self-contained headless template and a headless template on targets together,
// not once per dispatch path.
func TestSelfContainedAndTargetHeadlessTemplatesShareTheHeadlessPool(t *testing.T) {
	options := &types.Options{
		BulkSize:                1,
		TemplateThreads:         1,
		HeadlessBulkSize:        1,
		HeadlessTemplateThreads: 1,
		Logger:                  gologger.DefaultLogger,
	}
	engine := New(options)
	engine.SetExecuterOptions(&protocols.ExecutorOptions{
		Logger:    engine.Logger,
		ResumeCfg: types.NewResumeCfg(),
	})

	executer := &overlapExecuter{hold: 150 * time.Millisecond}
	selfContained := &templates.Template{ID: "self-contained-headless", Path: "self-contained-headless.yaml", SelfContained: true,
		RequestsHeadless: []*headless.Request{{}}, Executer: executer}
	targetBound := &templates.Template{ID: "target-headless", Path: "target-headless.yaml",
		RequestsHeadless: []*headless.Request{{}}, Executer: executer}
	if selfContained.Type() != tmpltypes.HeadlessProtocol || targetBound.Type() != tmpltypes.HeadlessProtocol {
		t.Fatal("the templates are not headless")
	}

	targets := &fakeTargetProvider{values: []*contextargs.MetaInput{{Input: "https://example.com"}}}

	ctx := context.Background()
	var results atomic.Bool
	var selfContainedWg sync.WaitGroup

	// one scan, one pool: the self-contained templates and the ones on targets
	// take slots of the same budget
	pool := engine.GetWorkPool()
	engine.executeAllSelfContained(ctx, pool, []*templates.Template{selfContained}, &results, &selfContainedWg)
	engine.executeTemplateSpray(ctx, pool, []*templates.Template{targetBound}, targets)
	selfContainedWg.Wait()

	if got := executer.max.Load(); got > 1 {
		t.Fatalf("%d headless templates ran at once with -headc 1: the headless pool is not shared", got)
	}
}

// Host spray keeps a pool of its own per target, so -c bounds the templates
// running on one host and two hosts still send their templates at the same
// time. Sharing the engine's pool here would make -c a cap on the whole scan,
// which is not what lib/config.go documents for TemplateConcurrency.
func TestHostSprayKeepsTemplateConcurrencyPerHost(t *testing.T) {
	options := &types.Options{
		BulkSize:                1,
		TemplateThreads:         1,
		HeadlessBulkSize:        1,
		HeadlessTemplateThreads: 1,
		Logger:                  gologger.DefaultLogger,
	}
	engine := New(options)
	engine.SetExecuterOptions(&protocols.ExecutorOptions{
		Logger:    engine.Logger,
		ResumeCfg: types.NewResumeCfg(),
	})

	entered := make(chan struct{}, 2)
	release := make(chan struct{})
	executer := &overlapExecuter{entered: entered, release: release}
	template := &templates.Template{ID: "host-spray", Path: "host-spray.yaml", Executer: executer}

	targets := []*contextargs.MetaInput{
		{Input: "https://one.example.com"},
		{Input: "https://two.example.com"},
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var results atomic.Bool
	var wg sync.WaitGroup
	for _, target := range targets {
		wg.Add(1)
		go func(target *contextargs.MetaInput) {
			defer wg.Done()
			engine.executeTemplatesOnTarget(ctx, []*templates.Template{template}, target, &results, nil)
		}(target)
	}
	arrivals := 0
	for arrivals < len(targets) {
		select {
		case <-entered:
			arrivals++
		case <-ctx.Done():
			close(release)
			wg.Wait()
			t.Fatalf("only %d of %d hosts entered before either was released", arrivals, len(targets))
		}
	}
	close(release)
	wg.Wait()

	if got := executer.max.Load(); got < int32(len(targets)) {
		t.Fatalf("%d templates ran at once on %d hosts with -c 1: host spray took the engine's scan-wide pool instead of one per target", got, len(targets))
	}
}

// The pool belongs to the scan, not to the engine: -c is a scan setting, and
// the DAST server runs several scans on one engine at once. With a pool per
// engine, -c 1 made those scans take turns on one template slot.
func TestConcurrentScansOnOneEngineDoNotShareTheTemplatePool(t *testing.T) {
	options := &types.Options{
		BulkSize:                1,
		TemplateThreads:         1,
		HeadlessBulkSize:        1,
		HeadlessTemplateThreads: 1,
		Logger:                  gologger.DefaultLogger,
	}
	engine := New(options)
	engine.SetExecuterOptions(&protocols.ExecutorOptions{
		Logger:    engine.Logger,
		ResumeCfg: types.NewResumeCfg(),
	})

	entered := make(chan struct{}, 2)
	release := make(chan struct{})
	executer := &overlapExecuter{entered: entered, release: release}
	template := &templates.Template{ID: "scan-template", Path: "scan-template.yaml", SelfContained: true, Executer: executer}

	var scans sync.WaitGroup
	for range 2 {
		scans.Add(1)
		go func() {
			defer scans.Done()
			targets := &fakeTargetProvider{values: []*contextargs.MetaInput{{Input: "https://example.com"}}}
			// noCluster: these templates have no requests to cluster
			engine.ExecuteScanWithOpts(context.Background(), []*templates.Template{template}, targets, true)
		}()
	}

	for range 2 {
		select {
		case <-entered:
		case <-time.After(10 * time.Second):
			t.Fatal("the second scan waited for the first scan's template slot: the pool is the engine's")
		}
	}
	close(release)
	scans.Wait()
}
