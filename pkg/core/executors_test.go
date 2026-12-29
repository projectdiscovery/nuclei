package core

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/logrusorgru/aurora/v4"
	"github.com/projectdiscovery/gologger"
	inputtypes "github.com/projectdiscovery/nuclei/v3/pkg/input/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	httpprotocol "github.com/projectdiscovery/nuclei/v3/pkg/protocols/http"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	tmpltypes "github.com/projectdiscovery/nuclei/v3/pkg/templates/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

// fakeExecuter is a simple stub for protocols.Executer used to test executeTemplateOnInput
type fakeExecuter struct {
	withResults bool
}

func (f *fakeExecuter) Compile() error                              { return nil }
func (f *fakeExecuter) Requests() int                               { return 1 }
func (f *fakeExecuter) Execute(ctx *scan.ScanContext) (bool, error) { return !f.withResults, nil }
func (f *fakeExecuter) ExecuteWithResults(ctx *scan.ScanContext) ([]*output.ResultEvent, error) {
	if !f.withResults {
		return nil, nil
	}
	return []*output.ResultEvent{{Host: "h"}}, nil
}

// newTestEngine creates a minimal Engine for tests
func newTestEngine() *Engine {
	return New(&types.Options{})
}

func Test_executeTemplateOnInput_CallbackPath(t *testing.T) {
	e := newTestEngine()
	called := 0
	e.Callback = func(*output.ResultEvent) { called++ }

	tpl := &templates.Template{}
	tpl.Executer = &fakeExecuter{withResults: true}

	ok, err := e.executeTemplateOnInput(context.Background(), tpl, &contextargs.MetaInput{Input: "x"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !ok {
		t.Fatalf("expected match true")
	}
	if called == 0 {
		t.Fatalf("expected callback to be called")
	}
}

func Test_executeTemplateOnInput_ExecutePath(t *testing.T) {
	e := newTestEngine()
	tpl := &templates.Template{}
	tpl.Executer = &fakeExecuter{withResults: false}

	ok, err := e.executeTemplateOnInput(context.Background(), tpl, &contextargs.MetaInput{Input: "x"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !ok {
		t.Fatalf("expected match true from Execute path")
	}
}

type fakeExecuterErr struct{}

func (f *fakeExecuterErr) Compile() error                              { return nil }
func (f *fakeExecuterErr) Requests() int                               { return 1 }
func (f *fakeExecuterErr) Execute(ctx *scan.ScanContext) (bool, error) { return false, nil }
func (f *fakeExecuterErr) ExecuteWithResults(ctx *scan.ScanContext) ([]*output.ResultEvent, error) {
	return nil, fmt.Errorf("boom")
}

func Test_executeTemplateOnInput_CallbackErrorPropagates(t *testing.T) {
	e := newTestEngine()
	e.Callback = func(*output.ResultEvent) {}
	tpl := &templates.Template{}
	tpl.Executer = &fakeExecuterErr{}

	ok, err := e.executeTemplateOnInput(context.Background(), tpl, &contextargs.MetaInput{Input: "x"})
	if err == nil {
		t.Fatalf("expected error to propagate")
	}
	if ok {
		t.Fatalf("expected match to be false on error")
	}
}

func TestExecuteTemplateOnInputReportsLifecycle(t *testing.T) {
	e := newTestEngine()
	var events []TemplateExecutionEvent
	e.SetTemplateExecutionCallback(func(event TemplateExecutionEvent) {
		events = append(events, event)
	})

	tpl := &templates.Template{ID: "template-id", Path: "http/example.yaml"}
	tpl.Executer = &fakeExecuter{withResults: false}

	_, err := e.executeTemplateOnInput(context.Background(), tpl, &contextargs.MetaInput{Input: "https://example.com"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	want := []TemplateExecutionEvent{
		{TemplateID: "template-id", TemplatePath: "http/example.yaml", Target: "https://example.com", State: TemplateExecutionStarted},
		{TemplateID: "template-id", TemplatePath: "http/example.yaml", Target: "https://example.com", State: TemplateExecutionFinished},
	}
	if !reflect.DeepEqual(events, want) {
		t.Fatalf("unexpected lifecycle events: got %#v want %#v", events, want)
	}
}

func TestExecuteTemplateOnInputReportsCancellationOnFinish(t *testing.T) {
	e := newTestEngine()
	var finished TemplateExecutionEvent
	e.SetTemplateExecutionCallback(func(event TemplateExecutionEvent) {
		if event.State == TemplateExecutionFinished {
			finished = event
		}
	})
	tpl := &templates.Template{ID: "interrupted"}
	tpl.Executer = &fakeExecuter{withResults: false}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, _ = e.executeTemplateOnInput(ctx, tpl, &contextargs.MetaInput{Input: "target"})
	if finished.ContextErr != context.Canceled {
		t.Fatalf("got finish context error %v, want context canceled", finished.ContextErr)
	}
}

type scriptedExecuter struct {
	calls int
	errs  []error
	miss  bool
}

func (s *scriptedExecuter) Compile() error { return nil }
func (s *scriptedExecuter) Requests() int  { return 1 }
func (s *scriptedExecuter) Execute(ctx *scan.ScanContext) (bool, error) {
	s.calls++
	if len(s.errs) == 0 {
		return !s.miss, nil
	}
	err := s.errs[0]
	s.errs = s.errs[1:]
	return false, err
}
func (s *scriptedExecuter) ExecuteWithResults(ctx *scan.ScanContext) ([]*output.ResultEvent, error) {
	_, err := s.Execute(ctx)
	return nil, err
}

func originScopedTemplate(path string) *templates.Template {
	return &templates.Template{
		ID: "root-health",
		RequestsHTTP: []*httpprotocol.Request{{
			Path: []string{path},
		}},
	}
}

func TestOriginScopedRetriesAfterFailure(t *testing.T) {
	e := newTestEngine()
	exec := &scriptedExecuter{errs: []error{errors.New("timeout")}}
	tpl := originScopedTemplate("{{RootURL}}/health")
	tpl.Executer = exec

	_, err := e.executeTemplateOnInput(context.Background(), tpl, &contextargs.MetaInput{Input: "https://example.com/a"})
	if err == nil {
		t.Fatal("expected the first attempt to fail")
	}
	ok, err := e.executeTemplateOnInput(context.Background(), tpl, &contextargs.MetaInput{Input: "https://example.com/b"})
	if err != nil || !ok {
		t.Fatalf("later target should retry the origin, ok=%v err=%v", ok, err)
	}
	if exec.calls != 2 {
		t.Fatalf("calls = %d, want 2", exec.calls)
	}
}

func TestOriginScopedSkipsAfterSuccess(t *testing.T) {
	e := newTestEngine()
	exec := &scriptedExecuter{}
	tpl := originScopedTemplate("{{RootURL}}/health")
	tpl.Executer = exec

	if _, err := e.executeTemplateOnInput(context.Background(), tpl, &contextargs.MetaInput{Input: "https://example.com/a"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.executeTemplateOnInput(context.Background(), tpl, &contextargs.MetaInput{Input: "https://example.com/b?q=1"}); err != nil {
		t.Fatal(err)
	}
	if exec.calls != 1 {
		t.Fatalf("calls = %d, want 1", exec.calls)
	}
}

func TestOriginScopedKeepsEachCustomIP(t *testing.T) {
	e := newTestEngine()
	exec := &scriptedExecuter{}
	tpl := originScopedTemplate("{{RootURL}}/health")
	tpl.Executer = exec

	for _, ip := range []string{"203.0.113.1", "203.0.113.2"} {
		_, err := e.executeTemplateOnInput(context.Background(), tpl, &contextargs.MetaInput{
			Input:    "https://example.com/a",
			CustomIP: ip,
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if exec.calls != 2 {
		t.Fatalf("calls = %d, want 2", exec.calls)
	}
}

func TestBaseURLTemplateIsNotOriginScoped(t *testing.T) {
	e := newTestEngine()
	exec := &scriptedExecuter{}
	tpl := originScopedTemplate("{{BaseURL}}/health")
	tpl.Executer = exec

	for _, raw := range []string{"https://example.com/a", "https://example.com/b"} {
		if _, err := e.executeTemplateOnInput(context.Background(), tpl, &contextargs.MetaInput{Input: raw}); err != nil {
			t.Fatal(err)
		}
	}
	if exec.calls != 2 {
		t.Fatalf("calls = %d, want 2", exec.calls)
	}
}

func TestOriginScopedWaiterRetriesAfterFailedAttempt(t *testing.T) {
	e := newTestEngine()
	started := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32
	tpl := originScopedTemplate("{{RootURL}}/health")
	tpl.Executer = &gatedExecuter{started: started, release: release, calls: &calls}

	firstDone := make(chan error, 1)
	go func() {
		_, err := e.executeTemplateOnInput(context.Background(), tpl, &contextargs.MetaInput{Input: "https://example.com/a"})
		firstDone <- err
	}()
	<-started
	secondDone := make(chan error, 1)
	go func() {
		_, err := e.executeTemplateOnInput(context.Background(), tpl, &contextargs.MetaInput{Input: "https://example.com/b"})
		secondDone <- err
	}()
	select {
	case err := <-secondDone:
		t.Fatalf("second target returned while the first attempt was still running: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	if err := <-firstDone; err == nil {
		t.Fatal("expected the first attempt to fail")
	}
	if err := <-secondDone; err != nil {
		t.Fatalf("waiter should run after the failed attempt: %v", err)
	}
	if calls.Load() != 2 {
		t.Fatalf("calls = %d, want 2", calls.Load())
	}
}

func TestOriginScopedKeepsDistinctOriginsAndTemplates(t *testing.T) {
	e := newTestEngine()
	exec := &scriptedExecuter{}
	first := originScopedTemplate("{{RootURL}}/health")
	first.Executer = exec
	second := originScopedTemplate("{{RootURL}}/health")
	second.ID = "other-template"
	second.Executer = exec

	inputs := []*contextargs.MetaInput{
		{Input: "https://example.com/a"},
		{Input: "https://other.test/a"},
		{Input: "http://example.com/a"},
		{Input: "https://example.com:8443/a"},
	}
	for _, value := range inputs {
		if _, err := e.executeTemplateOnInput(context.Background(), first, value); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.executeTemplateOnInput(context.Background(), second, inputs[0]); err != nil {
		t.Fatal(err)
	}
	if exec.calls != 5 {
		t.Fatalf("calls = %d, want 5", exec.calls)
	}
}

func TestOriginScopedFoldsDefaultPort(t *testing.T) {
	e := newTestEngine()
	exec := &scriptedExecuter{}
	tpl := originScopedTemplate("{{RootURL}}/health")
	tpl.Executer = exec

	for _, raw := range []string{"https://example.com/a", "https://example.com:443/b"} {
		if _, err := e.executeTemplateOnInput(context.Background(), tpl, &contextargs.MetaInput{Input: raw}); err != nil {
			t.Fatal(err)
		}
	}
	if exec.calls != 1 {
		t.Fatalf("calls = %d, want 1", exec.calls)
	}
}

func TestOriginScopedSameCustomIPSkips(t *testing.T) {
	e := newTestEngine()
	exec := &scriptedExecuter{}
	tpl := originScopedTemplate("{{RootURL}}/health")
	tpl.Executer = exec

	for range 2 {
		_, err := e.executeTemplateOnInput(context.Background(), tpl, &contextargs.MetaInput{
			Input:    "https://example.com/a",
			CustomIP: "203.0.113.1",
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if exec.calls != 1 {
		t.Fatalf("calls = %d, want 1", exec.calls)
	}
}

func TestOriginScopedMissStillCounts(t *testing.T) {
	e := newTestEngine()
	exec := &scriptedExecuter{miss: true}
	tpl := originScopedTemplate("{{RootURL}}/health")
	tpl.Executer = exec

	for _, raw := range []string{"https://example.com/a", "https://example.com/b"} {
		ok, err := e.executeTemplateOnInput(context.Background(), tpl, &contextargs.MetaInput{Input: raw})
		if err != nil || ok {
			t.Fatalf("non-match ok=%v err=%v", ok, err)
		}
	}
	if exec.calls != 1 {
		t.Fatalf("calls = %d, want 1", exec.calls)
	}
}

func TestOriginScopedCallbackErrorRetries(t *testing.T) {
	e := newTestEngine()
	e.Callback = func(*output.ResultEvent) {}
	exec := &scriptedExecuter{errs: []error{errors.New("timeout")}}
	tpl := originScopedTemplate("{{RootURL}}/health")
	tpl.Executer = exec

	if _, err := e.executeTemplateOnInput(context.Background(), tpl, &contextargs.MetaInput{Input: "https://example.com/a"}); err == nil {
		t.Fatal("expected the callback path to fail")
	}
	if _, err := e.executeTemplateOnInput(context.Background(), tpl, &contextargs.MetaInput{Input: "https://example.com/b"}); err != nil {
		t.Fatal(err)
	}
	if exec.calls != 2 {
		t.Fatalf("calls = %d, want 2", exec.calls)
	}
}

func TestOriginScopedLeavesValuesWithoutAHost(t *testing.T) {
	e := newTestEngine()
	exec := &scriptedExecuter{}
	tpl := originScopedTemplate("{{RootURL}}/health")
	tpl.Executer = exec

	for range 2 {
		if _, err := e.executeTemplateOnInput(context.Background(), tpl, &contextargs.MetaInput{Input: "not a url"}); err != nil {
			t.Fatal(err)
		}
	}
	for _, raw := range []string{"example.com", "other.test", "example.com"} {
		if _, err := e.executeTemplateOnInput(context.Background(), tpl, &contextargs.MetaInput{Input: raw}); err != nil {
			t.Fatal(err)
		}
	}
	if exec.calls != 4 {
		t.Fatalf("calls = %d, want 4", exec.calls)
	}
}

type gatedExecuter struct {
	started chan struct{}
	release chan struct{}
	calls   *atomic.Int32
}

func (g *gatedExecuter) Compile() error { return nil }
func (g *gatedExecuter) Requests() int  { return 1 }
func (g *gatedExecuter) Execute(ctx *scan.ScanContext) (bool, error) {
	if g.calls.Add(1) == 1 {
		close(g.started)
		<-g.release
		return false, errors.New("timeout")
	}
	return true, nil
}
func (g *gatedExecuter) ExecuteWithResults(ctx *scan.ScanContext) ([]*output.ResultEvent, error) {
	ok, err := g.Execute(ctx)
	if err != nil || !ok {
		return nil, err
	}
	return []*output.ResultEvent{{}}, nil
}

type fakeTargetProvider struct {
	values []*contextargs.MetaInput
}

func (f *fakeTargetProvider) Count() int64 { return int64(len(f.values)) }
func (f *fakeTargetProvider) Iterate(cb func(value *contextargs.MetaInput) bool) {
	for _, v := range f.values {
		if !cb(v) {
			return
		}
	}
}
func (f *fakeTargetProvider) Set(string, string) {}
func (f *fakeTargetProvider) SetWithProbe(string, string, inputtypes.InputLivenessProbe) error {
	return nil
}
func (f *fakeTargetProvider) SetWithExclusions(string, string) error { return nil }
func (f *fakeTargetProvider) InputType() string                      { return "test" }
func (f *fakeTargetProvider) Close()                                 {}

type slowExecuter struct{}

func (s *slowExecuter) Compile() error { return nil }
func (s *slowExecuter) Requests() int  { return 1 }
func (s *slowExecuter) Execute(ctx *scan.ScanContext) (bool, error) {
	select {
	case <-ctx.Context().Done():
		return false, ctx.Context().Err()
	case <-time.After(200 * time.Millisecond):
		return true, nil
	}
}

type adaptiveConcurrencyExecuter struct {
	delay       time.Duration
	started     atomic.Int32
	completed   atomic.Int32
	inFlight    atomic.Int32
	maxInFlight atomic.Int32
	onStart     func(int32)
}

func (s *adaptiveConcurrencyExecuter) Compile() error { return nil }
func (s *adaptiveConcurrencyExecuter) Requests() int  { return 1 }
func (s *adaptiveConcurrencyExecuter) Execute(ctx *scan.ScanContext) (bool, error) {
	started := s.started.Add(1)
	if s.onStart != nil {
		s.onStart(started)
	}
	inFlight := s.inFlight.Add(1)
	for {
		maximum := s.maxInFlight.Load()
		if inFlight <= maximum || s.maxInFlight.CompareAndSwap(maximum, inFlight) {
			break
		}
	}
	defer s.inFlight.Add(-1)

	select {
	case <-ctx.Context().Done():
		return false, ctx.Context().Err()
	case <-time.After(s.delay):
		s.completed.Add(1)
		return true, nil
	}
}
func (s *adaptiveConcurrencyExecuter) ExecuteWithResults(*scan.ScanContext) ([]*output.ResultEvent, error) {
	return nil, nil
}

func TestExecuteTemplateSprayRefreshesDynamicTemplateConcurrency(t *testing.T) {
	const (
		templateCount      = 8
		initialConcurrency = 2
		finalConcurrency   = 8
	)

	var currentConcurrency atomic.Int32
	currentConcurrency.Store(initialConcurrency)
	var expandOnce sync.Once
	executer := &adaptiveConcurrencyExecuter{
		delay: 100 * time.Millisecond,
		onStart: func(started int32) {
			if started == initialConcurrency {
				expandOnce.Do(func() { currentConcurrency.Store(finalConcurrency) })
			}
		},
	}
	options := &types.Options{
		BulkSize:                1,
		TemplateThreads:         initialConcurrency,
		HeadlessBulkSize:        1,
		HeadlessTemplateThreads: 1,
	}
	options.SetTemplateThreadsProvider(func() int { return int(currentConcurrency.Load()) })
	if got := options.Copy().CurrentTemplateThreads(); got != initialConcurrency {
		t.Fatalf("copied options returned concurrency %d, expected %d", got, initialConcurrency)
	}
	engine := New(options)
	engine.SetExecuterOptions(&protocols.ExecutorOptions{
		Logger:       engine.Logger,
		Options:      options,
		ResumeCfg:    types.NewResumeCfg(),
		ProtocolType: tmpltypes.NetworkProtocol,
	})
	templatesList := make([]*templates.Template, 0, templateCount)
	for index := range templateCount {
		templatesList = append(templatesList, &templates.Template{ID: fmt.Sprintf("adaptive-%d", index), Executer: executer})
	}
	targets := &fakeTargetProvider{values: []*contextargs.MetaInput{{Input: "slow-target"}}}

	started := time.Now()
	engine.ExecuteScanWithOpts(context.Background(), templatesList, targets, true)
	elapsed := time.Since(started)

	if got := executer.completed.Load(); got != templateCount {
		t.Fatalf("completed %d templates, expected %d", got, templateCount)
	}
	if got := executer.maxInFlight.Load(); got <= initialConcurrency {
		t.Fatalf("maximum concurrency stayed at %d; expected it to expand beyond %d", got, initialConcurrency)
	}
	if elapsed >= 350*time.Millisecond {
		t.Fatalf("dynamic execution took %s; fixed concurrency would take about 400ms", elapsed)
	}
	t.Logf("dynamic execution completed all %d templates in %s with peak concurrency %d", templateCount, elapsed, executer.maxInFlight.Load())
}

func TestExecuteTemplateSprayHonorsSharedConcurrencyLimiter(t *testing.T) {
	const (
		templateCount = 8
		sharedBudget  = 2
	)

	tokens := make(chan struct{}, sharedBudget)
	executer := &adaptiveConcurrencyExecuter{delay: 50 * time.Millisecond}
	options := &types.Options{
		BulkSize:                1,
		TemplateThreads:         templateCount,
		HeadlessBulkSize:        1,
		HeadlessTemplateThreads: 1,
	}
	options.SetTemplateThreadsLimiter(func(ctx context.Context) error {
		select {
		case tokens <- struct{}{}:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}, func() {
		<-tokens
	})
	engine := New(options)
	engine.SetExecuterOptions(&protocols.ExecutorOptions{
		Logger:       engine.Logger,
		Options:      options,
		ResumeCfg:    types.NewResumeCfg(),
		ProtocolType: tmpltypes.NetworkProtocol,
	})
	templatesList := make([]*templates.Template, 0, templateCount)
	for index := range templateCount {
		templatesList = append(templatesList, &templates.Template{ID: fmt.Sprintf("shared-limit-%d", index), Executer: executer})
	}

	engine.ExecuteScanWithOpts(context.Background(), templatesList,
		&fakeTargetProvider{values: []*contextargs.MetaInput{{Input: "slow-target"}}}, true)

	if got := executer.completed.Load(); got != templateCount {
		t.Fatalf("completed %d templates, expected %d", got, templateCount)
	}
	if got := executer.maxInFlight.Load(); got > sharedBudget {
		t.Fatalf("maximum concurrency was %d, shared budget is %d", got, sharedBudget)
	}
}

func TestExecuteAllSelfContainedHonorsSharedConcurrencyLimiter(t *testing.T) {
	const (
		templateCount = 8
		sharedBudget  = 2
	)

	tokens := make(chan struct{}, sharedBudget)
	executer := &adaptiveConcurrencyExecuter{delay: 20 * time.Millisecond}
	options := &types.Options{}
	options.SetTemplateThreadsLimiter(func(ctx context.Context) error {
		select {
		case tokens <- struct{}{}:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}, func() {
		<-tokens
	})
	engine := New(options)
	templatesList := make([]*templates.Template, 0, templateCount)
	for index := range templateCount {
		templatesList = append(templatesList, &templates.Template{ID: fmt.Sprintf("self-contained-%d", index), Executer: executer})
	}

	var results atomic.Bool
	var waitGroup sync.WaitGroup
	engine.executeAllSelfContained(context.Background(), engine.GetWorkPool(), templatesList, &results, &waitGroup)
	waitGroup.Wait()

	if got := executer.completed.Load(); got != templateCount {
		t.Fatalf("completed %d templates, expected %d", got, templateCount)
	}
	if got := executer.maxInFlight.Load(); got > sharedBudget {
		t.Fatalf("maximum concurrency was %d, shared budget is %d", got, sharedBudget)
	}
}
func (s *slowExecuter) ExecuteWithResults(ctx *scan.ScanContext) ([]*output.ResultEvent, error) {
	return nil, nil
}

func Test_executeTemplateWithTargets_RespectsCancellation(t *testing.T) {
	e := newTestEngine()
	e.SetExecuterOptions(&protocols.ExecutorOptions{Logger: e.Logger, ResumeCfg: types.NewResumeCfg(), ProtocolType: tmpltypes.HTTPProtocol})

	tpl := &templates.Template{}
	tpl.Executer = &slowExecuter{}

	targets := &fakeTargetProvider{values: []*contextargs.MetaInput{{Input: "a"}, {Input: "b"}, {Input: "c"}}}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	var matched atomic.Bool
	e.executeTemplateWithTargets(ctx, e.GetWorkPool(), tpl, targets, &matched)
}

func newCancelTestEngine() *Engine {
	opts := &types.Options{
		TemplateThreads:         1,
		HeadlessTemplateThreads: 1,
		BulkSize:                1,
		HeadlessBulkSize:        1,
		Logger:                  gologger.DefaultLogger,
	}
	e := New(opts)
	e.SetExecuterOptions(&protocols.ExecutorOptions{Logger: e.Logger, ResumeCfg: types.NewResumeCfg(), ProtocolType: tmpltypes.HTTPProtocol})
	return e
}

type gateExecuter struct {
	started chan struct{}
	once    sync.Once
}

func (g *gateExecuter) Compile() error { return nil }
func (g *gateExecuter) Requests() int  { return 1 }
func (g *gateExecuter) Execute(ctx *scan.ScanContext) (bool, error) {
	g.once.Do(func() { close(g.started) })
	<-ctx.Context().Done()
	return false, ctx.Context().Err()
}
func (g *gateExecuter) ExecuteWithResults(ctx *scan.ScanContext) ([]*output.ResultEvent, error) {
	_, err := g.Execute(ctx)
	return nil, err
}

func TestExecuteTemplateSprayUnblocksCancelledAcquire(t *testing.T) {
	e := newCancelTestEngine()
	gate := &gateExecuter{started: make(chan struct{})}
	templatesList := []*templates.Template{{Executer: gate}, {Executer: &gateExecuter{started: make(chan struct{})}}}
	targets := &fakeTargetProvider{values: []*contextargs.MetaInput{{Input: "a"}}}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		e.executeTemplateSpray(ctx, e.GetWorkPool(), templatesList, targets)
	}()

	select {
	case <-gate.started:
	case <-time.After(2 * time.Second):
		t.Fatal("first template did not start")
	}
	cancel()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("executeTemplateSpray stayed blocked after cancel")
	}
}

func TestExecuteHostSprayUnblocksCancelledAcquire(t *testing.T) {
	e := newCancelTestEngine()
	gate := &gateExecuter{started: make(chan struct{})}
	templatesList := []*templates.Template{{Executer: gate}}
	targets := &fakeTargetProvider{values: []*contextargs.MetaInput{{Input: "a"}, {Input: "b"}}}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		e.executeHostSpray(ctx, templatesList, targets)
	}()

	select {
	case <-gate.started:
	case <-time.After(2 * time.Second):
		t.Fatal("first host did not start")
	}
	cancel()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("executeHostSpray stayed blocked after cancel")
	}
}

func TestExecuteTemplatesOnTargetUnblocksCancelledAcquire(t *testing.T) {
	e := newCancelTestEngine()
	gate := &gateExecuter{started: make(chan struct{})}
	var matched atomic.Bool

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		e.executeTemplatesOnTarget(ctx, []*templates.Template{{Executer: gate}, {Executer: &gateExecuter{started: make(chan struct{})}}}, &contextargs.MetaInput{Input: "a"}, &matched)
	}()

	select {
	case <-gate.started:
	case <-time.After(2 * time.Second):
		t.Fatal("first template did not start")
	}
	cancel()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("executeTemplatesOnTarget stayed blocked after cancel")
	}
}

type selfContainedExecuter struct {
	events []*output.ResultEvent
	err    error
}

func (r *selfContainedExecuter) Compile() error { return nil }
func (r *selfContainedExecuter) Requests() int  { return 1 }
func (r *selfContainedExecuter) Execute(*scan.ScanContext) (bool, error) {
	return len(r.events) > 0, r.err
}
func (r *selfContainedExecuter) ExecuteWithResults(*scan.ScanContext) ([]*output.ResultEvent, error) {
	return r.events, r.err
}

func TestExecuteAllSelfContainedCallbackReportsMatchOnlyWithResults(t *testing.T) {
	tests := []struct {
		name          string
		executer      *selfContainedExecuter
		wantMatch     bool
		wantCallbacks int
	}{
		{"no results", &selfContainedExecuter{}, false, 0},
		{"failed run", &selfContainedExecuter{err: errors.New("boom")}, false, 0},
		{"one result", &selfContainedExecuter{events: []*output.ResultEvent{{TemplateID: "self"}}}, true, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			engine := newCancelTestEngine()
			engine.executerOpts.Colorizer = aurora.New(aurora.WithColors(false))
			var callbacks atomic.Int32
			engine.Callback = func(*output.ResultEvent) { callbacks.Add(1) }
			template := &templates.Template{ID: "self", Executer: tt.executer}

			var results atomic.Bool
			var waitGroup sync.WaitGroup
			engine.executeAllSelfContained(context.Background(), engine.GetWorkPool(), []*templates.Template{template}, &results, &waitGroup)
			waitGroup.Wait()

			if got := results.Load(); got != tt.wantMatch {
				t.Fatalf("match = %v, want %v", got, tt.wantMatch)
			}
			if got := int(callbacks.Load()); got != tt.wantCallbacks {
				t.Fatalf("callbacks = %d, want %d", got, tt.wantCallbacks)
			}
		})
	}
}

// The template goroutine holds a slot of the scan's pool while it runs, so
// refreshing the pool there makes a shrinking resize wait for that slot, and
// the scan stops until its context is cancelled. The input size comes from the
// pool's config instead, which the dispatcher refreshed before it dispatched.
func TestExecuteTemplateWithTargetsDoesNotWaitOnTheSlotItHolds(t *testing.T) {
	opts := &types.Options{
		TemplateThreads:         2,
		HeadlessTemplateThreads: 1,
		BulkSize:                1,
		HeadlessBulkSize:        1,
		Logger:                  gologger.DefaultLogger,
	}
	e := New(opts)
	e.SetExecuterOptions(&protocols.ExecutorOptions{Logger: e.Logger, ResumeCfg: types.NewResumeCfg(), ProtocolType: tmpltypes.HTTPProtocol})
	pool := e.GetWorkPool()

	// the scan runs with every slot of its pool taken, as it does at full load,
	// and this template is one of the holders
	ctx := context.Background()
	slots := pool.Default.Size
	for range slots {
		if err := pool.Default.AddWithContext(ctx); err != nil {
			t.Fatalf("could not take a slot: %s", err)
		}
	}
	defer func() {
		for range slots {
			pool.Default.Done()
		}
	}()

	// -c drops to 1 while the template runs
	opts.TemplateThreads = 1

	tpl := &templates.Template{}
	tpl.Executer = &slowExecuter{}

	var matched atomic.Bool
	done := make(chan struct{})
	go func() {
		e.executeTemplateWithTargets(ctx, pool, tpl, &fakeTargetProvider{}, &matched)
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("executeTemplateWithTargets waited on the slot it holds")
	}
}

// failingOutputWriter refuses every event, the way a full disk does.
type failingOutputWriter struct {
	output.Writer
	err error
}

func (w *failingOutputWriter) Write(*output.ResultEvent) error { return w.err }

// A host the scan skips as unresponsive is reported through the output writer,
// and under -ms that report is the only record the user gets: a write that fails
// there has to be counted, or the skipped target leaves no trace at all.
func TestASkippedHostWhoseEventCannotBeWrittenIsCounted(t *testing.T) {
	output.ResetWriteFailures()
	e := newTestEngine()
	e.SetExecuterOptions(&protocols.ExecutorOptions{
		Logger:       e.Logger,
		ResumeCfg:    types.NewResumeCfg(),
		ProtocolType: tmpltypes.HTTPProtocol,
		Output:       &failingOutputWriter{err: errors.New("no space left on device")},
		HostErrorsCache: &downHosts{inputs: map[string]bool{
			"https://unresponsive.example.com": true,
		}},
	})

	tpl := &templates.Template{RequestsHTTP: []*httpprotocol.Request{{Path: []string{"{{BaseURL}}"}}}}
	tpl.Executer = &fakeExecuter{withResults: false}

	targets := &fakeTargetProvider{values: []*contextargs.MetaInput{{Input: "https://unresponsive.example.com"}}}

	var matched atomic.Bool
	e.executeTemplateWithTargets(context.Background(), e.GetWorkPool(), tpl, targets, &matched)

	require.EqualValues(t, 1, output.WriteFailureCount(), "the skip event the writer refused has to be counted")
	require.Contains(t, output.WriteFailureCause(), "no space left on device")
}
