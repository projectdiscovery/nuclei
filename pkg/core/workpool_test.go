package core //nolint:testpackage // it builds engines through the unexported newTaskEngine

//nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
import (
	"context"
	"fmt"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/gologger"

	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/progress"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/headless"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	tmpltypes "github.com/projectdiscovery/nuclei/v3/pkg/templates/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/types/scanstrategy"
	"github.com/projectdiscovery/nuclei/v3/pkg/workflows"
)

// A concurrency below 1 must run with one worker, not leave a nil pool for
// the scan to dereference.
//
//nolint:paralleltest,exhaustruct,exhaustruct_v5 // engines share the default logger; fixtures keep zero values
func TestScanRunsWithConcurrencyBelowOne(t *testing.T) {
	tests := []struct {
		name     string
		workflow bool
		values   func(value int) (bulk, headlessBulk, threads, headlessThreads int)
	}{
		{"-c", false, func(v int) (int, int, int, int) { return 2, 1, v, 1 }},
		{"-c with a workflow", true, func(v int) (int, int, int, int) { return 2, 1, v, 1 }},
		{"-headc", false, func(v int) (int, int, int, int) { return 2, 1, 2, v }},
		{"-bs and -hbs", false, func(v int) (int, int, int, int) { return v, v, 2, 1 }},
		// -bs plus the default -hbs of 10 is below 1 while -bs is not.
		{"-bs with -hbs 10", false, func(v int) (int, int, int, int) { return v - 10, 10, 2, 1 }},
	}

	for _, strategy := range []scanstrategy.ScanStrategy{scanstrategy.TemplateSpray, scanstrategy.HostSpray} {
		for _, test := range tests {
			for _, value := range []int{0, -1} {
				t.Run(fmt.Sprintf("%s/%s=%d", strategy, test.name, value), func(t *testing.T) {
					engine, _ := newTaskEngine(strategy, nil, nil, nil)
					bulk, headlessBulk, threads, headlessThreads := test.values(value)
					engine.options.BulkSize = bulk
					engine.options.HeadlessBulkSize = headlessBulk
					engine.options.TemplateThreads = threads
					engine.options.HeadlessTemplateThreads = headlessThreads
					engine.workPool = engine.GetWorkPool()

					var (
						runsMu sync.Mutex
						runs   []string
					)

					templatesList := scanTemplates(test.workflow, engine.options, &runsMu, &runs)

					// A workflow clones its input, which needs the input's mutex.
					targets := &fakeTargetProvider{}

					for _, input := range []string{"a", "b"} {
						target := contextargs.NewMetaInput()
						target.Input = input
						targets.values = append(targets.values, target)
					}

					ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
					defer cancel()

					require.NotPanics(t, func() {
						engine.ExecuteScanWithOpts(ctx, templatesList, targets, true)
					})
					require.Len(t, runs, 4, "every template, or the workflow and its subtemplate, runs on every target")
				})
			}
		}
	}
}

// NewWorkPool builds every pool even when the configured size is below 1, and
// refreshing it with the same size leaves the pools usable.
//
//nolint:paralleltest // keeps the file's tests together
func TestNewWorkPoolClampsSizeToOne(t *testing.T) {
	for _, size := range []int{0, -1} {
		t.Run(strconv.Itoa(size), func(t *testing.T) {
			config := WorkPoolConfig{
				InputConcurrency:         size,
				TypeConcurrency:          size,
				HeadlessInputConcurrency: size,
				HeadlessTypeConcurrency:  size,
			}
			pool := NewWorkPool(config)
			require.NotNil(t, pool.Default)
			require.NotNil(t, pool.Headless)
			require.Equal(t, 1, pool.Default.Size)
			require.Equal(t, 1, pool.Headless.Size)
			require.Equal(t, 1, pool.InputPool(tmpltypes.HTTPProtocol).Size)
			require.Equal(t, 1, pool.InputPool(tmpltypes.HeadlessProtocol).Size)

			pool.RefreshWithConfig(config)
			require.Equal(t, 1, pool.Default.Size)
			require.Equal(t, 1, pool.Headless.Size)
			pool.Wait()
		})
	}
}

// workflowTemplate returns a workflow of one step and one subtemplate. The
// step matches, so the subtemplate runs.
//
//nolint:exhaustruct,exhaustruct_v5 // fixtures keep zero-value defaults
func workflowTemplate(options *types.Options, runsMu *sync.Mutex, runs *[]string) *templates.Template {
	progressBar, _ := progress.NewStatsTicker(0, false, false, false, 0)
	step := func(name string, outputs ...*output.InternalWrappedEvent) *workflows.WorkflowTemplate {
		return &workflows.WorkflowTemplate{Executers: []*workflows.ProtocolExecuterPair{{
			Executer: &mockExecuter{
				result: true,
				executeHook: func(input *contextargs.MetaInput) {
					runsMu.Lock()
					defer runsMu.Unlock()

					*runs = append(*runs, name+"@"+input.Input)
				},
				outputs: outputs,
			},
			Options: &protocols.ExecutorOptions{Progress: progressBar},
		}}}
	}

	matched := &output.InternalWrappedEvent{OperatorsResult: &operators.Result{}, Results: []*output.ResultEvent{{}}}
	root := step("root", matched)
	root.Subtemplates = []*workflows.WorkflowTemplate{step("sub")}

	workflow := &workflows.Workflow{
		Options:   &protocols.ExecutorOptions{Options: options},
		Workflows: []*workflows.WorkflowTemplate{root},
	}

	return &templates.Template{
		ID:               "workflow.yaml",
		Path:             "workflow.yaml",
		TotalRequests:    1,
		Workflow:         *workflow,
		CompiledWorkflow: workflow,
	}
}

// scanTemplates returns two templates, or one workflow that runs a step and a
// subtemplate.
//
//nolint:exhaustruct,exhaustruct_v5 // fixtures keep zero-value defaults
func scanTemplates(workflow bool, options *types.Options, runsMu *sync.Mutex, runs *[]string) []*templates.Template {
	if workflow {
		return []*templates.Template{workflowTemplate(options, runsMu, runs)}
	}

	list := make([]*templates.Template, 0, 2)
	for _, path := range []string{"one.yaml", "two.yaml"} {
		list = append(list, &templates.Template{
			ID:            path,
			Path:          path,
			TotalRequests: 1,
			Executer:      &recordingExecuter{path: path, mu: runsMu, runs: runs},
		})
	}

	return list
}

// A self-contained template is a template execution, so the template pools
// bound it: -c is how many templates run at once, and without a slot every
// self-contained template of the scan starts together.
//
//nolint:paralleltest,exhaustruct,exhaustruct_v5 // fixtures keep zero-value defaults
func TestExecuteAllSelfContainedHonorsTemplateConcurrency(t *testing.T) {
	const (
		templateCount = 4
		threads       = 1
	)

	executer := &adaptiveConcurrencyExecuter{delay: 20 * time.Millisecond}
	options := &types.Options{
		BulkSize:                1,
		TemplateThreads:         threads,
		HeadlessBulkSize:        1,
		HeadlessTemplateThreads: threads,
	}
	engine := New(options)

	templatesList := make([]*templates.Template, 0, templateCount)
	for index := range templateCount {
		templatesList = append(templatesList, &templates.Template{
			ID:            fmt.Sprintf("self-contained-%d", index),
			Path:          fmt.Sprintf("self-contained-%d.yaml", index),
			SelfContained: true,
			TotalRequests: 1,
			Executer:      executer,
		})
	}

	var results atomic.Bool
	var waitGroup sync.WaitGroup
	engine.executeAllSelfContained(context.Background(), templatesList, &results, &waitGroup)
	waitGroup.Wait()

	require.Equal(t, int32(templateCount), executer.completed.Load())
	require.LessOrEqual(t, executer.maxInFlight.Load(), int32(threads),
		"self-contained templates ran past the template concurrency")
}

//nolint:paralleltest,exhaustruct,exhaustruct_v5 // fixtures keep zero-value defaults
func TestExecuteAllSelfContainedHonorsHeadlessConcurrency(t *testing.T) {
	const (
		templateCount   = 4
		headlessThreads = 1
	)

	executer := &adaptiveConcurrencyExecuter{delay: 20 * time.Millisecond}
	options := &types.Options{
		BulkSize:                1,
		TemplateThreads:         4,
		HeadlessBulkSize:        1,
		HeadlessTemplateThreads: headlessThreads,
	}
	engine := New(options)

	templatesList := make([]*templates.Template, 0, templateCount)
	for index := range templateCount {
		templatesList = append(templatesList, &templates.Template{
			ID:               fmt.Sprintf("self-contained-headless-%d", index),
			Path:             fmt.Sprintf("self-contained-headless-%d.yaml", index),
			SelfContained:    true,
			RequestsHeadless: []*headless.Request{{}},
			TotalRequests:    1,
			Executer:         executer,
		})
	}

	var results atomic.Bool
	var waitGroup sync.WaitGroup
	engine.executeAllSelfContained(context.Background(), templatesList, &results, &waitGroup)
	waitGroup.Wait()

	require.Equal(t, int32(templateCount), executer.completed.Load())
	require.LessOrEqual(t, executer.maxInFlight.Load(), int32(headlessThreads),
		"headless self-contained templates ran past -headc concurrency")
}

//nolint:paralleltest,exhaustruct,exhaustruct_v5 // fixtures keep zero-value defaults
func TestExecuteAllSelfContainedHonorsDynamicTemplateThreadsProvider(t *testing.T) {
	const templateCount = 4

	var currentConcurrency atomic.Int32
	currentConcurrency.Store(1)

	executer := &adaptiveConcurrencyExecuter{delay: 20 * time.Millisecond}
	options := &types.Options{
		BulkSize:                1,
		TemplateThreads:         4,
		HeadlessBulkSize:        1,
		HeadlessTemplateThreads: 1,
	}
	options.SetTemplateThreadsProvider(func() int { return int(currentConcurrency.Load()) })
	engine := New(options)

	templatesList := make([]*templates.Template, 0, templateCount)
	for index := range templateCount {
		templatesList = append(templatesList, &templates.Template{
			ID:            fmt.Sprintf("self-contained-dynamic-%d", index),
			Path:          fmt.Sprintf("self-contained-dynamic-%d.yaml", index),
			SelfContained: true,
			TotalRequests: 1,
			Executer:      executer,
		})
	}

	var results atomic.Bool
	var waitGroup sync.WaitGroup
	engine.executeAllSelfContained(context.Background(), templatesList, &results, &waitGroup)
	waitGroup.Wait()

	require.Equal(t, int32(templateCount), executer.completed.Load())
	require.LessOrEqual(t, executer.maxInFlight.Load(), int32(1),
		"self-contained templates must respect dynamic SetTemplateThreadsProvider limit")
}

type blockingSelfContainedExecuter struct {
	started chan struct{}
	release chan struct{}
	runs    atomic.Int32
}

func (b *blockingSelfContainedExecuter) Compile() error              { return nil }
func (b *blockingSelfContainedExecuter) Requests() int                 { return 1 }
func (b *blockingSelfContainedExecuter) Options() *protocols.ExecutorOptions { return nil }
func (b *blockingSelfContainedExecuter) Execute(_ *scan.ScanContext) (bool, error) {
	if b.runs.Add(1) == 1 {
		close(b.started)
	}
	<-b.release
	return false, nil
}
func (b *blockingSelfContainedExecuter) ExecuteWithResults(_ *scan.ScanContext) ([]*output.ResultEvent, error) {
	return nil, nil
}

//nolint:paralleltest,exhaustruct,exhaustruct_v5 // fixtures keep zero-value defaults
func TestExecuteAllSelfContainedStopsOnContextCancelWhileWaiting(t *testing.T) {
	executer := &blockingSelfContainedExecuter{
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
	options := &types.Options{
		BulkSize:                1,
		TemplateThreads:         1,
		HeadlessBulkSize:        1,
		HeadlessTemplateThreads: 1,
	}
	engine := New(options)

	templatesList := make([]*templates.Template, 0, 4)
	for index := range 4 {
		templatesList = append(templatesList, &templates.Template{
			ID:            fmt.Sprintf("self-contained-cancel-%d", index),
			Path:          fmt.Sprintf("self-contained-cancel-%d.yaml", index),
			SelfContained: true,
			TotalRequests: 1,
			Executer:      executer,
		})
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var results atomic.Bool
	var waitGroup sync.WaitGroup
	done := make(chan struct{})
	go func() {
		defer close(done)
		engine.executeAllSelfContained(ctx, templatesList, &results, &waitGroup)
	}()

	<-executer.started
	cancel()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		close(executer.release)
		t.Fatal("executeAllSelfContained stayed blocked after context cancel")
	}

	close(executer.release)
	waitGroup.Wait()

	require.Equal(t, int32(1), executer.runs.Load(),
		"cancelled executeAllSelfContained must not admit remaining templates")
}

// TestSharedWorkPoolResizesWhileTargetsDispatch runs a host-spray scan whose
// dynamic template concurrency changes while the scan runs. Every target
// goroutine refreshes the engine's pool, so the refresh and the resize run on
// one shared pool from several goroutines at once. Run under -race, it pins
// that the shared refresh is safe; without -race it pins that the change still
// reaches the pool and that no work is lost.
func TestSharedWorkPoolResizesWhileTargetsDispatch(t *testing.T) {
	const (
		templateCount = 4
		targetCount   = 8
		finalThreads  = 6
	)

	var current atomic.Int32
	current.Store(2)

	options := &types.Options{
		BulkSize:                4,
		TemplateThreads:         2,
		HeadlessBulkSize:        1,
		HeadlessTemplateThreads: 1,
		ScanStrategy:            scanstrategy.HostSpray.String(),
		Logger:                  gologger.DefaultLogger,
	}
	options.SetTemplateThreadsProvider(func() int { return int(current.Load()) })

	engine := New(options)
	engine.SetExecuterOptions(&protocols.ExecutorOptions{
		Logger:       engine.Logger,
		Options:      options,
		ResumeCfg:    types.NewResumeCfg(),
		ProtocolType: tmpltypes.HTTPProtocol,
	})

	executer := &adaptiveConcurrencyExecuter{delay: 5 * time.Millisecond}
	templatesList := make([]*templates.Template, 0, templateCount)
	for index := range templateCount {
		templatesList = append(templatesList, namedTemplate(fmt.Sprintf("shared-pool-%d", index), executer))
	}
	inputs := make([]string, 0, targetCount)
	for index := range targetCount {
		inputs = append(inputs, fmt.Sprintf("target-%d", index))
	}

	// Move the budget while the targets dispatch, so the refresh happens on a
	// pool that another goroutine is resizing.
	stop := make(chan struct{})
	moved := make(chan struct{})
	go func() {
		defer close(moved)
		for index := 0; ; index++ {
			select {
			case <-stop:
				return
			default:
			}
			current.Store(int32(2 + index%4))
			time.Sleep(time.Millisecond)
		}
	}()

	engine.Execute(context.Background(), templatesList, targetsOf(inputs...))
	close(stop)
	<-moved

	if got, want := executer.completed.Load(), int32(templateCount*targetCount); got != want {
		t.Fatalf("completed %d executions, want %d", got, want)
	}

	// The last refresh has to apply the value the provider reports now.
	current.Store(finalThreads)
	if got := engine.WorkPool().Default.Size; got != finalThreads {
		t.Fatalf("pool size is %d after the provider reported %d", got, finalThreads)
	}
}
