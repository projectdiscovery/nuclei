package core

import (
	"context"
	"sync"
	"sync/atomic"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

// TemplateExecutionState identifies a template execution lifecycle transition.
type TemplateExecutionState uint8

const (
	// TemplateExecutionStarted is emitted immediately before a template starts on a target.
	TemplateExecutionStarted TemplateExecutionState = iota + 1
	// TemplateExecutionFinished is emitted after that template execution returns.
	TemplateExecutionFinished
)

// TemplateExecutionEvent identifies one template execution on one target.
type TemplateExecutionEvent struct {
	TemplateID   string
	TemplatePath string
	Target       string
	State        TemplateExecutionState
	ContextErr   error
}

// TemplateExecutionCallback observes template execution lifecycle transitions.
// Nuclei can invoke the callback concurrently; implementations must be concurrency-safe.
type TemplateExecutionCallback func(TemplateExecutionEvent)

// Engine is an executer for running Nuclei Templates/Workflows.
//
// The engine contains multiple thread pools which allow using different
// concurrency values per protocol executed.
//
// The engine does most of the heavy lifting of execution, from clustering
// templates to leading to the final execution by the work pool, it is
// handled by the engine.
type Engine struct {
	workPool *WorkPool
	// originScoped tracks origin-scoped template attempts. A pair is finished
	// only after a successful execution, so a failed first target does not
	// suppress every later URL on that origin.
	originScoped              sync.Map
	options                   *types.Options
	executerOpts              *protocols.ExecutorOptions
	Callback                  func(*output.ResultEvent) // Executed on results
	templateExecutionCallback TemplateExecutionCallback
	planRun                   PlanRun
	resultHook                ResultHook
	Logger                    *gologger.Logger

	// A completion an execution held back because it produced interaction
	// traffic. The interactions arrive from the poll loop after the execution
	// returned, so the decision waits for them to drain.
	pendingCompletionsMu sync.Mutex
	pendingCompletions   []func()
	// interactionResultLost records that an interaction result never reached a
	// sink. A resume must then rerun the templates that produced interaction
	// traffic, so no held completion is committed.
	interactionResultLost atomic.Bool
}

// interactshRegistered reports how many interaction requests the scan has
// registered so far. An execution samples it before and after its work: an
// execution that registered nothing produced no interaction traffic and
// completes exactly as it always has.
func (e *Engine) interactshRegistered() int64 {
	if e == nil || e.executerOpts == nil || e.executerOpts.Interactsh == nil {
		return 0
	}
	return e.executerOpts.Interactsh.Registered()
}

// deferCompletion holds a completion decision until the scan's interactions have
// drained. The commit runs from CommitPendingCompletions, or never when an
// interaction result was lost.
func (e *Engine) deferCompletion(commit func()) {
	e.pendingCompletionsMu.Lock()
	e.pendingCompletions = append(e.pendingCompletions, commit)
	e.pendingCompletionsMu.Unlock()
}

// InteractionResultNotPersisted records that an interaction result never reached
// a sink. The target it belonged to stays resumable: every completion this scan
// held back is dropped instead of committed, so a resume reruns the templates
// that produced interaction traffic rather than only the affected target. The
// poll loop cannot say which execution owned the interaction, and an index from
// input to execution would cost memory on exactly the large scans it would help.
func (e *Engine) InteractionResultNotPersisted(input string) {
	e.interactionResultLost.Store(true)
	if e.Logger == nil {
		return
	}
	if input == "" {
		e.Logger.Warning().Msgf("An interaction result could not be written; the targets of this scan stay resumable")
		return
	}
	e.Logger.Warning().Msgf("Interaction result for %q could not be written; the targets of this scan stay resumable", input)
}

// CommitPendingCompletions settles the completions held back for interaction
// traffic. It runs once the interactsh client has closed and drained.
func (e *Engine) CommitPendingCompletions() {
	e.pendingCompletionsMu.Lock()
	held := e.pendingCompletions
	e.pendingCompletions = nil
	e.pendingCompletionsMu.Unlock()

	if e.interactionResultLost.Load() {
		return
	}
	for _, commit := range held {
		commit()
	}
}

// ResultHook observes the results of a template run on a target.
type ResultHook func(input *contextargs.MetaInput, results []*output.ResultEvent)

// SetResultHook makes the engine pass the results of every template run on a
// target to hook, in addition to writing them; nil removes it.
func (e *Engine) SetResultHook(hook ResultHook) {
	e.resultHook = hook
}

// New returns a new Engine instance
func New(options *types.Options) *Engine {
	engine := &Engine{
		options: options,
		Logger:  options.Logger,
	}
	engine.workPool = engine.GetWorkPool()
	return engine
}

func (e *Engine) GetWorkPoolConfig() WorkPoolConfig {
	config := WorkPoolConfig{
		InputConcurrency:         e.options.BulkSize,
		TypeConcurrency:          e.options.CurrentTemplateThreads(),
		HeadlessInputConcurrency: e.options.HeadlessBulkSize,
		HeadlessTypeConcurrency:  e.options.HeadlessTemplateThreads,
	}
	return config
}

// GetWorkPool returns a workpool from options
func (e *Engine) GetWorkPool() *WorkPool {
	return NewWorkPool(e.GetWorkPoolConfig())
}

// SetExecuterOptions sets the executer options for the engine. This is required
// before using the engine to perform any execution.
func (e *Engine) SetExecuterOptions(options *protocols.ExecutorOptions) {
	e.executerOpts = options
}

// SetTemplateExecutionCallback registers a callback for template execution lifecycle events.
func (e *Engine) SetTemplateExecutionCallback(callback TemplateExecutionCallback) {
	e.templateExecutionCallback = callback
}

func (e *Engine) templateExecutionStarted(template *templates.Template, target string) func(error) {
	if e.templateExecutionCallback == nil {
		return func(error) {}
	}
	event := TemplateExecutionEvent{
		TemplateID:   template.ID,
		TemplatePath: template.Path,
		Target:       target,
		State:        TemplateExecutionStarted,
	}
	e.templateExecutionCallback(event)
	return func(contextErr error) {
		event.State = TemplateExecutionFinished
		event.ContextErr = contextErr
		e.templateExecutionCallback(event)
	}
}

// ExecuterOptions returns protocols.ExecutorOptions for nuclei engine.
func (e *Engine) ExecuterOptions() *protocols.ExecutorOptions {
	return e.executerOpts
}

// WorkPool returns the worker pool for the engine
func (e *Engine) WorkPool() *WorkPool {
	return e.scanPool(context.Background(), e.workPool)
}

// scanPool refreshes a scan's pool against the engine's current concurrency
// settings and returns it. -c and -headc are scan settings, so a scan builds
// its own pool and every dispatch of that scan shares it; an engine can run
// several scans at once and none of them takes a slot of another's.
func (e *Engine) scanPool(ctx context.Context, pool *WorkPool) *WorkPool {
	// resize check point - nop if there are no changes
	pool.RefreshWithConfigContext(ctx, e.GetWorkPoolConfig())
	return pool
}
