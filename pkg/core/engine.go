package core

import (
	"context"
	"sync"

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
}

// InteractionResultNotPersisted records that an interaction result never reached
// a sink. The interaction arrives from the poll loop after the request that
// registered it returned, so the target it belonged to is reopened here: the
// entry goes back in flight and stops being complete, and the next resume runs
// that target again instead of skipping a finding that was never written.
// Every other entry keeps the completion it earned, so a scan with one lost
// interaction does not rerun the templates that never sent OOB traffic.
func (e *Engine) InteractionResultNotPersisted(input string, owner *contextargs.InteractionOwner) {
	reopened := e.reopenResumeTarget(owner)
	if e.Logger == nil {
		return
	}
	if !reopened {
		if input == "" {
			e.Logger.Warning().Msgf("An interaction result could not be written; no progress is saved for the execution that produced it")
			return
		}
		e.Logger.Warning().Msgf("Interaction result for %q could not be written; no progress is saved for the execution that produced it", input)
		return
	}
	if input == "" {
		e.Logger.Warning().Msgf("An interaction result could not be written; the target that produced it stays resumable")
		return
	}
	e.Logger.Warning().Msgf("Interaction result for %q could not be written; that target stays resumable", input)
}

// reopenResumeTarget puts the target of an execution whose interaction result
// was not written back in flight, and clears the completion of its entry, which
// is what makes the next resume run that target instead of skipping the entry.
// It reports whether there was progress to reopen: an execution the scan does
// not save progress for, such as a self-contained template, has none.
func (e *Engine) reopenResumeTarget(owner *contextargs.InteractionOwner) bool {
	if owner == nil || owner.ResumeKey == "" || e.executerOpts == nil || e.executerOpts.ResumeCfg == nil {
		return false
	}
	cfg := e.executerOpts.ResumeCfg

	cfg.Lock()
	info, _ := resumeInfoLocked(cfg, owner.ResumeKey)
	cfg.Unlock()

	info.ReopenTarget(owner.Index)

	return true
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
