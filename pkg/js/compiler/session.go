package compiler

import (
	"context"
	"fmt"
	"runtime"
	"runtime/debug"
	"time"

	"github.com/projectdiscovery/goja"
	"github.com/projectdiscovery/gologger"
	jsutils "github.com/projectdiscovery/nuclei/v3/pkg/js/utils"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
)

// sessionState represents the various states a session can be in during its lifecycle.
type sessionState uint8

const (
	sessionRunning sessionState = iota
	sessionCompleted
	sessionFailed
	sessionAbandoned
)

type gojaRunResult struct {
	result   goja.Value
	exported any
	success  bool
	err      error
}

// sessionConfig defines the configuration for a session, including the runtime,
// program, arguments, and lifecycle hooks for preparation, cleanup, and result
// finalization. It also includes callbacks for handling resource release and
// abandonment scenarios.
type sessionConfig struct {
	ctx     context.Context
	runtime *goja.Runtime
	program *goja.Program
	args    *ExecuteArgs
	opts    *ExecuteOptions

	prepareRuntime func(*goja.Runtime) error
	cleanupRuntime func(*goja.Runtime)
	finalizeResult func(*goja.Runtime, goja.Value) (goja.Value, error)

	returnRuntime        func(*goja.Runtime)
	releaseSlot          func()
	releaseAbandonedSlot func()
	onAbandon            func(error)
}

type savedGlobal struct {
	previous goja.Value
	bound    goja.Value
}

// session encapsulates the execution of a single JavaScript program, managing
// its lifecycle, including preparation, execution, and cleanup.
type session struct {
	config sessionConfig

	previousGlobals map[string]savedGlobal

	unhandledRejections map[*goja.Promise]goja.Value
	unhandledOrder      []*goja.Promise

	resultChan chan gojaRunResult
	state      sessionState

	commonPrepared bool
	commonCleaned  bool
	pathPrepared   bool
	pathCleaned    bool
}

func newSession(config sessionConfig) *session {
	if config.args == nil {
		config.args = NewExecuteArgs()
	}
	if config.opts == nil {
		config.opts = &ExecuteOptions{}
	}
	return &session{
		config:     config,
		resultChan: make(chan gojaRunResult, 1),
	}
}

func executeWithRuntime(ctx context.Context, runtime *goja.Runtime, p *goja.Program, args *ExecuteArgs, opts *ExecuteOptions, onOrphanExit func()) (goja.Value, error) {
	session := newSession(sessionConfig{
		ctx:                  ctx,
		runtime:              runtime,
		program:              p,
		args:                 args,
		opts:                 opts,
		releaseAbandonedSlot: onOrphanExit,
	})
	return session.run()
}

func (s *session) run() (goja.Value, error) {
	defer s.releaseAfterExit()
	// the execution runs on a global object of its own, in front of the globals
	// the runtime was created with, and the runtime's own globals are put back
	// before it is handed to anyone else. A runtime that was abandoned is left
	// alone: a goroutine is still running on it.
	if beginPooledRun(s.config.runtime) {
		defer func() {
			if s.state != sessionAbandoned {
				endPooledRun(s.config.runtime)
			}
		}()
	}
	defer s.cleanupPath()
	defer s.cleanupCommon()

	s.prepareCommon()
	if s.config.prepareRuntime != nil {
		s.pathPrepared = true
		if err := s.config.prepareRuntime(s.config.runtime); err != nil {
			s.state = sessionFailed
			return nil, err
		}
	}
	if s.config.opts.Callback != nil {
		if err := s.config.opts.Callback(s.config.runtime); err != nil {
			s.state = sessionFailed
			return nil, err
		}
	}

	s.start()
	result, err := s.wait()
	if err != nil {
		return nil, err
	}
	if result.err != nil {
		s.state = sessionFailed
		return nil, result.err
	}

	s.cleanupCommon()
	// the result was exported in the goroutine that ran the script, which is
	// the only place both the recover and the execution timeout cover it
	if s.config.opts != nil {
		s.config.opts.exportedResult = result.exported
		s.config.opts.resultSuccess = result.success
	}
	s.state = sessionCompleted
	return result.result, nil
}

// defineExecutionGlobal binds a name the execution reads as a global. It returns
// the stale lexical binding the binding overwrote, when there was one, and the
// bound value. The binding is an own property of the execution's global object
// rather than a plain Set, which refuses a name the runtime's globals already
// carry and are frozen: that is how an argument shadows a built-in such as
// to_json, and how a pooled runtime keeps its globals while an execution
// overrides one of them.
func defineExecutionGlobal(runtime *goja.Runtime, name string, value any) (savedGlobal, bool) {
	global := runtime.GlobalObject()
	if global == nil {
		return savedGlobal{}, false
	}
	jsValue := runtime.ToValue(value)
	enumerable := goja.FLAG_TRUE
	if name == globalThisName {
		enumerable = goja.FLAG_FALSE
	}
	if err := global.DefineDataProperty(name, jsValue, goja.FLAG_TRUE, goja.FLAG_TRUE, enumerable); err != nil {
		// A name the runtime's own scripts declared with var or function is not
		// configurable, so it cannot be redefined. Set writes it, which is how an
		// argument shadows such a built-in on a runtime that is not pooled.
		_ = runtime.Set(name, jsValue)
		return savedGlobal{}, false
	}
	// A top-level let binding a previous execution left in the runtime's stash
	// shadows the own property just defined. Set writes the stash binding, so it
	// still wins over that stale value and has to be restored in cleanup.
	resolved := readExecutionGlobal(runtime, name)
	if resolved == nil || resolved.StrictEquals(jsValue) {
		return savedGlobal{}, false
	}
	if err := runtime.Set(name, jsValue); err != nil {
		return savedGlobal{}, false
	}
	return savedGlobal{previous: resolved, bound: jsValue}, true
}

// readExecutionGlobal returns the value the runtime resolves name to, including
// a top-level lexical binding a previous execution left in its stash, or nil if
// there is none or it cannot be read.
func readExecutionGlobal(runtime *goja.Runtime, name string) (value goja.Value) {
	if ex := runtime.Try(func() {
		value = runtime.Get(name)
	}); ex != nil {
		return nil
	}
	return value
}

func (s *session) rememberPreviousGlobal(name string, saved savedGlobal, ok bool) {
	if !ok {
		return
	}
	if s.previousGlobals == nil {
		s.previousGlobals = make(map[string]savedGlobal)
	}
	if _, exists := s.previousGlobals[name]; !exists {
		s.previousGlobals[name] = saved
	}
}

func (s *session) prepareCommon() {
	s.commonPrepared = true

	s.config.runtime.ClearInterrupt()
	s.config.runtime.SetPromiseRejectionTracker(s.trackPromiseRejection)
	saved, ok := defineExecutionGlobal(s.config.runtime, "template", s.config.args.TemplateCtx)
	s.rememberPreviousGlobal("template", saved, ok)
	for k, v := range s.config.args.Args {
		saved, ok := defineExecutionGlobal(s.config.runtime, k, v)
		s.rememberPreviousGlobal(k, saved, ok)
	}

	executionCtx := s.config.ctx
	if s.config.opts.TimeoutVariants != nil {
		s.config.runtime.SetContextValue("timeoutVariants", s.config.opts.TimeoutVariants)
		executionCtx = context.WithValue(executionCtx, "timeoutVariants", s.config.opts.TimeoutVariants) //nolint:staticcheck
	}
	if s.config.opts.ProxyURL != "" {
		s.config.runtime.SetContextValue("proxyURL", s.config.opts.ProxyURL)
		executionCtx = context.WithValue(executionCtx, "proxyURL", s.config.opts.ProxyURL) //nolint:staticcheck
	}
	if len(s.config.opts.CustomHeaders) > 0 {
		headers := append([]string(nil), s.config.opts.CustomHeaders...)
		s.config.runtime.SetContextValue("customHeaders", headers)
		executionCtx = context.WithValue(executionCtx, "customHeaders", headers) //nolint:staticcheck
	}
	s.config.runtime.SetContextValue("executionId", s.config.opts.ExecutionId)
	// libraries build javascript values (e.g. Uint8Array) for the calling runtime
	s.config.runtime.SetContextValue(jsutils.RuntimeContextKey, s.config.runtime)
	s.config.runtime.SetContextValue("ctx", executionCtx)
	// Go calls derive their context from this, so the execution timeout also
	// cancels a library call in flight instead of leaving it running
	s.config.runtime.SetContext(executionCtx)
	enableRequire(s.config.runtime)
}

func (s *session) start() {
	go func() {
		defer func() {
			if r := recover(); r != nil {
				if _, isRuntimeFailure := r.(runtime.Error); isRuntimeFailure {
					// a Go failure in nuclei or in a library the script called:
					// its stack is the only thing that names the place
					gologger.Debug().Msgf("javascript runtime panic: %v\n%s", r, debug.Stack())
				}
				s.resultChan <- gojaRunResult{err: protocolstate.ScriptError(r)}
			}
		}()

		result, err := protocolstate.RunProgram(s.config.runtime, s.config.program)
		if err == nil {
			// A script may end on a promise, or leave a rejected one behind
			// when its value is discarded (the IIFE mode used by pooled
			// scripts does this). goja drains its job queue before the run
			// returns, so settle the returned promise and report any
			// rejection no handler observed.
			result, err = s.settleResult(result)
		}
		if err == nil && s.config.finalizeResult != nil {
			result, err = s.config.finalizeResult(s.config.runtime, result)
		}
		if err != nil {
			// the text of a script's own error is read here, in the goroutine
			// that ran the script: rendering it runs the script's toString, and
			// only this goroutine's recover covers that
			s.resultChan <- gojaRunResult{result: result, err: protocolstate.ScriptError(err)}
			return
		}
		// The value the script returned is read here, before the run is
		// reported as finished: exporting it runs the script's getters, which
		// is script code that can throw, recurse without end or loop forever,
		// and this goroutine is the only place the recover above and the
		// interrupt wait raises both cover.
		var exported any
		var success bool
		if result != nil {
			exported, success = result.Export(), result.ToBoolean()
		}
		s.resultChan <- gojaRunResult{result: result, exported: exported, success: success}
	}()
}

func (s *session) settleResult(value goja.Value) (goja.Value, error) {
	settled, err := settleScriptResult(s.config.runtime, value)
	if err != nil {
		return nil, err
	}
	if reason, ok := s.unhandledRejection(); ok {
		return nil, rejectedPromiseError(s.config.runtime, reason)
	}
	return settled, nil
}

func (s *session) wait() (gojaRunResult, error) {
	select {
	case <-s.config.ctx.Done():
		contextErr := s.config.ctx.Err()
		s.config.runtime.Interrupt(contextErr)

		timer := time.NewTimer(time.Second)
		defer timer.Stop()

		select {
		case result := <-s.resultChan:
			return result, nil
		case <-timer.C:
			return gojaRunResult{}, s.abandon(contextErr)
		}
	case result := <-s.resultChan:
		return result, nil
	}
}

func (s *session) abandon(contextErr error) error {
	s.state = sessionAbandoned
	err := fmt.Errorf("%w: %w", errRuntimeTerminationTimeout, contextErr)
	if s.config.releaseAbandonedSlot != nil {
		resultChan := s.resultChan
		releaseAbandonedSlot := s.config.releaseAbandonedSlot
		go func() {
			<-resultChan
			releaseAbandonedSlot()
		}()
	}
	if s.config.onAbandon != nil {
		s.config.onAbandon(err)
	}
	return err
}

func (s *session) cleanupCommon() {
	if s.state == sessionAbandoned || !s.commonPrepared || s.commonCleaned {
		return
	}
	s.commonCleaned = true
	s.config.runtime.SetPromiseRejectionTracker(nil)

	for name, saved := range s.previousGlobals {
		// restore only a stale lexical binding the argument still holds: a
		// binding the script wrote keeps its value, and the argument value is
		// compared instead of Set on a script-defined property so no setter runs.
		current := readExecutionGlobal(s.config.runtime, name)
		if current == nil || !current.StrictEquals(saved.bound) {
			continue
		}
		_ = s.config.runtime.Set(name, saved.previous)
	}
	_ = s.config.runtime.GlobalObject().Delete("template")
	for k := range s.config.args.Args {
		_ = s.config.runtime.GlobalObject().Delete(k)
	}
	if s.config.opts.Cleanup != nil {
		s.config.opts.Cleanup(s.config.runtime)
	}
	s.config.runtime.RemoveContextValue("executionId")
	s.config.runtime.RemoveContextValue(jsutils.RuntimeContextKey)
	s.config.runtime.RemoveContextValue("ctx")
	s.config.runtime.SetContext(context.TODO())
	s.config.runtime.RemoveContextValue("timeoutVariants")
	s.config.runtime.RemoveContextValue("proxyURL")
	s.config.runtime.RemoveContextValue("customHeaders")
}

func (s *session) trackPromiseRejection(promise *goja.Promise, operation goja.PromiseRejectionOperation) {
	switch operation {
	case goja.PromiseRejectionReject:
		if s.unhandledRejections == nil {
			s.unhandledRejections = make(map[*goja.Promise]goja.Value)
		}
		if _, exists := s.unhandledRejections[promise]; !exists {
			s.unhandledRejections[promise] = promise.Result()
			s.unhandledOrder = append(s.unhandledOrder, promise)
		}
	case goja.PromiseRejectionHandle:
		delete(s.unhandledRejections, promise)
		for i, ordered := range s.unhandledOrder {
			if ordered == promise {
				copy(s.unhandledOrder[i:], s.unhandledOrder[i+1:])
				s.unhandledOrder[len(s.unhandledOrder)-1] = nil
				s.unhandledOrder = s.unhandledOrder[:len(s.unhandledOrder)-1]
				break
			}
		}
	}
}

// unhandledRejection returns the reason of the first rejected promise the
// script never attached a handler to, if any.
func (s *session) unhandledRejection() (goja.Value, bool) {
	for _, promise := range s.unhandledOrder {
		if reason, ok := s.unhandledRejections[promise]; ok {
			return reason, true
		}
	}
	return nil, false
}

func (s *session) cleanupPath() {
	if s.state == sessionAbandoned || !s.pathPrepared || s.pathCleaned {
		return
	}
	s.pathCleaned = true
	if s.config.cleanupRuntime != nil {
		s.config.cleanupRuntime(s.config.runtime)
	}
}

func (s *session) releaseAfterExit() {
	if s.state == sessionAbandoned {
		return
	}
	if s.config.returnRuntime != nil {
		s.config.returnRuntime(s.config.runtime)
	}
	if s.config.releaseSlot != nil {
		s.config.releaseSlot()
	}
}
