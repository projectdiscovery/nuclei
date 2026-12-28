package flow

//nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
import (
	"errors"
	"fmt"
	"sync/atomic"

	"github.com/projectdiscovery/goja"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hosterrorscache"
	"github.com/projectdiscovery/nuclei/v3/pkg/tmplexec/utils"
	"github.com/projectdiscovery/utils/errkit"
	mapsutil "github.com/projectdiscovery/utils/maps"
)

// contains all internal/unexported methods of flow

// noteInteractshUnavailable records that a request of the template could not run
// for want of an interaction URL, unless the user turned interactsh off (-ni):
// then it is what they asked for.
func (f *FlowExecutor) noteInteractshUnavailable(err error) {
	if f.options.Options == nil || !f.options.Options.NoInteractsh {
		utils.NoteInteractshUnavailable(f.options.TemplateID, err)
	}
}

// requestExecutor executes a protocol/request and returns true if any matcher was found
func (f *FlowExecutor) requestExecutor(runtime *goja.Runtime, reqMap mapsutil.Map[string, protocols.Request], opts *ProtoOptions) bool {
	defer func() {
		// evaluate all variables after execution of each protocol
		scope := f.options.NewVariablesScope()
		f.options.AddTemplateCtxToVariablesScope(f.ctx.Input.MetaInput, scope)
		evaluation := f.options.Variables.EvaluateScope(scope)
		f.options.GetTemplateCtx(f.ctx.Input.MetaInput).Merge(evaluation.Values) // merge all variables into template context
		f.options.GetTemplateCtx(f.ctx.Input.MetaInput).MergeTemplateVariables(evaluation.TemplateValues)

		// to avoid polling update template variables everytime we execute a protocol
		m := f.options.GetTemplateCtx(f.ctx.Input.MetaInput).GetAll()
		_ = runtime.Set("template", m)
	}()
	matcherStatus := &atomic.Bool{} // due to interactsh matcher polling logic this needs to be atomic bool
	// stop-at-first-match: once any request of this flow matched, remaining
	// protocol calls for this target become no-ops (matched is per-executor
	// and one executor serves exactly one target)
	shouldStop := func() bool {
		return f.matched.Load() && (f.options.StopAtFirstMatch || f.options.Options.StopAtFirstMatch)
	}
	if shouldStop() {
		return true
	}
	// if no id is passed execute all requests in sequence
	if len(opts.reqIDS) == 0 {
		// execution logic for http()/dns() etc
		for index := range f.allProtocols[opts.protoName] {
			if f.ctx.Context().Err() != nil {
				return matcherStatus.Load()
			}
			req := f.allProtocols[opts.protoName][index]
			err := f.runner.Run(f.ctx, req, f.requestValues(req), f.protocolResultCallback(req, matcherStatus, opts))
			// a flow template does not go through LogRequestError, and the loop
			// that runs every block of a protocol is the common case: without
			// this, a template using http() reports nothing when it could not run
			f.noteInteractshUnavailable(err)
			if errors.Is(err, utils.ErrNoInput) {
				// this block has nothing to send for this target; the requests
				// after it still run, and the scan still records the block it
				// could not run, as it did when this ended the flow
				f.ctx.LogError(fmt.Errorf("failed to transform input for protocol %s", req.Type()))
				continue
			}

			if f.logUnresponsiveSkip(err) {
				if shouldStop() {
					return true
				}
				continue
			}
			if err != nil {
				// save all errors in a map with id as key
				// its less likely that there will be race condition but just in case
				id := req.GetID()
				if id == "" {
					id, _ = reqMap.GetKeyWithValue(req)
				}
				if storeErr := f.allErrs.Set(opts.protoName+":"+id, err); storeErr != nil {
					f.ctx.LogError(fmt.Errorf("failed to store flow runtime errors got %v", storeErr))
				}
				if f.ctx.Context().Err() != nil {
					return matcherStatus.Load()
				}
				// the remaining requests of the group still run, as they do in
				// the id form below: a failed request is logged, and the next one
				// may go elsewhere and emit its events (#5995)
			}
			if shouldStop() {
				return true
			}
		}
		return matcherStatus.Load()
	}

	// execution logic for http("0") or http("get-aws-vpcs")
	for _, id := range opts.reqIDS {
		if shouldStop() {
			return true
		}
		req, ok := reqMap[id]
		if !ok {
			f.ctx.LogError(fmt.Errorf("[%v] invalid request id '%s' provided", f.options.TemplateID, id))
			// compile error
			if err := f.allErrs.Set(opts.protoName+":"+id, errkit.Newf("[%s] invalid request id '%s' provided", f.options.TemplateID, id)); err != nil {
				f.ctx.LogError(fmt.Errorf("failed to store flow runtime errors got %v", err))
			}
			return matcherStatus.Load()
		}
		err := f.runner.Run(f.ctx, req, f.requestValues(req), f.protocolResultCallback(req, matcherStatus, opts))
		// a flow template does not go through LogRequestError, so the report of a
		// template that could not run for want of an interaction URL is recorded here
		f.noteInteractshUnavailable(err)
		if errors.Is(err, utils.ErrNoInput) {
			// this block has nothing to send for this target; the next id still
			// runs, and the scan still records the block it could not run, as it
			// did when this ended the flow
			f.ctx.LogError(fmt.Errorf("failed to transform input for protocol %s", req.Type()))
			continue
		}

		if f.logUnresponsiveSkip(err) {
			continue
		}
		if err != nil {
			index := id
			err = f.allErrs.Set(opts.protoName+":"+index, err)
			if err != nil {
				f.ctx.LogError(fmt.Errorf("failed to store flow runtime errors got %v", err))
			}
		}
	}
	return matcherStatus.Load()
}

// logUnresponsiveSkip logs err on the scan and returns true when it says a
// request was not sent because its address is unresponsive. That is no failure
// of the flow: the event reports it, and the engine has no error to warn about,
// as for a target it skips itself.
func (f *FlowExecutor) logUnresponsiveSkip(err error) bool {
	if !errors.Is(err, hosterrorscache.ErrUnresponsiveHost) {
		return false
	}

	f.ctx.LogError(err)

	return true
}

// protocolResultCallback returns a callback that is executed
// after execution of each protocol request
func (f *FlowExecutor) protocolResultCallback(req protocols.Request, matcherStatus *atomic.Bool, _ *ProtoOptions) func(result *output.InternalWrappedEvent) {
	return func(result *output.InternalWrappedEvent) {
		if result != nil {
			// Note: flow specific implicit behaviours should be handled here
			// before logging the event
			f.ctx.LogEvent(result)
			// a global matcher reports its own result for this response, it says
			// nothing about whether the request of this template matched
			if result.IsGlobalMatch() {
				return
			}
			// export dynamic values from operators (i.e internal:true)
			// add add it to template context
			// this is a conflicting behaviour with iterate-all
			if result.HasOperatorResult() {
				f.results.CompareAndSwap(false, true)
				if utils.IsOutputMatch(result) {
					f.matched.CompareAndSwap(false, true)
				}
				// this is to handle case where there is any operator result (matcher or extractor)
				matcherStatus.CompareAndSwap(false, result.OperatorsResult.Matched)
				if !result.OperatorsResult.Matched && !hasMatchers(req.GetCompiledOperators()) {
					// if matcher status is false . check if template/request contains any matcher at all
					// if it does then we need to set matcher status to true
					matcherStatus.CompareAndSwap(false, true)
				}
				if len(result.OperatorsResult.DynamicValues) > 0 {
					for k, v := range result.OperatorsResult.DynamicValues {
						// the key is tracked either way: a request renders a
						// single value, and for a list requestValues takes the
						// first match while the context keeps the list for the
						// script to iterate
						f.addFlattenKey(k)
						// if length of v is 1 then remove slice and convert it to single value
						if len(v) == 1 {
							// flatten and convert it to string
							f.options.GetTemplateCtx(f.ctx.Input.MetaInput).Set(k, v[0])
						} else {
							// keep it as slice
							f.options.GetTemplateCtx(f.ctx.Input.MetaInput).Set(k, v)
						}
					}
				}
			} else if !result.HasOperatorResult() && !hasOperators(req.GetCompiledOperators()) {
				// this is to handle case where there are no operator result and there was no matcher in operators
				// if matcher status is false . check if template/request contains any matcher at all
				// if it does then we need to set matcher status to true
				matcherStatus.CompareAndSwap(false, true)
			}
		}
	}
}
