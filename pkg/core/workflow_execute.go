package core

import (
	"fmt"
	"net/http/cookiejar"
	"sync"
	"sync/atomic"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	"github.com/projectdiscovery/nuclei/v3/pkg/workflows"
	syncutil "github.com/projectdiscovery/utils/sync"
)

const workflowStepExecutionError = "[%s] Could not execute workflow step: %s\n"

// executeWorkflow runs a workflow on an input and returns true or false
func (e *Engine) executeWorkflow(ctx *scan.ScanContext, w *workflows.Workflow) bool {
	results := &atomic.Bool{}

	// at this point we should be at the start root execution of a workflow tree, hence we create global shared instances
	workflowCookieJar, _ := cookiejar.New(nil)
	ctxArgs := contextargs.New(ctx.Context())
	ctxArgs.MetaInput = ctx.Input.MetaInput
	ctxArgs.CookieJar = workflowCookieJar

	// we can know the nesting level only at runtime, so the best we can do here is increase template threads by one unit in case it's equal to 1 to allow
	// at least one subtemplate to go through, which it's idempotent to one in-flight template as the parent one is in an idle state
	templateThreads := max(w.Options.Options.TemplateThreads, 1)
	if templateThreads == 1 {
		templateThreads++
	}

	swg := newPool(templateThreads)

	// Root steps run one after another, and each waits for its own branch
	// before it returns, so the tree is finished when the loop is.
	for _, template := range w.Workflows {
		if template == nil {
			continue
		}
		// A cancelled scan starts no further step. Each one would set up its own
		// context and report a step warning for work the operator stopped.
		if ctx.Context().Err() != nil {
			break
		}
		newCtx := scan.NewScanContext(ctx.Context(), ctx.Input.Clone())
		// Root steps do not own a waitgroup slot.
		err := e.runWorkflowStep(template, newCtx, results, swg, nil)
		if err != nil {
			gologger.Warning().Msgf(workflowStepExecutionError, template.Template, err)
		}
	}

	return results.Load()
}

// slotRelease returns a func that gives back one swg slot. It is safe to call
// from several goroutines and several times; only the first call releases.
func slotRelease(swg *syncutil.AdaptiveWaitGroup) func() {
	var once sync.Once
	return func() {
		once.Do(swg.Done)
	}
}

// runWorkflowStep runs a workflow step for the workflow. It executes the workflow
// in a recursive manner running all subtemplates and matchers.
//
// releaseSlot, when non-nil, releases the AdaptiveWaitGroup slot held by the
// goroutine that is running this step. It must be called before this step
// blocks on swg.AddWithContext for child steps; otherwise every in-flight
// parent can hold a slot while waiting for another, which deadlocks when the
// number of matching nested steps reaches TemplateThreads (see #8074).
//
//nolint:cyclop,funlen,gocognit // a step's executers, matchers and child steps share its match result and slot
func (e *Engine) runWorkflowStep(
	template *workflows.WorkflowTemplate, ctx *scan.ScanContext, results *atomic.Bool,
	swg *syncutil.AdaptiveWaitGroup, releaseSlot func(),
) error {
	if template == nil {
		return nil
	}
	// A step's branch finishes before the next step starts, so the next step
	// sees the cookies and host errors the branch left behind. Subtemplates in
	// one branch still run in parallel with each other.
	var children sync.WaitGroup
	defer children.Wait()

	var firstMatched bool
	// parentMatched records that the step's own template matched, which is what
	// runs the step's own subtemplates; firstMatched stays what the workflow
	// reports as its result.
	var parentMatched bool
	var err error
	var mainErr error
	matcherMode := template.ConfiguredMatchers || len(template.Matchers) > 0

	if !matcherMode {
		for _, executer := range template.Executers {
			if executer == nil || executer.Executer == nil {
				continue
			}
			e.syncWorkflowInputToTemplateCtx(executer, ctx.Input)
			executer.Options.Progress.AddToTotal(int64(executer.Executer.Requests()))

			// Don't print results with subtemplates, only print results on template.
			if len(template.Subtemplates) > 0 {
				ctx.OnResult = func(result *output.InternalWrappedEvent) {
					if result.OperatorsResult == nil {
						return
					}
					if len(result.Results) > 0 {
						firstMatched = true
					}

					if result.OperatorsResult != nil && result.OperatorsResult.Extracts != nil {
						setWorkflowExtracts(ctx.Input, result.OperatorsResult.Extracts)
					}
				}
				_, err = executer.Executer.ExecuteWithResults(ctx)
			} else {
				var matched bool
				matched, err = executer.Executer.Execute(ctx)
				if matched {
					firstMatched = true
				}
			}
			// Each request records its own result in the host errors cache. A
			// step can return nil when all its requests failed, and recording
			// that nil would clear the host after every step (#8177).
			if err != nil {
				if len(template.Executers) == 1 {
					mainErr = err
				} else {
					gologger.Warning().Msgf(workflowStepExecutionError, template.Template, err)
				}
				continue
			}
		}
	}
	if !matcherMode && len(template.Subtemplates) == 0 {
		results.CompareAndSwap(false, firstMatched)
	}
	if matcherMode && len(template.Matchers) > 0 {
		for _, executer := range template.Executers {
			if executer == nil || executer.Executer == nil {
				continue
			}
			e.syncWorkflowInputToTemplateCtx(executer, ctx.Input)
			executer.Options.Progress.AddToTotal(int64(executer.Executer.Requests()))

			ctx.OnResult = func(event *output.InternalWrappedEvent) {
				if event.OperatorsResult == nil {
					return
				}
				if len(event.Results) > 0 {
					parentMatched = true
				}

				if event.OperatorsResult.Extracts != nil {
					setWorkflowExtracts(ctx.Input, event.OperatorsResult.Extracts)
				}

				for _, matcher := range template.Matchers {
					if matcher == nil || !matcher.Match(event.OperatorsResult) {
						continue
					}

					// Free this step's slot before blocking on child acquires.
					if releaseSlot != nil {
						releaseSlot()
					}
					for _, subtemplate := range matcher.Subtemplates {
						if subtemplate == nil {
							continue
						}
						if err := swg.AddWithContext(ctx.Context()); err != nil {
							return
						}
						// The input is cloned here, on the goroutine that reports this
						// match, and not inside the child: a step reports one result
						// per response, so the next response would overwrite the
						// extracts of this one before the child read them, and the
						// subtemplate would see the values of whichever response
						// came last.
						subCtx := scan.NewScanContext(ctx.Context(), ctx.Input.Clone())
						// Protocols read these values from the template context, which
						// is keyed by template and target: without a scan of its own,
						// every child of this matcher would share one context and read
						// the value of whichever match merged into it last.
						subCtx.Input.MetaInput.SeparateScan()

						children.Go(func() {
							release := slotRelease(swg)
							defer release()

							stepErr := e.runWorkflowStep(subtemplate, subCtx, results, swg, release)
							if stepErr != nil {
								gologger.Warning().Msgf(workflowStepExecutionError, subtemplate.Template, stepErr)
							}
						})
					}
				}
			}
			_, err := executer.Executer.ExecuteWithResults(ctx)
			if err != nil {
				if len(template.Executers) == 1 {
					mainErr = err
				} else {
					gologger.Warning().Msgf(workflowStepExecutionError, template.Template, err)
				}
				continue
			}
		}
	}
	// A step's own subtemplates run when its template matched. Workflow
	// matchers only add their own subtemplates; they don't gate these.
	if len(template.Subtemplates) > 0 && (firstMatched || parentMatched) {
		// Free this step's slot before blocking on child acquires so nested
		// matching steps cannot exhaust TemplateThreads and deadlock (#8074).
		if releaseSlot != nil {
			releaseSlot()
		}
		for _, subtemplate := range template.Subtemplates {
			if subtemplate == nil {
				continue
			}
			if err := swg.AddWithContext(ctx.Context()); err != nil {
				return err
			}
			children.Go(func() {
				release := slotRelease(swg)
				defer release()

				// Clone the input: sibling subtemplates run in parallel and
				// write their extracts into it.
				subCtx := scan.NewScanContext(ctx.Context(), ctx.Input.Clone())
				subCtx.Input.MetaInput.SeparateScan()

				stepErr := e.runWorkflowStep(subtemplate, subCtx, results, swg, release)
				if stepErr != nil {
					gologger.Warning().Msgf(workflowStepExecutionError, subtemplate.Template, stepErr)
				}
			})
		}
	}
	return mainErr
}

func (e *Engine) syncWorkflowInputToTemplateCtx(executer *workflows.ProtocolExecuterPair, input *contextargs.Context) {
	if executer == nil || executer.Options == nil || input == nil || !input.HasArgs() {
		return
	}

	workflowValues := input.GetAll()
	if len(workflowValues) == 0 {
		return
	}

	executer.Options.GetTemplateCtx(input.MetaInput).Merge(workflowValues)
}

// setWorkflowExtracts propagates the extracts of a workflow step to the step
// input so the subtemplates started by that step resolve them the same way
// whether the step matched through an operator or through a workflow matcher:
//
//   - key: [item] => key: item
//   - key: [item_0, ..., item_n] => key0: item_0, ..., keyn: item_n, and the
//     original name keeps the full slice for further indexing.
//
// Extracts without values are skipped: a scalar cannot be rendered from them
// and there is nothing to index.
func setWorkflowExtracts(input *contextargs.Context, extracts map[string][]string) {
	if input == nil {
		return
	}
	for k, v := range extracts {
		switch len(v) {
		case 0:
			continue
		case 1:
			input.Set(k, v[0])
		default:
			for vIdx, vVal := range v {
				input.Set(fmt.Sprintf("%s%d", k, vIdx), vVal)
			}
			input.Set(k, v)
		}
	}
}
