package core

import (
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/url"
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

// trackingCookieJar wraps an http.CookieJar and records whether any workflow
// step has stored cookies into the shared jar.
type trackingCookieJar struct {
	base  http.CookieJar
	dirty atomic.Bool
}

func (t *trackingCookieJar) SetCookies(u *url.URL, cookies []*http.Cookie) {
	if len(cookies) > 0 {
		t.dirty.Store(true)
	}
	t.base.SetCookies(u, cookies)
}

func (t *trackingCookieJar) Cookies(u *url.URL) []*http.Cookie {
	return t.base.Cookies(u)
}

func hasInputCookies(input *contextargs.Context) bool {
	if input == nil {
		return false
	}
	jar := input.ActiveCookieJar()
	if jar == nil {
		return false
	}
	if tracker, ok := jar.(*trackingCookieJar); ok && tracker.dirty.Load() {
		return true
	}
	if input.MetaInput == nil || input.MetaInput.Input == "" {
		return false
	}
	u, err := url.Parse(input.MetaInput.Input)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return false
	}
	if len(jar.Cookies(u)) > 0 {
		return true
	}
	rootURL := &url.URL{Scheme: u.Scheme, Host: u.Host, Path: "/"}
	return len(jar.Cookies(rootURL)) > 0
}

// executeWorkflow runs a workflow on an input and returns true or false
func (e *Engine) executeWorkflow(ctx *scan.ScanContext, w *workflows.Workflow) bool {
	results := &atomic.Bool{}

	// at this point we should be at the start root execution of a workflow tree, hence we create global shared instances
	workflowCookieJar, _ := cookiejar.New(nil)
	ctxArgs := contextargs.New(ctx.Context())
	ctxArgs.MetaInput = ctx.Input.MetaInput
	ctxArgs.CookieJar = workflowCookieJar

	baseInput := ctx.Input
	if baseInput != nil {
		baseInput = baseInput.Clone()
		if activeJar := baseInput.ActiveCookieJar(); activeJar != nil {
			if _, ok := activeJar.(*trackingCookieJar); !ok {
				baseInput.SetActiveCookieJar(&trackingCookieJar{base: activeJar})
			}
		} else {
			baseJar := baseInput.CookieJar
			if baseJar == nil {
				baseJar, _ = cookiejar.New(nil)
			}
			baseInput.SetActiveCookieJar(&trackingCookieJar{base: baseJar})
		}
	}

	// we can know the nesting level only at runtime, so the best we can do here is increase template threads by one unit in case it's equal to 1 to allow
	// at least one subtemplate to go through, which it's idempotent to one in-flight template as the parent one is in an idle state
	templateThreads := max(w.Options.Options.TemplateThreads, 1)
	if templateThreads == 1 {
		templateThreads++
	}

	swg := newPool(templateThreads)
	// pending tracks every started step until it returns. swg only limits
	// concurrency and its slots can be released early, so completion is
	// tracked here instead.
	var pending sync.WaitGroup

	for _, template := range w.Workflows {
		if template == nil {
			continue
		}
		newCtx := scan.NewScanContext(ctx.Context(), baseInput.Clone())
		// Root steps do not own a waitgroup slot.
		err := e.runWorkflowStep(template, newCtx, results, swg, &pending, nil)
		if err != nil {
			gologger.Warning().Msgf(workflowStepExecutionError, template.Template, err)
		}
	}

	pending.Wait()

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
// pending is incremented for every child step before it starts, and each child
// calls Done when it returns, so the root can wait for the whole tree.
//
//nolint:cyclop,funlen,gocognit // a step's executers, matchers and child steps share its match result and slot
func (e *Engine) runWorkflowStep(
	template *workflows.WorkflowTemplate, ctx *scan.ScanContext, results *atomic.Bool,
	swg *syncutil.AdaptiveWaitGroup, pending *sync.WaitGroup, releaseSlot func(),
) error {
	if template == nil {
		return nil
	}
	var firstMatched bool
	var err error
	var mainErr error
	matcherMode := template.ConfiguredMatchers || len(template.Matchers) > 0

	if !matcherMode {
		for _, executer := range template.Executers {
			if executer == nil || executer.Executer == nil {
				continue
			}
			// Only a leaf step without workflow-provided variables or session
			// cookies writes its own results and depends solely on the target
			// origin. A step with children must run for every input so its
			// children are scheduled, and a step receiving upstream workflow
			// extracts or cookies may render different requests per input.
			// Namespace workflow keys separately from standalone template runs
			// so a standalone execution cannot settle a workflow step's origin.
			isLeaf := len(template.Subtemplates) == 0
			hasWorkflowArgs := ctx.Input != nil && ctx.Input.HasArgs()
			hasWorkflowCookies := hasInputCookies(ctx.Input)
			finishOrigin, runOrigin := e.claimOriginScopedKey("workflow\x00"+executer.TemplateID, executer.OriginScoped && isLeaf && !hasWorkflowArgs && !hasWorkflowCookies, ctx.Input.MetaInput)
			if !runOrigin {
				continue
			}

			err = func() (execErr error) {
				var scanErrBefore string
				if prevErr := ctx.GenerateErrorMessage(); prevErr != nil {
					scanErrBefore = prevErr.Error()
				}
				defer func() {
					var scanErrAfter string
					if curErr := ctx.GenerateErrorMessage(); curErr != nil {
						scanErrAfter = curErr.Error()
					}
					finishOrigin(execErr == nil && scanErrAfter == scanErrBefore && !hasInputCookies(ctx.Input))
				}()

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
					_, execErr = executer.Executer.ExecuteWithResults(ctx)
				} else {
					var matched bool
					matched, execErr = executer.Executer.Execute(ctx)
					if matched {
						firstMatched = true
					}
				}
				return execErr
			}()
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
						pending.Add(1)

						go func(subtemplate *workflows.WorkflowTemplate) {
							defer pending.Done()
							release := slotRelease(swg)
							defer release()

							// create a new context with the same input but with unset callbacks
							// clone the Input so that other parallel executions won't overwrite the shared variables when subsequent templates are running
							subCtx := scan.NewScanContext(ctx.Context(), ctx.Input.Clone())

							stepErr := e.runWorkflowStep(subtemplate, subCtx, results, swg, pending, release)
							if stepErr != nil {
								gologger.Warning().Msgf(workflowStepExecutionError, subtemplate.Template, stepErr)
							}
						}(subtemplate)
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
		return mainErr
	}
	if len(template.Subtemplates) > 0 && firstMatched {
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
			pending.Add(1)

			go func(template *workflows.WorkflowTemplate) {
				defer pending.Done()
				release := slotRelease(swg)
				defer release()

				// create a new context with the same input but with unset callbacks
				subCtx := scan.NewScanContext(ctx.Context(), ctx.Input.Clone())

				stepErr := e.runWorkflowStep(template, subCtx, results, swg, pending, release)
				if stepErr != nil {
					gologger.Warning().Msgf(workflowStepExecutionError, template.Template, stepErr)
				}
			}(subtemplate)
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
