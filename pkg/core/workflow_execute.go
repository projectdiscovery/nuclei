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
	tracker, ok := jar.(*trackingCookieJar)
	if !ok {
		// An unwrapped jar cannot be inspected across arbitrary redirect or
		// subdomain hosts; fail closed rather than skipping a cookie-dependent step.
		return true
	}
	return tracker.dirty.Load()
}

// executeWorkflow runs a workflow on an input and returns true or false
func (e *Engine) executeWorkflow(ctx *scan.ScanContext, w *workflows.Workflow) bool {
	results := &atomic.Bool{}

	// at this point we should be at the start root execution of a workflow tree, hence we create global shared instances
	workflowCookieJar, _ := cookiejar.New(nil)
	ctxArgs := contextargs.New(ctx.Context())
	ctxArgs.MetaInput = ctx.Input.MetaInput
	ctxArgs.CookieJar = workflowCookieJar

	var trackedJar *trackingCookieJar
	if ctx.Input != nil {
		if activeJar := ctx.Input.ActiveCookieJar(); activeJar != nil {
			if existing, ok := activeJar.(*trackingCookieJar); ok {
				trackedJar = existing
			} else {
				trackedJar = &trackingCookieJar{base: activeJar}
			}
		} else {
			baseJar := ctx.Input.CookieJar
			if baseJar == nil {
				baseJar, _ = cookiejar.New(nil)
			}
			trackedJar = &trackingCookieJar{base: baseJar}
		}
	}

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
		hasWorkflowVars := ctx.Input != nil && ctx.Input.HasArgs()
		stepInput := ctx.Input.Clone()
		if trackedJar != nil {
			stepInput.SetActiveCookieJar(trackedJar)
		}
		newCtx := scan.NewScanContext(ctx.Context(), stepInput)
		extracted := newStepExtracts()
		// Root steps do not own a waitgroup slot.
		err := e.runWorkflowStep(template, newCtx, results, swg, nil, extracted, hasWorkflowVars)
		if err != nil {
			gologger.Warning().Msgf(workflowStepExecutionError, template.Template, err)
		}
		promoteStepExtracts(ctx.Input, extracted)
	}

	return results.Load()
}

// promoteStepExtracts carries what a step extracted into the workflow store: a
// later step references those names, and the workflow shares one execution
// environment. Only what the step extracted is carried, not every key its input
// holds: a protocol also writes things like the resolved base URL into that
// input, and those belong to the step that sent the request, not to the store
// every later step reads.
func promoteStepExtracts(shared *contextargs.Context, extracted *stepExtracts) {
	written := extracted.snapshot()
	var staleAliases []string
	for key, value := range written {
		staleAliases = append(staleAliases, staleExtractAliases(shared, key, value)...)
	}
	shared.ReplaceValues(written, staleAliases)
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
// extracted records the values this step wrote into its own input, which is what
// the workflow store receives when the step returns.
//
//nolint:cyclop,funlen,gocognit // a step's executers, matchers and child steps share its match result and slot
func (e *Engine) runWorkflowStep(
	template *workflows.WorkflowTemplate, ctx *scan.ScanContext, results *atomic.Bool,
	swg *syncutil.AdaptiveWaitGroup, releaseSlot func(),
	extracted *stepExtracts, hasWorkflowVars bool,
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
	var stepProducedExtracts bool
	var err error
	var mainErr error
	matcherMode := template.ConfiguredMatchers || len(template.Matchers) > 0

	if !matcherMode {
		for _, executer := range template.Executers {
			if executer == nil || executer.Executer == nil {
				continue
			}
			// Only a leaf step without extractors, workflow-provided variables,
			// or session cookies writes its own results and depends solely on
			// the target origin. A step with children must run for every input
			// so its children are scheduled, a leaf with extractors must run so
			// its extracts are promoted to subsequent root steps, and a step
			// receiving upstream workflow extracts or cookies may render
			// different requests per input. Namespace workflow keys separately
			// from standalone template runs so a standalone execution cannot
			// settle a workflow step's origin.
			isLeaf := len(template.Subtemplates) == 0
			hasWorkflowCookies := hasInputCookies(ctx.Input)
			claimable := executer.OriginScoped && isLeaf && !executer.HasExtractors && !hasWorkflowVars && !hasWorkflowCookies
			finishOrigin, runOrigin := e.claimOriginScopedKey(ctx.Context(), "workflow\x00"+executer.TemplateID, claimable, ctx.Input.MetaInput)
			if !runOrigin {
				continue
			}

			err = func() (execErr error) {
				errCountBefore := ctx.ErrorCount()
				defer func() {
					finishOrigin(execErr == nil && ctx.ErrorCount() == errCountBefore && ctx.Context().Err() == nil && !hasInputCookies(ctx.Input))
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
							written := setWorkflowExtracts(ctx.Input, result.OperatorsResult.Extracts)
							if len(written) > 0 {
								stepProducedExtracts = true
							}
							extracted.record(written)
						}
					}
					_, execErr = executer.Executer.ExecuteWithResults(ctx)
				} else {
					// The extracts of a step belong to the workflow, not only to the
					// step's subtemplates: a later step referencing one of them reads
					// it from the step input.
					ctx.OnResult = func(result *output.InternalWrappedEvent) {
						if result == nil || result.OperatorsResult == nil || result.OperatorsResult.Extracts == nil {
							return
						}
						written := setWorkflowExtracts(ctx.Input, result.OperatorsResult.Extracts)
						if len(written) > 0 {
							stepProducedExtracts = true
						}
						extracted.record(written)
					}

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
				if len(event.Results) > 0 {
					parentMatched = true
				}

				if event.OperatorsResult.Extracts != nil {
					written := setWorkflowExtracts(ctx.Input, event.OperatorsResult.Extracts)
					if len(written) > 0 {
						stepProducedExtracts = true
					}
					extracted.record(written)
				}

				for _, matcher := range template.Matchers {
					if matcher == nil || !matcher.Match(event.OperatorsResult) {
						continue
					}

					// Free this step's slot before blocking on child acquires.
					if releaseSlot != nil {
						releaseSlot()
					}
					childHasWorkflowVars := hasWorkflowVars || stepProducedExtracts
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

							// A subtemplate's extracts stay in its own input: the
							// workflow store receives the extracts of the step the
							// workflow declares, and a child that recorded into this
							// step's tracker would leak them to the next step, with
							// the value depending on whether the child finished first.
							stepErr := e.runWorkflowStep(subtemplate, subCtx, results, swg, release, nil, childHasWorkflowVars)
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
		childHasWorkflowVars := hasWorkflowVars || stepProducedExtracts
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

				// The child keeps its extracts in its cloned input, as above.
				stepErr := e.runWorkflowStep(subtemplate, subCtx, results, swg, release, nil, childHasWorkflowVars)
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
// It returns the values it wrote, which the step hands to the workflow store.
func setWorkflowExtracts(input *contextargs.Context, extracts map[string][]string) map[string]interface{} {
	if input == nil {
		return nil
	}
	written := make(map[string]interface{}, len(extracts))
	for k, v := range extracts {
		switch len(v) {
		case 0:
			continue
		case 1:
			input.Set(k, v[0])
			written[k] = v[0]
		default:
			for vIdx, vVal := range v {
				alias := fmt.Sprintf("%s%d", k, vIdx)
				input.Set(alias, vVal)
				written[alias] = vVal
			}
			input.Set(k, v)
			written[k] = v
		}
	}
	return written
}

// stepExtracts records what a step wrote into its own input. The workflow store
// receives these values and nothing else from that input.
type stepExtracts struct {
	mu     sync.Mutex
	values map[string]interface{}
	// aliasOwner names the extract that wrote each numeric alias, so a value
	// that replaces another one prunes only the aliases it left behind and not
	// an extract of that name written after it.
	aliasOwner map[string]string
}

func newStepExtracts() *stepExtracts {
	return &stepExtracts{values: make(map[string]interface{}), aliasOwner: make(map[string]string)}
}

func (s *stepExtracts) record(written map[string]interface{}) {
	if s == nil || len(written) == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// the aliases this call writes and the extract each one belongs to
	aliases := make(map[string]string, len(written))
	for key, value := range written {
		values, ok := value.([]string)
		if !ok {
			continue
		}
		for index := range values {
			aliases[fmt.Sprintf("%s%d", key, index)] = key
		}
	}
	for key, value := range written {
		s.pruneAliases(key, value)
	}
	for key, value := range written {
		s.values[key] = value
		s.aliasOwner[key] = key
		if owner, ok := aliases[key]; ok {
			s.aliasOwner[key] = owner
		}
	}
}

// pruneAliases drops the numeric aliases an earlier record of key left in the
// tracker and this value does not cover. A step can record the same extract
// twice (two executers, two requests): the second write of paths: [gamma] must
// not leave paths1 from the earlier paths: [alpha, beta] behind, or promotion
// publishes a value the workflow no longer holds. An alias another extract has
// written since then belongs to that extract and stays.
func (s *stepExtracts) pruneAliases(key string, value interface{}) {
	previous, ok := s.values[key]
	if !ok {
		return
	}
	previousValues, ok := previous.([]string)
	if !ok {
		return
	}
	written := 0
	if values, ok := value.([]string); ok {
		written = len(values)
	}
	for index := written; index < len(previousValues); index++ {
		alias := fmt.Sprintf("%s%d", key, index)
		if owner, taken := s.aliasOwner[alias]; taken && owner != key {
			continue
		}
		delete(s.values, alias)
		delete(s.aliasOwner, alias)
	}
}

func (s *stepExtracts) snapshot() map[string]interface{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]interface{}, len(s.values))
	for key, value := range s.values {
		out[key] = value
	}
	return out
}

// staleExtractAliases returns the numeric aliases an earlier write of key left
// behind and this one no longer covers: a key: [a, b] extract also writes key0
// and key1, so a later step writing key: [c] must not leave key1 behind for a
// step that references it. Only the aliases the value being replaced accounts
// for are returned, so a workflow variable that merely looks like an alias of
// another name is left alone.
func staleExtractAliases(shared *contextargs.Context, key string, value interface{}) []string {
	previous, ok := shared.Get(key)
	if !ok {
		return nil
	}
	previousValues, ok := previous.([]string)
	if !ok {
		return nil
	}

	written := 0
	if values, ok := value.([]string); ok {
		written = len(values)
	}
	if written >= len(previousValues) {
		return nil
	}

	stale := make([]string, 0, len(previousValues)-written)
	for index := written; index < len(previousValues); index++ {
		stale = append(stale, fmt.Sprintf("%s%d", key, index))
	}
	return stale
}
