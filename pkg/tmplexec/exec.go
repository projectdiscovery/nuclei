package tmplexec

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/projectdiscovery/goja"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/js/compiler"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/common/dsl"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/helpers/writer"
	protocolUtils "github.com/projectdiscovery/nuclei/v3/pkg/protocols/utils"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan/events"
	"github.com/projectdiscovery/nuclei/v3/pkg/tmplexec/flow"
	"github.com/projectdiscovery/nuclei/v3/pkg/tmplexec/generic"
	"github.com/projectdiscovery/nuclei/v3/pkg/tmplexec/multiproto"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils"
	"github.com/projectdiscovery/utils/errkit"
)

// TemplateExecutor is an executor for a template
type TemplateExecuter struct {
	requests []protocols.Request
	options  *protocols.ExecutorOptions
	engine   TemplateEngine
	results  *atomic.Bool
	program  *goja.Program
}

// Both executer & Executor are correct spellings (its open to interpretation)

var _ protocols.Executer = &TemplateExecuter{}

// NewTemplateExecuter creates a new request TemplateExecuter for list of requests
func NewTemplateExecuter(requests []protocols.Request, options *protocols.ExecutorOptions) (*TemplateExecuter, error) {
	e := &TemplateExecuter{requests: requests, options: options, results: &atomic.Bool{}}
	// a request id is how a flow addresses a request and how the values of one
	// block are named for the blocks after it, so two blocks of a protocol
	// cannot share one: the second would silently replace or lose the first
	if err := CheckDuplicateRequestIDs(requests, options.Flow != ""); err != nil {
		return nil, err
	}
	if options.Flow != "" {
		// we use a dummy input here because goal of flow executor at this point is to just check
		// syntax and other things are correct before proceeding to actual execution
		// during execution new instance of flow will be created as it is tightly coupled with lot of executor options
		p, err := compiler.SourceAutoMode(options.Flow, false)
		if err != nil {
			return nil, fmt.Errorf("could not compile flow: %s", err)
		}
		e.program = p
	} else {
		// only use generic if there is only 1 protocol with only 1 section
		if len(requests) == 1 {
			e.engine = generic.NewGenericEngine(requests, options, e.results)
		} else {
			e.engine = multiproto.NewMultiProtocol(requests, options, e.results)
		}
	}
	return e, nil
}

// Compile compiles the execution generators preparing any requests possible.
func (e *TemplateExecuter) Compile() error {
	cliOptions := e.options.Options

	for _, request := range e.requests {
		if err := request.Compile(e.options); err != nil {
			var dslCompilationError *dsl.CompilationError
			if errors.As(err, &dslCompilationError) {
				if cliOptions.Verbose {
					rawErrorMessage := dslCompilationError.Error()
					formattedErrorMessage := strings.ToUpper(rawErrorMessage[:1]) + rawErrorMessage[1:] + "."

					gologger.Warning().Msg(formattedErrorMessage)
					gologger.Info().Msgf("The available custom DSL functions are:")

					fmt.Println(dsl.GetPrintableDslFunctionSignatures(cliOptions.NoColor))
				}
			}
			return err
		}
	}
	// A block after this one reads its values as <request-id>_<part>, and a
	// request cannot know that from its own fields and operators.
	e.keepCurlCommands()
	if e.engine == nil && e.options.Flow != "" {
		// this is true for flow executor
		return nil
	}
	return e.engine.Compile()
}

// curlCommandPart is the event field a reported result carries its curl command
// in. A block reads it by name, a block after it reads it as
// <request-id>_curl-command, and with req-condition as curl-command_<n>.
const curlCommandPart = "curl-command"

// curlCommandRequirer is a request whose curl command is a reporting field it
// builds lazily; RequireCurlCommand makes it build the command with its event.
type curlCommandRequirer interface {
	RequireCurlCommand()
}

// keepCurlCommands makes every request that builds a curl command build it with
// its event when any block of the template, whatever its protocol, or the flow
// reads the part. A later block reads an earlier one's command as
// <request-id>_curl-command, which the earlier request's own fields and
// operators do not mention. A template that reads no command stays lazy.
func (e *TemplateExecuter) keepCurlCommands() {
	if !e.readsCurlCommand() {
		return
	}
	for _, request := range e.requests {
		if requirer, ok := request.(curlCommandRequirer); ok {
			requirer.RequireCurlCommand()
		}
	}
}

// readsCurlCommand reports whether the flow or any block of the template reads
// the curl command. Each request is searched whole, so a new field that can
// read a part is covered without being listed.
func (e *TemplateExecuter) readsCurlCommand() bool {
	if strings.Contains(e.options.Flow, curlCommandPart) {
		return true
	}
	needle := []byte(curlCommandPart)
	for _, request := range e.requests {
		data, err := json.Marshal(request)
		if err != nil {
			// A block whose fields cannot be inspected is taken to read the
			// part, so the command is built rather than lost.
			return true
		}
		if bytes.Contains(data, needle) {
			return true
		}
	}
	return false
}

// TemplateOptions returns the options of the template the requests belong
// to, which name it.
func (e *TemplateExecuter) TemplateOptions() *protocols.ExecutorOptions {
	return e.options
}

// ProtocolRequests returns the compiled requests in execution order.
func (e *TemplateExecuter) ProtocolRequests() []protocols.Request {
	return e.requests
}

// Requests returns the total number of requests the rule will perform
func (e *TemplateExecuter) Requests() int {
	var count int
	for _, request := range e.requests {
		// A block's count is clamped at MaxInt, so the sum of several of them
		// has to saturate rather than wrap into a negative total.
		count = utils.SaturatingAddInt(count, request.Requests())
	}
	return count
}

// Execute executes the protocol group and returns true or false if results were found.
func (e *TemplateExecuter) Execute(ctx *scan.ScanContext) (bool, error) {

	// === when nuclei is built with -tags=stats ===
	// Note: this is no-op (empty functions) when nuclei is built in normal or without -tags=stats
	events.AddScanEvent(events.ScanEvent{
		Target:       ctx.Input.MetaInput.Input,
		Time:         time.Now(),
		EventType:    events.ScanStarted,
		TemplateType: e.getTemplateType(),
		TemplateID:   e.options.TemplateID,
		TemplatePath: e.options.TemplatePath,
		MaxRequests:  e.Requests(),
	})
	defer func() {
		events.AddScanEvent(events.ScanEvent{
			Target:       ctx.Input.MetaInput.Input,
			Time:         time.Now(),
			EventType:    events.ScanFinished,
			TemplateType: e.getTemplateType(),
			TemplateID:   e.options.TemplateID,
			TemplatePath: e.options.TemplatePath,
			MaxRequests:  e.Requests(),
		})
	}()
	// ==== end of stats ====

	// executed contains status of execution if it was successfully executed or not
	// doesn't matter if it was matched or not
	executed := &atomic.Bool{}
	// matched in this case means something was exported / written to output
	matched := &atomic.Bool{}
	// callbackCalled tracks if the callback was called or not
	callbackCalled := &atomic.Bool{}
	defer func() {
		// it is essential to remove template context of `Scan i.e template x input pair`
		// since it is of no use after scan is completed (regardless of success or failure)
		e.options.RemoveTemplateCtx(ctx.Input.MetaInput)
	}()

	// The result callback is no longer called under the scan context's lock, so
	// a template that runs its requests in parallel can reach this from more
	// than one goroutine. The last matcher event is the one a failed scan is
	// reported from, so it is kept behind its own lock.
	var lastMatcherEventMu sync.Mutex
	var lastMatcherEvent *output.InternalWrappedEvent
	setLastMatcherEvent := func(event *output.InternalWrappedEvent) {
		lastMatcherEventMu.Lock()
		lastMatcherEvent = event
		lastMatcherEventMu.Unlock()
	}
	getLastMatcherEvent := func() *output.InternalWrappedEvent {
		lastMatcherEventMu.Lock()
		defer lastMatcherEventMu.Unlock()
		return lastMatcherEvent
	}
	writeFailureCallback := func(event *output.InternalWrappedEvent, matcherStatus bool) {
		if !matched.Load() && matcherStatus {
			if err := e.options.Output.WriteFailure(event); err != nil {
				gologger.Warning().Msgf("Could not write failure event to output: %s\n", err)
			}
			executed.CompareAndSwap(false, true)
		}
	}

	// A caller can install a callback before running a template: a workflow
	// step collects the extracts a later step may reference that way. The
	// template's own callback is installed over it below, so the caller's is
	// kept here and called with every event first.
	callerOnResult := ctx.OnResult

	ctx.OnResult = func(event *output.InternalWrappedEvent) {
		if callerOnResult != nil {
			callerOnResult(event)
		}
		callbackCalled.Store(true)
		if event == nil {
			// something went wrong
			return
		}
		// check for internal true matcher event
		if event.HasOperatorResult() && event.OperatorsResult.Matched && event.OperatorsResult.Operators != nil {
			// note all matchers should have internal:true if it is a combination then print it
			allInternalMatchers := true
			for _, matcher := range event.OperatorsResult.Operators.Matchers {
				if allInternalMatchers && !matcher.Internal {
					allInternalMatchers = false
					break
				}
			}
			if allInternalMatchers {
				// this is a internal event and no meant to be printed
				return
			}
		}

		// If no results were found, and also interactsh is not being used
		// in that case we can skip it, otherwise we've to show failure in
		// case of matcher-status flag.
		if !event.HasOperatorResult() && event.InternalEvent != nil {
			setLastMatcherEvent(event)
		} else {
			var isGlobalMatchers bool
			isGlobalMatchers, _ = event.InternalEvent["global-matchers"].(bool)
			// NOTE(dwisiswant0): Don't store `matched` on a `global-matchers` template.
			// This will end up generating 2 events from the same `scan.ScanContext` if
			// one of the templates has `global-matchers` enabled. This way,
			// non-`global-matchers` templates can enter the `writeFailureCallback`
			// func to log failure output.
			wr := writer.WriteResult(event, e.options.Output, e.options.Progress, e.options.IssuesClient)
			if wr && !isGlobalMatchers {
				matched.Store(true)
			} else {
				setLastMatcherEvent(event)
			}
		}
	}
	var errx error

	// Note: this is required for flow executor
	// flow executer is tightly coupled with lot of executor options
	// and map , wg and other types earlier we tried to use (compile once and run multiple times)
	// but it is causing lot of panic and nil pointer dereference issues
	// so in compile step earlier we compile it to validate javascript syntax and other things
	// and while executing we create new instance of flow executor everytime
	if e.options.Flow != "" {
		// the flow engine records whether any request produced an operator
		// result, which includes an internal extraction that writes nothing;
		// that is not a match, so it must not feed the flag Execute reports
		flowexec, err := flow.NewFlowExecutor(e.requests, ctx, e.options, e.results, e.program)
		if err != nil {
			ctx.LogError(err)
			return false, fmt.Errorf("could not create flow executor: %s", err)
		}
		if err := flowexec.Compile(); err != nil {
			ctx.LogError(err)
			return false, err
		}
		errx = flowexec.ExecuteWithResults(ctx)
	} else {
		errx = e.engine.ExecuteWithResults(ctx)
	}
	ctx.LogError(errx)

	if lastMatcherEvent := getLastMatcherEvent(); lastMatcherEvent != nil {
		lastMatcherEvent.Lock()
		defer lastMatcherEvent.Unlock()

		lastMatcherEvent.InternalEvent["error"] = getErrorCause(ctx.GenerateErrorMessage(), e.hasJavascript())
		lastMatcherEvent.InternalEvent["template-verifier"] = e.options.TemplateVerifier

		writeFailureCallback(lastMatcherEvent, e.options.Options.MatcherStatus)
	}

	// Fallback: if callback was never called and matcher-status is enabled,
	// create a synthetic failure event. This handles edge cases where protocol
	// implementations return early without invoking the callback (e.g., context
	// cancellation, early validation errors). Most error paths now invoke the
	// callback directly, but this remains as a safety net.
	// Note: ClusterExecuter has equivalent fallback logic in pkg/templates/cluster.go
	if !callbackCalled.Load() && e.options.Options.MatcherStatus {
		// Parse URL fields from the input
		fields := protocolUtils.GetJsonFieldsFromURL(ctx.Input.MetaInput.Input)
		fakeEvent := &output.InternalWrappedEvent{
			Results: []*output.ResultEvent{
				{
					TemplateID:       e.options.TemplateID,
					TemplatePath:     e.options.TemplatePath,
					TemplateVerifier: e.options.TemplateVerifier,
					Info:             e.options.TemplateInfo,
					Type:             e.getTemplateType(),
					Host:             fields.Host,
					Port:             fields.Port,
					Scheme:           fields.Scheme,
					URL:              fields.URL,
					Path:             fields.Path,
					Timestamp:        time.Now(),
					Error:            getErrorCause(ctx.GenerateErrorMessage(), e.hasJavascript()),
				},
			},
			OperatorsResult: &operators.Result{
				Matched: false,
			},
		}
		writeFailureCallback(fakeEvent, e.options.Options.MatcherStatus)
	}

	return executed.Load() || matched.Load(), errx
}

// getErrorCause tries to parse the cause of given error
// this is legacy support due to use of errorutil in existing libraries
// but this should not be required once all libraries are updated
func getErrorCause(err error, keepContext bool) string {
	if err == nil {
		return ""
	}
	errx := errkit.FromError(err)
	var cause error
	for _, e := range errx.Errors() {
		if e != nil && strings.Contains(e.Error(), "context deadline exceeded") {
			continue
		}
		cause = e
		break
	}
	if cause == nil {
		cause = errkit.Append(errkit.New("could not get error cause"), errx)
	}
	// parseScanError prettifies the error message and removes everything except the cause
	return parseScanError(cause.Error(), keepContext)
}

// ExecuteWithResults executes the protocol requests and returns results instead of writing them.
func (e *TemplateExecuter) ExecuteWithResults(ctx *scan.ScanContext) ([]*output.ResultEvent, error) {
	defer e.options.RemoveTemplateCtx(ctx.Input.MetaInput)

	var errx error
	if e.options.Flow != "" {
		flowexec, err := flow.NewFlowExecutor(e.requests, ctx, e.options, e.results, e.program)
		if err != nil {
			ctx.LogError(err)
			return nil, fmt.Errorf("could not create flow executor: %s", err)
		}
		if err := flowexec.Compile(); err != nil {
			ctx.LogError(err)
			return nil, err
		}
		errx = flowexec.ExecuteWithResults(ctx)
	} else {
		errx = e.engine.ExecuteWithResults(ctx)
	}
	if errx != nil {
		ctx.LogError(errx)
	}
	return ctx.GenerateResult(), errx
}

// hasJavascript reports whether the template runs a javascript request, alone
// or inside a flow or multi-protocol template. Their errors are the script's
// own text and keep their context.
func (e *TemplateExecuter) hasJavascript() bool {
	for _, request := range e.requests {
		if request.Type().String() == "javascript" {
			return true
		}
	}
	return false
}

// getTemplateType returns the template type of the template
func (e *TemplateExecuter) getTemplateType() string {
	if len(e.requests) == 0 {
		return "null"
	}
	if e.options.Flow != "" {
		return "flow"
	}
	if len(e.requests) > 1 {
		return "multiprotocol"
	}
	return e.requests[0].Type().String()
}

// CheckDuplicateRequestIDs rejects a template in which two requests share an
// id, or a flow template has a request with a numeric id that collides with
// another request's position. Every engine names the values a request hands to
// later requests by its id alone, so a shared id, including one shared across
// protocols, lets the second request's values replace the first's. The flow
// executor also keys requests by id, falling back to the 1-based position, so a
// numeric collision makes one request unreachable.
func CheckDuplicateRequestIDs(requests []protocols.Request, flow bool) error {
	kind := "template"
	if flow {
		kind = "flow template"
	}

	counts := make(map[string]int, len(requests))
	for _, request := range requests {
		counts[request.Type().String()]++
	}
	type seenRequest struct {
		proto string
		block int
	}
	seen := make(map[string]seenRequest, len(requests))
	positions := make(map[string]int, len(requests))
	for _, request := range requests {
		proto := request.Type().String()
		positions[proto]++
		id := request.GetID()
		if id == "" {
			continue
		}
		// Both engines store a request's values under its id alone, so an id
		// shared across protocols replaces one block's values in flow too.
		key := id
		if first, dup := seen[key]; dup {
			if first.proto != proto {
				return fmt.Errorf("duplicate request id %q at %s block %d and %s block %d in %s", id, first.proto, first.block, proto, positions[proto], kind)
			}
			return fmt.Errorf("duplicate %s request id %q at blocks %d and %d in %s", proto, id, first.block, positions[proto], kind)
		}
		seen[key] = seenRequest{proto: proto, block: positions[proto]}
		if !flow {
			continue
		}
		// A numeric id equal to another request's position shadows it: an
		// earlier position is overwritten when the id is registered, a later
		// one overwrites the id when the position is registered.
		if n, err := strconv.Atoi(id); err == nil && strconv.Itoa(n) == id && n >= 1 && n <= counts[proto] && n != positions[proto] {
			return fmt.Errorf("numeric %s request id %q at block %d collides with the request at position %d in %s", proto, id, positions[proto], n, kind)
		}
	}
	return nil
}
