package flow

import (
	"bufio"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/projectdiscovery/goja"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/generators"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	templateTypes "github.com/projectdiscovery/nuclei/v3/pkg/templates/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/tmplexec/utils"

	"github.com/kitabisa/go-ci"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/utils/errkit"
	fileutil "github.com/projectdiscovery/utils/file"
	mapsutil "github.com/projectdiscovery/utils/maps"
	"go.uber.org/multierr"
)

var (
	// ErrInvalidRequestID is a request id error
	ErrInvalidRequestID = errkit.New("invalid request id provided")
)

// ProtoOptions are options that can be passed to flow protocol callback
// ex: dns(protoOptions) <- protoOptions are optional and can be anything
type ProtoOptions struct {
	protoName string
	reqIDS    []string
}

// FlowExecutor is a flow executor for executing a flow
type FlowExecutor struct {
	ctx     *scan.ScanContext // scan context (includes target etc)
	options *protocols.ExecutorOptions

	// javascript runtime reference and compiled program
	program *goja.Program // compiled js program

	// protocol requests and their callback functions
	allProtocols   map[string][]protocols.Request
	protoFunctions map[string]func(call goja.FunctionCall, runtime *goja.Runtime) goja.Value // reqFunctions contains functions that allow executing requests/protocols from js

	// logic related variables
	results *atomic.Bool
	// matched is per-executor, and one executor serves exactly one
	// target x template pair, so this is per-target state; it drives
	// stop-at-first-match across the whole flow execution
	matched *atomic.Bool
	allErrs mapsutil.SyncLockMap[string, error]
	// these are keys whose values are meant to be flatten before executing
	// a request ex: if dynamic extractor returns ["value"] it will be converted to "value"
	// the result callback of a parallel request writes it from several goroutines
	flattenKeys   []string
	flattenKeysMu sync.Mutex

	// runner runs each request of the flow: it derives the block's input and
	// counts its runs, which settle progress at the end of the flow
	runner *utils.Runner
}

// NewFlowExecutor creates a new flow executor from a list of requests
// Note: Unlike other engine for every target x template flow needs to be compiled and executed everytime
// unlike other engines where we compile once and execute multiple times
func NewFlowExecutor(requests []protocols.Request, ctx *scan.ScanContext, options *protocols.ExecutorOptions, results *atomic.Bool, program *goja.Program) (*FlowExecutor, error) {
	allprotos := make(map[string][]protocols.Request)
	for _, req := range requests {
		switch req.Type() {
		case templateTypes.DNSProtocol:
			allprotos[templateTypes.DNSProtocol.String()] = append(allprotos[templateTypes.DNSProtocol.String()], req)
		case templateTypes.HTTPProtocol:
			allprotos[templateTypes.HTTPProtocol.String()] = append(allprotos[templateTypes.HTTPProtocol.String()], req)
		case templateTypes.NetworkProtocol:
			allprotos[templateTypes.NetworkProtocol.String()] = append(allprotos[templateTypes.NetworkProtocol.String()], req)
		case templateTypes.FileProtocol:
			allprotos[templateTypes.FileProtocol.String()] = append(allprotos[templateTypes.FileProtocol.String()], req)
		case templateTypes.HeadlessProtocol:
			allprotos[templateTypes.HeadlessProtocol.String()] = append(allprotos[templateTypes.HeadlessProtocol.String()], req)
		case templateTypes.SSLProtocol:
			allprotos[templateTypes.SSLProtocol.String()] = append(allprotos[templateTypes.SSLProtocol.String()], req)
		case templateTypes.WebsocketProtocol:
			allprotos[templateTypes.WebsocketProtocol.String()] = append(allprotos[templateTypes.WebsocketProtocol.String()], req)
		case templateTypes.WHOISProtocol:
			allprotos[templateTypes.WHOISProtocol.String()] = append(allprotos[templateTypes.WHOISProtocol.String()], req)
		case templateTypes.CodeProtocol:
			allprotos[templateTypes.CodeProtocol.String()] = append(allprotos[templateTypes.CodeProtocol.String()], req)
		case templateTypes.JavascriptProtocol:
			allprotos[templateTypes.JavascriptProtocol.String()] = append(allprotos[templateTypes.JavascriptProtocol.String()], req)
		case templateTypes.OfflineHTTPProtocol:
			// offlinehttp is run in passive mode but templates are same so instead of using offlinehttp() we use http() in flow
			allprotos[templateTypes.HTTPProtocol.String()] = append(allprotos[templateTypes.HTTPProtocol.String()], req)
		default:
			return nil, fmt.Errorf("invalid request type %s", req.Type().String())
		}
	}
	f := &FlowExecutor{
		allProtocols: allprotos,
		matched:      &atomic.Bool{},
		options:      options,
		allErrs: mapsutil.SyncLockMap[string, error]{
			ReadOnly: atomic.Bool{},
			Map:      make(map[string]error),
		},
		protoFunctions: map[string]func(call goja.FunctionCall, runtime *goja.Runtime) goja.Value{},
		results:        results,
		ctx:            ctx,
		program:        program,
		runner:         utils.NewCountingRunner(options, requests),
	}
	return f, nil
}

// Compile compiles js program and registers all functions
func (f *FlowExecutor) Compile() error {
	if f.results == nil {
		f.results = new(atomic.Bool)
	}
	if f.matched == nil {
		f.matched = new(atomic.Bool)
	}

	// load all variables and evaluate with existing data
	// cli options
	optionVars := generators.BuildPayloadFromOptions(f.options.Options)
	// constants
	constants := f.options.Constants
	scope := f.options.NewVariablesScope()

	f.options.AddTemplateCtxToVariablesScope(f.ctx.Input.MetaInput, scope)
	scope.AddData(constants, optionVars)

	evaluation := f.options.Variables.EvaluateScope(scope)
	variableMap := evaluation.Values
	allVars := generators.MergeMaps(variableMap, constants, optionVars)

	// we support loading variables from files in variables , cli options and constants
	// try to load if files exist
	loadedFromFile := make(map[string]struct{})
	for k, v := range allVars {
		if str, ok := v.(string); ok && len(str) < 150 && fileutil.FileExists(str) {
			if value, err := f.ReadDataFromFile(str); err == nil {
				allVars[k] = value
				loadedFromFile[k] = struct{}{}
			} else {
				f.ctx.LogWarning("could not load file '%s' for variable '%s': %s", str, k, err)
			}
		}
	}

	templateVariables := make(map[string]interface{}, len(evaluation.TemplateValues))
	for key := range evaluation.TemplateValues {
		if _, ok := constants[key]; ok {
			continue
		}

		if _, ok := optionVars[key]; ok {
			continue
		}

		if _, ok := loadedFromFile[key]; ok {
			continue
		}

		if value, ok := allVars[key]; ok {
			templateVariables[key] = value
		}
	}

	f.options.GetTemplateCtx(f.ctx.Input.MetaInput).Merge(allVars) // merge all variables into template context
	f.options.GetTemplateCtx(f.ctx.Input.MetaInput).MergeTemplateVariables(templateVariables)

	// ---- define callback functions/objects----
	f.protoFunctions = map[string]func(call goja.FunctionCall, runtime *goja.Runtime) goja.Value{}
	// iterate over all protocols and generate callback functions for each protocol
	for p, requests := range f.allProtocols {
		// for each protocol build a requestMap with reqID and protocol request
		reqMap := mapsutil.Map[string, protocols.Request]{}
		counter := 0
		proto := strings.ToLower(p) // donot use loop variables in callback functions directly

		for index := range requests {
			counter++ // start index from 1
			request := f.allProtocols[proto][index]
			if request.GetID() != "" {
				// if id is present use it
				reqMap[request.GetID()] = request
			}

			// fallback to using index as id
			// always allow index as id as a fallback
			reqMap[strconv.Itoa(counter)] = request
		}

		// ---define hook that allows protocol/request execution from js-----
		// --- this is the actual callback that is executed when function is invoked in js----
		f.protoFunctions[proto] = func(call goja.FunctionCall, runtime *goja.Runtime) goja.Value {
			opts := &ProtoOptions{
				protoName: proto,
			}

			for _, v := range call.Arguments {
				switch value := v.Export().(type) {
				default:
					opts.reqIDS = append(opts.reqIDS, types.ToString(value))
				}
			}

			// before executing any protocol function flatten tracked values
			if flattenKeys := f.flattenKeysSnapshot(); len(flattenKeys) > 0 {
				ctx := f.options.GetTemplateCtx(f.ctx.Input.MetaInput)
				for _, key := range flattenKeys {
					if value, ok := ctx.Get(key); ok {
						ctx.Set(key, flatten(value))
					}
				}
			}

			return runtime.ToValue(f.requestExecutor(runtime, reqMap, opts))
		}
	}

	return nil
}

// ExecuteWithResults executes the flow and returns results
func (f *FlowExecutor) ExecuteWithResults(ctx *scan.ScanContext) error {
	select {
	case <-ctx.Context().Done():
		return ctx.Context().Err()
	default:
	}

	f.ctx.Input = ctx.Input
	// -----Load all types of variables-----
	// add all input args to template context
	if f.ctx.Input != nil && f.ctx.Input.HasArgs() {
		f.ctx.Input.ForEach(func(key string, value interface{}) {
			f.options.GetTemplateCtx(f.ctx.Input.MetaInput).Set(key, value)
		})
	}

	// get a new runtime from pool
	runtime, err := GetJSRuntimeContext(ctx.Context(), f.options.Options)
	if err != nil {
		return err
	}
	defer func() {
		// Flow templates execute arbitrary user-authored scripts that can modify
		// globals, built-ins, and prototypes. Never return a contaminated runtime
		// to the shared pool; replenish with a fresh runtime (#7986).
		PutJSRuntime(runtime, false)
	}()
	defer func() {
		// remove set builtin
		_ = runtime.GlobalObject().Delete("set")
		_ = runtime.GlobalObject().Delete("template")
		for proto := range f.protoFunctions {
			_ = runtime.GlobalObject().Delete(proto)
		}
		runtime.RemoveContextValue("executionId")
	}()

	// TODO(dwisiswant0): remove this once we get the RCA.
	defer func() {
		if ci.IsCI() {
			return
		}

		if r := recover(); r != nil {
			f.ctx.LogError(fmt.Errorf("panic occurred while executing flow: %v", r))
		}
	}()

	if ctx.OnResult == nil {
		return fmt.Errorf("output callback cannot be nil")
	}
	// before running register set of builtins
	if err := runtime.Set("set", func(call goja.FunctionCall) goja.Value {
		varName := call.Argument(0).Export()
		varValue := call.Argument(1).Export()
		templateCtx := f.options.GetTemplateCtx(f.ctx.Input.MetaInput)
		templateCtx.Set(types.ToString(varName), varValue)
		// `template` mirrors the template context and is refreshed after every
		// protocol call; refresh it here too, so a flow can read back a value
		// it just set instead of only from the next request on
		_ = runtime.Set("template", templateCtx.GetAll())
		return goja.Null()
	}); err != nil {
		return err
	}
	// also register functions that allow executing protocols from js
	for proto, fn := range f.protoFunctions {
		if err := runtime.Set(proto, fn); err != nil {
			return err
		}
	}
	// register template object
	tmplObj := f.options.GetTemplateCtx(f.ctx.Input.MetaInput).GetAll()
	if tmplObj == nil {
		tmplObj = map[string]interface{}{}
	}
	if err := runtime.Set("template", tmplObj); err != nil {
		return err
	}

	runtime.SetContextValue("executionId", f.options.Options.ExecutionId)

	// pass flow and execute the js vm and handle errors
	_, err = protocolstate.RunProgram(runtime, f.program)
	f.reconcileProgress()
	if err != nil {
		// The runtime hands back its own exception, whose text runs the script:
		// rendering it here, in LogError and in the wrapped error, would run script
		// code on this goroutine, outside the recover that stopped the run. It is
		// turned into the text it stands for first, once, where that is safe.
		err = protocolstate.ScriptError(err)
		ctx.LogError(err)
		return errkit.Wrapf(err, "failed to execute flow\n%v\n", f.options.Flow)
	}
	runtimeErr := f.GetRuntimeErrors()
	if runtimeErr != nil {
		ctx.LogError(runtimeErr)
		return errkit.Wrap(runtimeErr, "got following errors while executing flow")
	}

	return nil
}

// reconcileProgress settles progress, whose total assumed each request runs
// once: requests the flow never ran count as processed, as protocols do for
// skipped requests, and extra runs of a request are added to the total
func (f *FlowExecutor) reconcileProgress() {
	f.runner.ReconcileProgress()
}

// GetRuntimeErrors returns all runtime errors (i.e errors from all protocol combined)
func (f *FlowExecutor) GetRuntimeErrors() error {
	errs := []error{}
	for proto, err := range f.allErrs.GetAll() {
		errs = append(errs, errkit.Wrapf(err, "failed to execute %v protocol", proto))
	}
	return multierr.Combine(errs...)
}

// ReadDataFromFile reads data from file respecting sandbox options
func (f *FlowExecutor) ReadDataFromFile(payload string) ([]string, error) {
	values := []string{}
	// load file respecting sandbox
	reader, err := f.options.Options.LoadHelperFile(payload, f.options.TemplatePath, f.options.Catalog)
	if err != nil {
		return values, err
	}
	defer func() {
		_ = reader.Close()
	}()
	// Stream the helper file line-by-line instead of loading it whole into memory:
	// helper files for flow templates can be large (wordlists, payload corpora).
	br := bufio.NewReader(reader)
	for {
		line, readErr := br.ReadString('\n')
		if trimmed := strings.TrimSpace(line); trimmed != "" {
			values = append(values, trimmed)
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return values, readErr
		}
	}
	return values, nil
}

// requestValues returns the values a request is handed: the template context,
// with a value an extractor produced more than once reduced to its first match.
//
// The context itself keeps the whole list, because a flow reads it as an array
// (iterate(template["imports"])), while a request renders {{name}} into a URL or
// a body, where a list has no meaning: without this a multi-value extract sent
// the next request to a path holding the whole list, "[a b]", where the other
// engines send the first value.
//
// A request that iterates all values is the exception: it sends one request per
// value of the list, so it is handed the whole list and expands it itself.
func (f *FlowExecutor) requestValues(req protocols.Request) output.InternalEvent {
	values := f.options.GetTemplateCtx(f.ctx.Input.MetaInput).GetAll()

	if iterating, ok := req.(iteratingRequest); ok && iterating.IteratesAllValues() {
		return output.InternalEvent(values)
	}

	for _, key := range f.flattenKeysSnapshot() {
		switch value := values[key].(type) {
		case []string:
			if len(value) > 0 {
				values[key] = value[0]
			}
		case []any:
			if len(value) > 0 {
				values[key] = value[0]
			}
		}
	}

	return output.InternalEvent(values)
}

// iteratingRequest is a request that sends one request per value of a value an
// extractor produced more than once, so it needs the list rather than its first
// match.
type iteratingRequest interface {
	IteratesAllValues() bool
}

// addFlattenKey records a key to flatten before the next request. A key is
// recorded once, however many results export it.
func (f *FlowExecutor) addFlattenKey(key string) {
	f.flattenKeysMu.Lock()
	defer f.flattenKeysMu.Unlock()
	if slices.Contains(f.flattenKeys, key) {
		return
	}
	f.flattenKeys = append(f.flattenKeys, key)
}

// flattenKeysSnapshot returns a copy of the keys to flatten.
func (f *FlowExecutor) flattenKeysSnapshot() []string {
	f.flattenKeysMu.Lock()
	defer f.flattenKeysMu.Unlock()
	return slices.Clone(f.flattenKeys)
}

// Name returns the type of engine
func (f *FlowExecutor) Name() string {
	return "flow"
}
