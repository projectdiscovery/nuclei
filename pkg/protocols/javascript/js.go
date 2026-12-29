package javascript

import (
	"bytes"
	"context"
	"fmt"
	"maps"
	"net"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/alecthomas/chroma/v2/quick"
	"github.com/ditashi/jsbeautifier-go/jsbeautifier"
	"github.com/pkg/errors"
	"github.com/projectdiscovery/goja"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/js/compiler"
	"github.com/projectdiscovery/nuclei/v3/pkg/js/gojs"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/extractors"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/generators"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/helpers/eventcreator"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hostlimit"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/interactsh"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/render"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/utils/vardump"
	protocolutils "github.com/projectdiscovery/nuclei/v3/pkg/protocols/utils"
	templateTypes "github.com/projectdiscovery/nuclei/v3/pkg/templates/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils"
	"github.com/projectdiscovery/utils/errkit"
	iputil "github.com/projectdiscovery/utils/ip"
	mapsutil "github.com/projectdiscovery/utils/maps"
	sliceutil "github.com/projectdiscovery/utils/slice"
	syncutil "github.com/projectdiscovery/utils/sync"
	urlutil "github.com/projectdiscovery/utils/url"
	"golang.org/x/net/idna"
)

// Request is a request for the javascript protocol
type Request struct {
	// Operators for the current request go here.
	operators.Operators `yaml:",inline,omitempty" json:",inline,omitempty"`
	CompiledOperators   *operators.Operators `yaml:"-" json:"-"`

	// description: |
	// ID is request id in that protocol
	ID string `yaml:"id,omitempty" json:"id,omitempty" jsonschema:"title=id of the request,description=ID is the optional ID of the Request"`

	// description: |
	//  Init is javascript code to execute after compiling template and before executing it on any target
	//  This is helpful for preparing payloads or other setup that maybe required for exploits
	Init string `yaml:"init,omitempty" json:"init,omitempty" jsonschema:"title=init javascript code,description=Init is the javascript code to execute after compiling template"`

	// description: |
	//   PreCondition is a condition which is evaluated before sending the request.
	PreCondition string `yaml:"pre-condition,omitempty" json:"pre-condition,omitempty" jsonschema:"title=pre-condition for the request,description=PreCondition is a condition which is evaluated before sending the request"`

	// description: |
	//   Args contains the arguments to pass to the javascript code.
	Args map[string]interface{} `yaml:"args,omitempty" json:"args,omitempty"`
	// description: |
	//   Code contains code to execute for the javascript request.
	Code string `yaml:"code,omitempty" json:"code,omitempty" jsonschema:"title=code to execute in javascript,description=Executes inline javascript code for the request"`
	// description: |
	//   StopAtFirstMatch stops processing the request at first match.
	StopAtFirstMatch bool `yaml:"stop-at-first-match,omitempty" json:"stop-at-first-match,omitempty" jsonschema:"title=stop at first match,description=Stop the execution after a match is found"`
	// description: |
	//   Attack is the type of payload combinations to perform.
	//
	//   Sniper is each payload once, pitchfork combines multiple payload sets and clusterbomb generates
	//   permutations and combinations for all payloads.
	AttackType generators.AttackTypeHolder `yaml:"attack,omitempty" json:"attack,omitempty" jsonschema:"title=attack is the payload combination,description=Attack is the type of payload combinations to perform,enum=sniper,enum=pitchfork,enum=clusterbomb"`
	// description: |
	//   Payload concurrency i.e threads for sending requests.
	// examples:
	//   - name: Send requests using 10 concurrent threads
	//     value: 10
	Threads int `yaml:"threads,omitempty" json:"threads,omitempty" jsonschema:"title=threads for sending requests,description=Threads specifies number of threads to use sending requests. This enables Connection Pooling"`
	// description: |
	//   Payloads contains any payloads for the current request.
	//
	//   Payloads support both key-values combinations where a list
	//   of payloads is provided, or optionally a single file can also
	//   be provided as payload which will be read on run-time.
	Payloads map[string]interface{} `yaml:"payloads,omitempty" json:"payloads,omitempty" jsonschema:"title=payloads for the webosocket request,description=Payloads contains any payloads for the current request"`

	generator *generators.PayloadGenerator

	// cache any variables that may be needed for operation.
	options *protocols.ExecutorOptions `yaml:"-" json:"-"`

	preConditionCompiled *goja.Program `yaml:"-" json:"-"`

	scriptCompiled *goja.Program `yaml:"-" json:"-"`
	// nonHTTPOnly is set when the scripts can only speak dedicated non-HTTP
	// protocols; see speaksOnlyNonHTTP.
	nonHTTPOnly bool `yaml:"-" json:"-"`
}

// Compile compiles the request generators preparing any requests possible.
func (request *Request) Compile(options *protocols.ExecutorOptions) error {
	request.options = options
	request.nonHTTPOnly = speaksOnlyNonHTTP(request.Code, request.PreCondition)

	var err error
	if len(request.Payloads) > 0 {
		request.generator, err = generators.New(request.Payloads, request.AttackType.Value, request.options.TemplatePath, options.Catalog, options.Options.AttackType, options.Options)
		if err != nil {
			return errors.Wrap(err, "could not parse payloads")
		}
		// default to 20 threads for payload requests
		request.Threads = options.GetThreadsForNPayloadRequests(request.Requests(), request.Threads)
	}

	if len(request.Matchers) > 0 || len(request.Extractors) > 0 {
		compiled := &request.Operators
		compiled.ExcludeMatchers = options.ExcludeMatchers
		compiled.TemplateID = options.TemplateID
		for _, matcher := range compiled.Matchers {
			if matcher.Part == "" && matcher.Type.MatcherType != matchers.DSLMatcher {
				matcher.Part = "response"
			}
		}
		for _, extractor := range compiled.Extractors {
			if extractor.Part == "" {
				extractor.Part = "response"
			}
		}
		if err := compiled.Compile(); err != nil {
			return errkit.Newf("could not compile operators got %v", err)
		}
		// llm operators only evaluate once they hold the scan's client; without
		// it every llm path returns a negative result instead of an error.
		protocols.BindLLMOperators(compiled, options)
		request.CompiledOperators = compiled
	}

	// "Port" is a special variable and it should not contains any dsl expressions
	ports := request.getPorts()
	for _, port := range ports {
		if strings.Contains(port, "{{") {
			return errkit.New("'Port' variable cannot contain any dsl expressions")
		}
	}

	var initCompiled *goja.Program

	if request.Init != "" {
		// Validate init syntax for every template, but do not execute unsigned
		// template code during compilation.
		initCompiled, err = compiler.SourceAutoMode(request.Init, false)
		if err != nil {
			return errkit.Newf("could not compile init code: %s", err)
		}
	}

	if initCompiled != nil && request.options.Verified {
		// execute init code if any
		if request.options.Options.Debug || request.options.Options.DebugRequests {
			gologger.Debug().Msgf("[%s] Executing Template Init\n", request.TemplateID)
			var highlightFormatter = "terminal256"
			if request.options.Options.NoColor {
				highlightFormatter = "text"
			}
			var buff bytes.Buffer
			_ = quick.Highlight(&buff, beautifyJavascript(request.Init), "javascript", highlightFormatter, "monokai")
			prettyPrint(request.TemplateID, buff.String())
		}

		opts := &compiler.ExecuteOptions{
			ExecutionId:     request.options.Options.ExecutionId,
			TimeoutVariants: request.options.Options.GetTimeouts(),
			ProxyURL:        request.options.Options.AliveHttpProxy,
			CustomHeaders:   request.options.Options.CustomHeaders,
			Source:          &request.Init,
		}
		// register 'export' function to export variables from init code
		// these are saved in args and are available in pre-condition and request code
		opts.Callback = func(runtime *goja.Runtime) error {
			err := gojs.RegisterFuncWithSignature(runtime, gojs.FuncOpts{
				Name: "set",
				Signatures: []string{
					"set(string, interface{})",
				},
				Description: "set variable from init code. this function is available in init code block only",
				FuncDecl: func(varname string, value any) error {
					if varname == "" {
						return fmt.Errorf("variable name cannot be empty")
					}
					if value == nil {
						return fmt.Errorf("variable value cannot be empty")
					}
					if request.Args == nil {
						request.Args = make(map[string]interface{})
					}
					request.Args[varname] = value
					return nil
				},
			})
			if err != nil {
				return err
			}

			return gojs.RegisterFuncWithSignature(runtime, gojs.FuncOpts{
				Name: "updatePayload",
				Signatures: []string{
					"updatePayload(string, interface{})",
				},
				Description: "update/override any payload from init code. this function is available in init code block only",
				FuncDecl: func(varname string, Value any) error {
					if request.Payloads == nil {
						request.Payloads = make(map[string]interface{})
					}
					if request.generator != nil {
						request.Payloads[varname] = Value
						request.generator, err = generators.New(request.Payloads, request.AttackType.Value, request.options.TemplatePath, options.Catalog, options.Options.AttackType, options.Options)
						if err != nil {
							return err
						}
					} else {
						return fmt.Errorf("payloads not defined and cannot be updated")
					}
					return nil
				},
			})
		}
		opts.Cleanup = func(runtime *goja.Runtime) {
			_ = runtime.GlobalObject().Delete("set")
			_ = runtime.GlobalObject().Delete("updatePayload")
		}

		args := compiler.NewExecuteArgs()
		allVars := generators.MergeMaps(options.Variables.GetAll(), options.Options.Vars.AsMap(), request.options.Constants)
		// proceed with whatever args we have
		args.Args, _, _ = request.evaluateArgs(allVars, options, true)

		result, err := request.options.JsCompiler.ExecuteWithOptions(context.Background(), initCompiled, args, opts)
		if err != nil {
			return errkit.Newf("could not execute pre-condition: %s", err)
		}
		if types.ToString(result["error"]) != "" {
			gologger.Warning().Msgf("[%s] Init failed with error %v\n", request.TemplateID, result["error"])
			return nil
		} else {
			if request.options.Options.Debug || request.options.Options.DebugResponse {
				gologger.Debug().Msgf("[%s] Init executed successfully\n", request.TemplateID)
				gologger.Debug().Msgf("[%s] Init result: %v\n", request.TemplateID, result["response"])
			}
		}
	}

	// compile pre-condition if any
	if request.PreCondition != "" {
		preConditionCompiled, err := compiler.SourceAutoMode(request.PreCondition, false)
		if err != nil {
			return errkit.Newf("could not compile pre-condition: %s", err)
		}
		request.preConditionCompiled = preConditionCompiled
	}

	// compile actual source code
	if request.Code != "" {
		scriptCompiled, err := compiler.SourceAutoMode(request.Code, false)
		if err != nil {
			return errkit.Newf("could not compile javascript code: %s", err)
		}
		request.scriptCompiled = scriptCompiled
	}

	return nil
}

func isFirstValueOfList(existing, reduced interface{}) bool {
	switch values := existing.(type) {
	case []string:
		return len(values) > 0 && reflect.DeepEqual(values[0], reduced)
	case []interface{}:
		return len(values) > 0 && reflect.DeepEqual(values[0], reduced)
	default:
		return false
	}
}

// Options returns executer options for http request
func (r *Request) Options() *protocols.ExecutorOptions {
	return r.options
}

// Requests returns the total number of requests the rule will perform
func (request *Request) Requests() int {
	pre_conditions := 0
	if request.PreCondition != "" {
		pre_conditions = 1
	}
	perPort := 1 + pre_conditions
	if request.generator != nil {
		perPort = utils.SaturatingAddInt(request.generator.NewIterator().Total(), pre_conditions)
	}
	// ExecuteWithResults runs the whole request once per port
	return utils.SaturatingMulInt(perPort, max(1, len(request.getPorts())))
}

// GetID returns the ID for the request if any.
func (request *Request) GetID() string {
	return request.ID
}

// ExecuteWithResults executes the protocol requests and returns results instead of writing them.
func (request *Request) ExecuteWithResults(target *contextargs.Context, dynamicValues, previous output.InternalEvent, callback protocols.OutputEventCallback) error {
	if request.options == nil || !request.options.Verified {
		return errkit.New("refusing to execute unverified javascript template; sign it (-sign) or run a verified template")
	}

	initialTemplateVars := request.options.TemplateVariables(target.MetaInput)
	portDynamicValues := omitUnchangedTemplateValues(dynamicValues, initialTemplateVars)

	// Get default port(s) if specified in template
	ports := request.getPorts()
	if len(ports) == 0 {
		return request.executeWithResults("", target, portDynamicValues, previous, callback)
	}

	var errs []error

	for _, port := range ports {
		err := request.executeWithResults(port, target, portDynamicValues, previous, callback)
		if err != nil {
			errs = append(errs, err)
		}
	}

	return errkit.Join(errs...)
}

func omitUnchangedTemplateValues(values output.InternalEvent, templateVars map[string]interface{}) output.InternalEvent {
	if len(values) == 0 || len(templateVars) == 0 {
		return values
	}
	filtered := make(output.InternalEvent, len(values))
	for key, value := range values {
		if templateValue, ok := templateVars[key]; ok && reflect.DeepEqual(value, templateValue) {
			continue
		}
		filtered[key] = value
	}
	return filtered
}

// dialedAddressHost returns the host of a dialed address, without its port.
func dialedAddressHost(address string) string {
	if host, _, err := net.SplitHostPort(address); err == nil {
		return host
	}

	return address
}

// dialScope records the dials a script makes to the input's host. A url target
// reports the address its own script reached, so a dial to another host, or a
// dial another script left in the history, must not become its address.
type dialScope struct {
	mu     sync.Mutex
	host   string
	dialed string
}

func newDialScope(input string) *dialScope {
	host := inputDialHost(input)
	if ascii, err := idna.ToASCII(host); err == nil && ascii != "" {
		host = ascii
	}
	return &dialScope{host: host}
}

// observe is installed as the dial observer of the execution it belongs to.
func (scope *dialScope) observe(address string, err error) {
	if err != nil {
		return
	}
	host := dialedAddressHost(address)
	if scope.host != "" && host != scope.host {
		return
	}
	scope.mu.Lock()
	if scope.dialed == "" {
		scope.dialed = host
	}
	scope.mu.Unlock()
}

// dialedIP returns the address recorded for the input's host, or the host
// itself when the dialer recorded no address for it. A script that dialed no
// such host reports nothing.
func (scope *dialScope) dialedIP(executionId string) string {
	scope.mu.Lock()
	host := scope.dialed
	scope.mu.Unlock()
	if host == "" {
		return ""
	}
	if dialers := protocolstate.GetDialersWithId(executionId); dialers != nil {
		if ip := dialers.Fastdialer.GetDialedIP(host); ip != "" {
			return ip
		}
	}
	return host
}

// inputDialHost returns the host an event looks its address up by: the input's
// hostname, or the bare host of a scheme-less input.
func inputDialHost(input string) string {
	if parsed, parseErr := urlutil.Parse(input); parseErr == nil && parsed.Hostname() != "" {
		return parsed.Hostname()
	}
	return rawHostname(input)
}

// targetHasScheme reports whether the input starts with a scheme, as in
// https://host/path. A scheme further in, such as the one in
// intranet/redirect?url=http://host, belongs to the path or the query: the
// target itself is still a bare host that the dns fallback can resolve.
func targetHasScheme(input string) bool {
	scheme, _, found := strings.Cut(input, "://")
	if !found || scheme == "" {
		return false
	}

	for index := 0; index < len(scheme); index++ {
		char := scheme[index]
		switch {
		case char >= 'a' && char <= 'z', char >= 'A' && char <= 'Z':
		case index > 0 && (char >= '0' && char <= '9' || char == '+' || char == '-' || char == '.'):
		default:
			return false
		}
	}

	return true
}

// executeWithResults executes the request
func (request *Request) executeWithResults(port string, target *contextargs.Context, dynamicValues, previous output.InternalEvent, callback protocols.OutputEventCallback) error {
	input := target.Clone()
	targetIsURL := targetHasScheme(input.MetaInput.Input)
	// use network port updates input with new port requested in template file
	// and it is ignored if input port is not standard http(s) ports like 80,8080,8081 etc
	// idea is to reduce redundant dials to http ports
	if err := input.UseNetworkPort(port, request.getExcludePorts()); err != nil {
		gologger.Debug().Msgf("Could not network port from constants: %s\n", err)
	}

	hostPort, err := getAddress(input.MetaInput.Input)
	if err != nil {
		request.options.Progress.IncrementFailedRequestsBy(1)
		return err
	}
	if request.skipOnHTTPPort(target.Context(), port, input, hostPort) {
		// Requests() already counted the requests this port now skips
		request.options.Progress.SetRequests(uint64(request.requestsPerPort()))
		request.options.Output.Request(request.options.TemplateID, hostPort, request.Type().String(), errkit.New(skipReason(port)))
		return nil
	}

	hostname, _, _ := net.SplitHostPort(hostPort)
	if hostname == "" {
		hostname = hostPort
	}

	requestOptions := request.options
	templateCtx := request.options.GetTemplateCtx(input.MetaInput)

	optionVars := generators.BuildPayloadFromOptions(request.options.Options)
	payloadValues := generators.CopyMap(optionVars)
	maps.Copy(payloadValues, dynamicValues)

	requestVars := map[string]interface{}{
		"Hostname": hostPort,
		"Host":     hostname,
		"Port":     input.Port(),
	}
	maps.Copy(payloadValues, requestVars)

	hostnameVariables := protocolutils.GenerateDNSVariables(hostname)
	scope := request.options.NewVariablesScope(optionVars)
	request.options.AddTemplateCtxToVariablesScope(input.MetaInput, scope)
	scope.AddData(dynamicValues)
	scope.AddData(requestVars, hostnameVariables, request.options.Constants)

	var interactshURLs []string

	evaluation := request.options.Variables.EvaluateWithInteractshScope(scope, request.options.Interactsh)
	variablesMap := evaluation.Values
	interactshURLs = evaluation.InteractURLs
	if len(evaluation.InteractURLs) > 0 && (request.options.Flow != "" || request.options.IsMultiProtocol) &&
		!javascriptTemplateUsedOtherwise(request.Code, request.PreCondition) {
		texts := request.argumentTexts()
		for _, name := range javascriptTemplateReferences(request.Code, request.PreCondition) {
			texts = append(texts, "{{"+name+"}}")
		}
		interactshURLs = evaluation.InteractURLsFor(texts...)
	}

	payloadValues = generators.MergeMaps(payloadValues, variablesMap, requestVars, hostnameVariables, request.options.Constants)

	// export all variables to template context
	valuesForTemplateCtx := payloadValues
	if request.options.Flow != "" {
		// A flow request receives flattened scalars in dynamicValues while the
		// template context keeps a multi-value extract as a list for the flow
		// script. Keep that list in the shared context while the scalar is
		// still rendered into the request args.
		valuesForTemplateCtx = generators.CopyMap(payloadValues)
		for key, value := range dynamicValues {
			existing, ok := templateCtx.Get(key)
			if ok && isFirstValueOfList(existing, value) {
				valuesForTemplateCtx[key] = existing
			}
		}
	}
	templateCtx.Merge(valuesForTemplateCtx)
	templateCtx.MergeTemplateVariables(evaluation.TemplateValues)

	if vardump.EnableVarDump {
		gologger.Debug().Msgf("JavaScript Protocol request variables: %s\n", vardump.DumpVariables(payloadValues))
	}

	if request.PreCondition != "" {
		payloads := generators.MergeMaps(payloadValues, previous)

		if request.options.Options.Debug || request.options.Options.DebugRequests {
			gologger.Debug().Msgf("[%s] Executing Precondition for request\n", request.TemplateID)

			var highlightFormatter = "terminal256"
			if requestOptions.Options.NoColor {
				highlightFormatter = "text"
			}

			var buff bytes.Buffer
			_ = quick.Highlight(&buff, beautifyJavascript(request.PreCondition), "javascript", highlightFormatter, "monokai")

			prettyPrint(request.TemplateID, buff.String())
		}

		argsCopy, argURLs, err := request.getArgsCopy(input, payloads, requestOptions, true)
		if err != nil {
			return err
		}

		interactshURLs = append(interactshURLs, argURLs...)
		argsCopy.TemplateCtx = templateCtx.GetAll()

		ctx := input.Context()
		ticket, err := request.options.StreamLimit.Acquire(ctx, hostPort)
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			ticket.Release(hostlimit.Outcome{})
			return err
		}
		// A precondition that fails still produces an event, and its dials are the
		// only address that event can report.
		preConditionDials := newDialScope(input.MetaInput.Input)
		preConditionCtx := protocolstate.WithDialObserver(ctx, preConditionDials.observe)
		result, err := request.options.JsCompiler.ExecuteWithOptions(preConditionCtx, request.preConditionCompiled, argsCopy,
			&compiler.ExecuteOptions{
				ExecutionId:     requestOptions.Options.ExecutionId,
				TimeoutVariants: requestOptions.Options.GetTimeouts(),
				ProxyURL:        requestOptions.Options.AliveHttpProxy,
				CustomHeaders:   requestOptions.Options.CustomHeaders,
				Source:          &request.PreCondition,
			},
		)
		ticket.Release(hostlimit.Outcome{})

		request.options.Progress.IncrementRequests()

		// if precondition was successful
		if err == nil && result.GetSuccess() {
			if request.options.Options.Debug || request.options.Options.DebugRequests {
				gologger.Debug().Msgf("[%s] Precondition for request was satisfied\n", request.TemplateID)
			}
		} else {
			// Requests() already counted the requests this run now skips
			skipped := 1
			if request.generator != nil {
				skipped = request.generator.NewIterator().Total()
			}
			if err != nil {
				request.options.Progress.IncrementFailedRequestsBy(int64(skipped))
			} else {
				request.options.Progress.SetRequests(uint64(skipped))
			}

			var outError error

			// if js code failed to execute
			if err != nil {
				outError = errkit.Append(errkit.New("pre-condition not satisfied skipping template execution"), err)
			} else {
				// execution successful but pre-condition returned false
				outError = errkit.New("pre-condition not satisfied skipping template execution")
			}

			results := map[string]interface{}(result)
			results["error"] = outError.Error()

			// generate and return failed event
			data, genErr := request.generateEventData(input, targetIsURL, results, hostPort, preConditionDials.dialedIP(requestOptions.Options.ExecutionId))
			if genErr != nil {
				return genErr
			}
			data = generators.MergeMaps(data, payloadValues)
			event := eventcreator.CreateEventWithAdditionalOptions(request, data, request.options.Options.Debug || request.options.Options.DebugResponse, func(wrappedEvent *output.InternalWrappedEvent) {
				allVars := argsCopy.Map()
				allVars = generators.MergeMaps(allVars, data)
				wrappedEvent.OperatorsResult.PayloadValues = allVars
			})

			callback(event)

			return err
		}
	}

	if request.generator != nil && request.Threads > 1 {
		return request.executeRequestParallel(target.Context(), hostPort, hostname, input, targetIsURL, payloadValues, callback, interactshURLs)
	}

	var gotMatches bool
	if request.generator != nil {
		iterator := request.generator.NewIterator()

		for {
			value, ok := iterator.Value()
			if !ok {
				return nil
			}

			select {
			case <-input.Context().Done():
				return input.Context().Err()
			default:
			}

			renderedValue, err := render.RenderMap(render.MapInput{
				EvalContext:  request.options.EvalContext(),
				Source:       value,
				Data:         payloadValues,
				Values:       generators.MergeMaps(value, payloadValues),
				Interactsh:   request.options.Interactsh,
				InteractURLs: interactshURLs,
			})
			if err != nil {
				return errors.Wrap(err, "could not evaluate payload helper expressions")
			}

			if err := request.executeRequestWithPayloads(input.Context(), hostPort, input, targetIsURL, hostname, renderedValue.Values, nil, func(result *output.InternalWrappedEvent) {
				if result.OperatorsResult != nil && result.OperatorsResult.Matched {
					gotMatches = true
				}
				callback(result)
			}, requestOptions, renderedValue.InteractURLs); err != nil {
				if errors.Is(err, input.Context().Err()) || errkit.IsNetworkPermanentErr(err) {
					// gologger.Verbose().Msgf("Could not execute request: %s\n", err)
					return err
				}
			}

			// If this was a match, and we want to stop at first match, skip all further requests.
			shouldStopAtFirstMatch := request.options.Options.StopAtFirstMatch || request.StopAtFirstMatch
			if shouldStopAtFirstMatch && gotMatches {
				return nil
			}
		}
	}
	return request.executeRequestWithPayloads(input.Context(), hostPort, input, targetIsURL, hostname, nil, payloadValues, callback, requestOptions, interactshURLs)
}

func (request *Request) executeRequestParallel(ctxParent context.Context, hostPort, hostname string, input *contextargs.Context, targetIsURL bool, payloadValues map[string]interface{}, callback protocols.OutputEventCallback, interactshURLs []string) error {
	threads := request.Threads
	if threads == 0 {
		threads = 1
	}

	ctx, cancel := context.WithCancelCause(ctxParent)
	defer cancel(nil)

	requestOptions := request.options
	gotmatches := &atomic.Bool{}

	var (
		errMu  sync.Mutex
		runErr error
	)

	setRunErr := func(err error) {
		if err == nil {
			return
		}

		errMu.Lock()
		if runErr == nil {
			runErr = err
		}
		errMu.Unlock()

		cancel(err)
	}

	// if request threads matches global payload concurrency we follow it
	shouldFollowGlobal := threads == request.options.Options.PayloadConcurrency

	sg, _ := syncutil.New(syncutil.WithSize(threads))

	if request.generator != nil {
		iterator := request.generator.NewIterator()
	iteratorLoop:
		for {
			value, ok := iterator.Value()
			if !ok {
				break
			}

			select {
			case <-input.Context().Done():
				break iteratorLoop
			case <-ctx.Done():
				break iteratorLoop
			default:
			}

			// resize check point - nop if there are no changes
			if shouldFollowGlobal && sg.Size != request.options.Options.PayloadConcurrency {
				if err := sg.Resize(ctxParent, request.options.Options.PayloadConcurrency); err != nil {
					gologger.Warning().Msgf("Could not resize workpool: %s\n", err)
				}
			}

			renderedValue, err := render.RenderMap(render.MapInput{
				EvalContext:  request.options.EvalContext(),
				Source:       value,
				Data:         payloadValues,
				Values:       generators.MergeMaps(value, payloadValues),
				Interactsh:   request.options.Interactsh,
				InteractURLs: interactshURLs,
			})
			if err != nil {
				setRunErr(errors.Wrap(err, "could not evaluate payload helper expressions"))
				break
			}

			if err := sg.AddWithContext(ctx); err != nil {
				if !errors.Is(err, ctx.Err()) {
					setRunErr(err)
				}
				break iteratorLoop
			}
			go func(value map[string]interface{}, urls []string) {
				defer sg.Done()
				if ctx.Err() != nil {
					// work already done exit
					return
				}

				shouldStopAtFirstMatch := request.options.Options.StopAtFirstMatch || request.StopAtFirstMatch
				if err := request.executeRequestWithPayloads(ctx, hostPort, input, targetIsURL, hostname, value, nil, func(result *output.InternalWrappedEvent) {
					if result.OperatorsResult != nil && result.OperatorsResult.Matched {
						gotmatches.Store(true)
					}
					callback(result)
				}, requestOptions, urls); err != nil {
					if !errors.Is(err, ctx.Err()) && errkit.IsNetworkPermanentErr(err) {
						setRunErr(err)
						return
					}
				}

				// If this was a match, and we want to stop at first match, skip all further requests.
				if shouldStopAtFirstMatch && gotmatches.Load() {
					cancel(nil)
					return
				}
			}(renderedValue.Values, renderedValue.InteractURLs)
		}
	}

	sg.Wait()

	if runErr != nil {
		return runErr
	}

	return ctxParent.Err()
}

func (request *Request) executeRequestWithPayloads(
	ctx context.Context,
	hostPort string,
	input *contextargs.Context,
	targetIsURL bool,
	_ string,
	payload map[string]interface{},
	previous output.InternalEvent,
	callback protocols.OutputEventCallback,
	requestOptions *protocols.ExecutorOptions,
	interactshURLs []string,
) error {
	interactshURLs = append([]string(nil), interactshURLs...)
	payloadValues := generators.MergeMaps(payload, previous)

	argsCopy, argURLs, err := request.getArgsCopy(input, payloadValues, requestOptions, false)
	if err != nil {
		return err
	}

	interactshURLs = append(interactshURLs, argURLs...)
	if request.options.HasTemplateCtx(input.MetaInput) {
		argsCopy.TemplateCtx = request.options.GetTemplateCtx(input.MetaInput).GetAll()
	} else {
		argsCopy.TemplateCtx = map[string]interface{}{}
	}

	// a script's network calls are not visible here, so like progress it is
	// limited as one request per execution
	if err := request.options.HostBackoffWait(ctx, hostPort); err != nil {
		return err
	}
	if err := request.options.RateLimitTakeContext(ctx, hostPort); err != nil {
		return err
	}

	// The script holds one stream slot while it runs. Its errors cannot be
	// classified, so it only counts against the endpoint and never cuts the
	// limit: this can lower concurrency, never raise it.
	ticket, err := request.options.StreamLimit.Acquire(ctx, hostPort)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		ticket.Release(hostlimit.Outcome{})
		return err
	}
	// A url target reports the address this script dialed, so record the dials
	// it makes here: the dialer history is keyed by hostname and shared across
	// the execution, so an entry for the same host can come from another script.
	scriptDials := newDialScope(input.MetaInput.Input)
	ctx = protocolstate.WithDialObserver(ctx, func(address string, err error) {
		// The observer reports the address as dialed, which is the host the event
		// looks its address up by; the lookup itself happens after the script,
		// when the dialer has recorded it.
		scriptDials.observe(address, err)
		if request.options.HostBackoff != nil {
			// the script's own dials are the only signal: report them as they happen
			request.options.HostBackoffObserveDial(address, err)
		}
	})
	results, err := request.options.JsCompiler.ExecuteWithOptions(ctx, request.scriptCompiled, argsCopy,
		&compiler.ExecuteOptions{
			ExecutionId:     requestOptions.Options.ExecutionId,
			TimeoutVariants: requestOptions.Options.GetTimeouts(),
			ProxyURL:        requestOptions.Options.AliveHttpProxy,
			CustomHeaders:   requestOptions.Options.CustomHeaders,
			Source:          &request.Code,
		},
	)
	ticket.Release(hostlimit.Outcome{})
	if err != nil {
		// shouldn't fail even if it returned error instead create a failure event
		results = compiler.ExecuteResult{"success": false, "error": err.Error()}
	}
	request.options.Progress.IncrementRequests()
	requestOptions.Output.Request(requestOptions.TemplateID, hostPort, request.Type().String(), err)
	gologger.Verbose().Msgf("[%s] Sent Javascript request to %s", request.options.TemplateID, hostPort)

	if requestOptions.Options.Debug || requestOptions.Options.DebugRequests || requestOptions.Options.StoreResponse {
		msg := fmt.Sprintf("[%s] Dumped Javascript request for %s:\nVariables:\n %v", requestOptions.TemplateID, input.MetaInput.Input, vardump.DumpVariables(argsCopy.Args))

		if requestOptions.Options.Debug || requestOptions.Options.DebugRequests {
			gologger.Debug().Str("address", input.MetaInput.Input).Msg(msg)
			var highlightFormatter = "terminal256"
			if requestOptions.Options.NoColor {
				highlightFormatter = "text"
			}
			var buff bytes.Buffer
			_ = quick.Highlight(&buff, beautifyJavascript(request.Code), "javascript", highlightFormatter, "monokai")
			prettyPrint(request.TemplateID, buff.String())
		}
		if requestOptions.Options.StoreResponse {
			request.options.Output.WriteStoreDebugData(input.MetaInput.Input, request.options.TemplateID, request.Type().String(), msg)
		}
	}

	values := mapsutil.Merge(payloadValues, results)
	// Only the host this script dialed is looked up, so an entry another script
	// left for the same host does not become this event's address.
	scriptDialedIP := scriptDials.dialedIP(request.options.Options.ExecutionId)
	// generate event data
	data, genErr := request.generateEventData(input, targetIsURL, values, hostPort, scriptDialedIP)
	if genErr != nil {
		return genErr
	}

	// add and get values from templatectx
	request.options.AddTemplateVars(input.MetaInput, request.Type(), request.GetID(), data)
	data = generators.MergeMaps(data, request.options.GetTemplateCtx(input.MetaInput).GetAll())

	if requestOptions.Options.Debug || requestOptions.Options.DebugRequests || requestOptions.Options.StoreResponse {
		msg := fmt.Sprintf("[%s] Dumped Javascript response for %s:\n%v", requestOptions.TemplateID, input.MetaInput.Input, vardump.DumpVariables(results))
		if requestOptions.Options.Debug || requestOptions.Options.DebugRequests {
			gologger.Debug().Str("address", input.MetaInput.Input).Msg(msg)
		}
		if requestOptions.Options.StoreResponse {
			request.options.Output.WriteStoreDebugData(input.MetaInput.Input, request.options.TemplateID, request.Type().String(), msg)
		}
	}

	if _, ok := data["error"]; ok {
		event := eventcreator.CreateEventWithAdditionalOptions(request, generators.MergeMaps(data, payloadValues), request.options.Options.Debug || request.options.Options.DebugResponse, func(wrappedEvent *output.InternalWrappedEvent) {
			wrappedEvent.OperatorsResult.PayloadValues = payload
		})
		callback(event)
		return err
	}

	if request.options.Interactsh != nil {
		request.options.Interactsh.MakePlaceholders(interactshURLs, data)
	}

	var event *output.InternalWrappedEvent
	if len(interactshURLs) == 0 {
		event = eventcreator.CreateEventWithAdditionalOptions(request, generators.MergeMaps(data, payloadValues), request.options.Options.Debug || request.options.Options.DebugResponse, func(wrappedEvent *output.InternalWrappedEvent) {
			wrappedEvent.OperatorsResult.PayloadValues = payload
		})
		callback(event)
	} else if request.options.Interactsh != nil {
		event = &output.InternalWrappedEvent{InternalEvent: data, UsesInteractsh: true}
		request.options.RegisterInteractshRequest(interactshURLs, &interactsh.RequestData{
			MakeResultFunc: request.MakeResultEvent,
			Event:          event,
			Operators:      request.CompiledOperators,
			MatchFunc:      request.Match,
			ExtractFunc:    request.Extract,
		})
	}
	return nil
}

// rawHostname extracts the host from inputs urlutil.Parse treats as relative
// or rejects, such as single-label URLs and non-http schemes.
func rawHostname(input string) string {
	if scheme, rest, ok := strings.Cut(input, "://"); ok && !strings.ContainsAny(scheme, "/?#") {
		input = rest
	}
	if i := strings.IndexAny(input, "/?#"); i >= 0 {
		input = input[:i]
	}
	if i := strings.LastIndex(input, "@"); i >= 0 {
		input = input[i+1:]
	}
	if host, _, err := net.SplitHostPort(input); err == nil {
		return host
	}
	return strings.TrimSuffix(strings.TrimPrefix(input, "["), "]")
}

// generateEventData generates event data for the request
func (request *Request) generateEventData(input *contextargs.Context, targetIsURL bool, values map[string]interface{}, matched string, scriptDialedIP string) (map[string]interface{}, error) {
	dialers := protocolstate.GetDialersWithId(request.options.Options.ExecutionId)
	if dialers == nil {
		return nil, fmt.Errorf("dialers not initialized for %s", request.options.Options.ExecutionId)
	}

	data := make(map[string]interface{})
	maps.Copy(data, values)
	data["type"] = request.Type().String()
	data["request-pre-condition"] = beautifyJavascript(request.PreCondition)
	data["request"] = beautifyJavascript(request.Code)
	data["host"] = input.MetaInput.Input
	data["matched"] = matched
	data["template-path"] = request.options.TemplatePath
	data["template-id"] = request.options.TemplateID
	data["template-info"] = request.options.TemplateInfo
	if request.StopAtFirstMatch || request.options.StopAtFirstMatch {
		data["stop-at-first-match"] = true
	}
	// add ip address to data
	if input.MetaInput.CustomIP != "" {
		data["ip"] = input.MetaInput.CustomIP
	} else {
		// context: https://github.com/projectdiscovery/nuclei/issues/5021
		// Dialer history is keyed by bare hostname, so drop the scheme, port,
		// path, and IPv6 brackets before the lookup.
		hostname := input.MetaInput.Input
		if host := inputDialHost(hostname); host != "" {
			hostname = host
		}
		if targetIsURL {
			// A url target reports the address this script dialed, and nothing
			// when it dialed nothing: an entry in the history for the same host
			// can come from another script under the same execution. An input
			// that is an address reports itself.
			if iputil.IsIP(hostname) {
				data["ip"] = hostname
			} else {
				data["ip"] = scriptDialedIP
			}
		} else {
			data["ip"] = dialers.Fastdialer.GetDialedIP(hostname)
			// if input itself was an ip, use it
			if iputil.IsIP(hostname) {
				data["ip"] = hostname
			}
		}

		// if ip is not found,this is because ssh and other protocols do not use fastdialer
		// although its not perfect due to its use case dial and get ip
		//
		// Resolving the host is a live lookup, so it stays on the input this
		// fallback was written for: a bare host, optionally with a port. A URL
		// target gets its ip from the dial the script made, if it made one.
		if data["ip"] == "" && !targetIsURL {
			dnsData, err := dialers.Fastdialer.GetDNSData(hostname)
			if err == nil {
				for _, v := range dnsData.A {
					data["ip"] = v
					break
				}
				if data["ip"] == "" {
					for _, v := range dnsData.AAAA {
						data["ip"] = v
						break
					}
				}
			}
		}
	}
	return data, nil
}

func (request *Request) getArgsCopy(input *contextargs.Context, payloadValues map[string]interface{}, requestOptions *protocols.ExecutorOptions, ignoreErrors bool) (*compiler.ExecuteArgs, []string, error) {
	// Template args from payloads
	argsCopy, interactshURLs, err := request.evaluateArgs(payloadValues, requestOptions, ignoreErrors)
	if err != nil {
		requestOptions.Output.Request(requestOptions.TemplateID, input.MetaInput.Input, request.Type().String(), err)
		requestOptions.Progress.IncrementFailedRequestsBy(1)

		return nil, nil, err
	}

	// "Port" is a special variable that is considered as network port
	// and is conditional based on input port and default port specified in input
	argsCopy["Port"] = input.Port()

	return &compiler.ExecuteArgs{Args: argsCopy}, interactshURLs, nil
}

// argumentTexts returns the raw argument and payload template text. Only
// variables referenced by these texts belong to the request.
func (request *Request) argumentTexts() []string {
	texts := make([]string, 0, len(request.Args)+len(request.Payloads))
	for _, value := range request.Args {
		if text, ok := value.(string); ok {
			texts = append(texts, text)
		}
	}
	for _, value := range request.Payloads {
		texts = append(texts, types.ToString(value))
	}

	return texts
}

var (
	javascriptTemplateProperty   = regexp.MustCompile(`\btemplate\s*\.\s*([A-Za-z_$][A-Za-z0-9_$]*)`)
	javascriptTemplateIdentifier = regexp.MustCompile(`\btemplate\b`)
	javascriptTemplateIndex      = regexp.MustCompile(`\btemplate\s*\[\s*(?:'([^']+)'|"([^"]+)")\s*\]`)
)

// javascriptWithoutCommentLines drops lines whose first non-blank characters
// are //. Strings, block comments, and trailing comments stay unchanged so an
// ambiguous use keeps every callback URL.
func javascriptWithoutCommentLines(source string) string {
	if !strings.Contains(source, "//") {
		return source
	}
	lines := strings.Split(source, "\n")
	for i, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), "//") {
			lines[i] = ""
		}
	}
	return strings.Join(lines, "\n")
}

// javascriptStringValue unescapes a JavaScript string literal body captured
// from a bracket property, such as template["oa\u0073t"].
func javascriptStringValue(raw string) string {
	if !strings.Contains(raw, `\`) {
		return raw
	}
	var value strings.Builder
	for i := 0; i < len(raw); i++ {
		char := raw[i]
		if char != '\\' || i+1 >= len(raw) {
			value.WriteByte(char)
			continue
		}
		i++
		switch raw[i] {
		case 'n':
			value.WriteByte('\n')
		case 'r':
			value.WriteByte('\r')
		case 't':
			value.WriteByte('\t')
		case 'b':
			value.WriteByte('\b')
		case 'f':
			value.WriteByte('\f')
		case 'v':
			value.WriteByte('\v')
		case '0':
			value.WriteByte(0)
		case '\n':
		case '\r':
			if i+1 < len(raw) && raw[i+1] == '\n' {
				i++
			}
		case 'x':
			if i+2 < len(raw) {
				if code, err := strconv.ParseUint(raw[i+1:i+3], 16, 8); err == nil {
					value.WriteByte(byte(code))
					i += 2
					continue
				}
			}
			value.WriteByte('x')
		case 'u':
			if i+1 < len(raw) && raw[i+1] == '{' {
				if end := strings.IndexByte(raw[i+2:], '}'); end >= 0 {
					if code, err := strconv.ParseUint(raw[i+2:i+2+end], 16, 32); err == nil && code <= 0x10FFFF {
						value.WriteRune(rune(code))
						i += end + 2
						continue
					}
				}
				value.WriteByte('u')
				continue
			}
			if i+4 < len(raw) {
				if code, err := strconv.ParseUint(raw[i+1:i+5], 16, 16); err == nil {
					character := rune(code)
					if character >= 0xD800 && character <= 0xDBFF && i+10 < len(raw) && raw[i+5] == '\\' && raw[i+6] == 'u' {
						if low, err := strconv.ParseUint(raw[i+7:i+11], 16, 16); err == nil && low >= 0xDC00 && low <= 0xDFFF {
							character = 0x10000 + (character-0xD800)<<10 + (rune(low) - 0xDC00)
							i += 6
						}
					}
					value.WriteRune(character)
					i += 4
					continue
				}
			}
			value.WriteByte('u')
		default:
			value.WriteByte(raw[i])
		}
	}
	return value.String()
}

// javascriptTemplateUsedOtherwise reports whether the sources use the template
// object in any way other than template.name or template['name'], such as
// passing it to a function or destructuring it.
func javascriptTemplateUsedOtherwise(sources ...string) bool {
	for _, source := range sources {
		source = javascriptWithoutCommentLines(source)
		uses := len(javascriptTemplateIdentifier.FindAllStringIndex(source, -1))
		named := len(javascriptTemplateProperty.FindAllStringIndex(source, -1)) +
			len(javascriptTemplateIndex.FindAllStringIndex(source, -1))
		if uses > named {
			return true
		}
	}

	return false
}

// javascriptTemplateReferences returns the template variable names read as
// literal properties of the JavaScript template object.
func javascriptTemplateReferences(sources ...string) []string {
	var names []string
	seen := make(map[string]struct{})
	for _, source := range sources {
		source = javascriptWithoutCommentLines(source)
		for _, match := range javascriptTemplateProperty.FindAllStringSubmatch(source, -1) {
			if _, ok := seen[match[1]]; !ok {
				seen[match[1]] = struct{}{}
				names = append(names, match[1])
			}
		}
		for _, match := range javascriptTemplateIndex.FindAllStringSubmatch(source, -1) {
			name := match[1]
			if name == "" {
				name = match[2]
			}
			name = javascriptStringValue(name)
			if _, ok := seen[name]; !ok {
				seen[name] = struct{}{}
				names = append(names, name)
			}
		}
	}

	return names
}

// evaluateArgs evaluates arguments using available payload values and returns a copy of args
func (request *Request) evaluateArgs(payloadValues map[string]interface{}, _ *protocols.ExecutorOptions, ignoreErrors bool) (map[string]interface{}, []string, error) {
	argsCopy := make(map[string]interface{})

	var interactshURLs []string

mainLoop:
	for k, v := range request.Args {
		if vVal, ok := v.(string); ok && strings.Contains(vVal, "{") {
			result, dataErr := render.Render(render.Input{
				EvalContext:  request.options.EvalContext(),
				Text:         vVal,
				Values:       payloadValues,
				Interactsh:   request.options.Interactsh,
				InteractURLs: interactshURLs,
			})
			if dataErr != nil {
				return nil, nil, errors.Wrap(dataErr, "could not evaluate template expressions")
			}

			interactshURLs = result.InteractURLs

			if result.Text == vVal && ignoreErrors {
				argsCopy[k] = ""
				continue mainLoop
			}

			argsCopy[k] = result.Text
		} else {
			argsCopy[k] = v
		}
	}
	return argsCopy, interactshURLs, nil
}

// RequestPartDefinitions contains a mapping of request part definitions and their
// description. Multiple definitions are separated by commas.
// Definitions not having a name (generated on runtime) are prefixed & suffixed by <>.
var RequestPartDefinitions = map[string]string{
	"type":     "Type is the type of request made",
	"response": "Javascript protocol result response",
	"host":     "Host is the input to the template",
	"matched":  "Matched is the input which was matched upon",
}

// getAddress returns the address of the host to make request to
func getAddress(toTest string) (string, error) {
	urlx, err := urlutil.Parse(toTest)
	if err != nil {
		// use given input instead of url parsing failure
		return toTest, nil
	}
	return urlx.Host, nil
}

// Match performs matching operation for a matcher on model and returns:
// true and a list of matched snippets if the matcher type is supports it
// otherwise false and an empty string slice
func (request *Request) Match(data map[string]interface{}, matcher *matchers.Matcher) (bool, []string) {
	return protocols.MakeDefaultMatchFuncWithExecutorOptions(data, matcher, request.options)
}

// Extract performs extracting operation for an extractor on model and returns true or false.
func (request *Request) Extract(data map[string]interface{}, matcher *extractors.Extractor) map[string]struct{} {
	return protocols.MakeDefaultExtractFuncWithExecutorOptions(data, matcher, request.options)
}

// MakeResultEvent creates a result event from internal wrapped event
func (request *Request) MakeResultEvent(wrapped *output.InternalWrappedEvent) []*output.ResultEvent {
	return protocols.MakeDefaultResultEvent(request, wrapped)
}

// GetCompiledOperators returns a list of the compiled operators
func (request *Request) GetCompiledOperators() []*operators.Operators {
	return []*operators.Operators{request.CompiledOperators}
}

// Type returns the type of the protocol request
func (request *Request) Type() templateTypes.ProtocolType {
	return templateTypes.JavascriptProtocol
}

func (request *Request) getPorts() []string {
	for k, v := range request.Args {
		if strings.EqualFold(k, "Port") {
			portStr := types.ToString(v)
			ports := []string{}
			for p := range strings.SplitSeq(portStr, ",") {
				trimmed := strings.TrimSpace(p)
				if trimmed != "" {
					ports = append(ports, trimmed)
				}
			}
			return sliceutil.Dedupe(ports)
		}
	}
	return []string{}
}

func (request *Request) getExcludePorts() string {
	for k, v := range request.Args {
		if strings.EqualFold(k, "exclude-ports") {
			return types.ToString(v)
		}
	}
	return ""
}

func (request *Request) MakeResultEventItem(wrapped *output.InternalWrappedEvent) *output.ResultEvent {
	fields := protocolutils.GetJsonFieldsFromURL(types.ToString(wrapped.InternalEvent["host"]))
	if types.ToString(wrapped.InternalEvent["ip"]) != "" {
		fields.Ip = types.ToString(wrapped.InternalEvent["ip"])
	}
	data := &output.ResultEvent{
		TemplateID:       types.ToString(wrapped.InternalEvent["template-id"]),
		TemplatePath:     types.ToString(wrapped.InternalEvent["template-path"]),
		Info:             wrapped.InternalEvent["template-info"].(model.Info),
		TemplateVerifier: request.options.TemplateVerifier,
		Type:             types.ToString(wrapped.InternalEvent["type"]),
		Host:             fields.Host,
		Port:             fields.Port,
		URL:              fields.URL,
		Matched:          types.ToString(wrapped.InternalEvent["matched"]),
		Metadata:         wrapped.OperatorsResult.PayloadValues,
		ExtractedResults: wrapped.OperatorsResult.OutputExtracts,
		Timestamp:        time.Now(),
		MatcherStatus:    true,
		Request:          types.ToString(wrapped.InternalEvent["request"]),
		Response:         types.ToString(wrapped.InternalEvent["response"]),
		IP:               fields.Ip,
		TemplateEncoded:  request.options.EncodeTemplate(),
		Error:            types.ToString(wrapped.InternalEvent["error"]),
	}
	return data
}

func beautifyJavascript(code string) string {
	opts := jsbeautifier.DefaultOptions()
	beautified, err := jsbeautifier.Beautify(&code, opts)
	if err != nil {
		return code
	}
	return beautified
}

func prettyPrint(templateId string, buff string) {
	if buff == "" {
		return
	}
	lines := strings.Split(buff, "\n")
	final := make([]string, 0, len(lines))
	for _, v := range lines {
		if v != "" {
			final = append(final, "\t"+v)
		}
	}
	gologger.Debug().Msgf(" [%v] Javascript Code:\n\n%v\n\n", templateId, strings.Join(final, "\n"))
}

// UpdateOptions replaces this request's options with a new copy
func (r *Request) UpdateOptions(opts *protocols.ExecutorOptions) {
	r.Operators = protocols.CloneOperators(r.Operators)
	r.CompiledOperators = nil
	if r.options == nil {
		if opts != nil {
			r.options = opts.Copy()
		}
		return
	}
	r.options = r.options.Copy()
	r.options.ApplyNewEngineOptions(opts)
}
