package code

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/alecthomas/chroma/v2/quick"
	"github.com/ditashi/jsbeautifier-go/jsbeautifier"
	"github.com/projectdiscovery/goja"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/govaluate"
	"github.com/projectdiscovery/gozero"
	"github.com/projectdiscovery/gozero/sandbox"
	gozerotypes "github.com/projectdiscovery/gozero/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/js/compiler"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/common/dsl"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/extractors"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/generators"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/helpers/eventcreator"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/helpers/responsehighlighter"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/interactsh"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/utils/vardump"
	protocolutils "github.com/projectdiscovery/nuclei/v3/pkg/protocols/utils"
	templateTypes "github.com/projectdiscovery/nuclei/v3/pkg/templates/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/utils/errkit"
)

const (
	// The variable name excludes "$": a $-reference inside the call is a bash
	// reference substituted textually by the runtime, and must fall through to
	// the bash alternative below instead of being swallowed as a python name.
	pythonEnvRegex = `os\.getenv\(['"]([^'"$]+)['"]\)`
)

var (
	// pythonEnvRegexCompiled is the compiled regex for python environment variables
	pythonEnvRegexCompiled = regexp.MustCompile(pythonEnvRegex)
	// ErrCodeExecutionDeadline is the error returned when allotted time for script execution exceeds
	ErrCodeExecutionDeadline = errkit.New("code execution deadline exceeded").SetKind(errkit.ErrKindDeadline).Build()
)

type Sandbox struct {
	WorkingDir string `yaml:"working-dir,omitempty" json:"working-dir,omitempty" jsonschema:"title=working-dir,description=Working directory"`
	Image      string `yaml:"image,omitempty" json:"image,omitempty" jsonschema:"title=image,description=Image"`
}

// Request is a request for the SSL protocol
type Request struct {
	// Operators for the current request go here.
	operators.Operators `yaml:",inline,omitempty"`
	CompiledOperators   *operators.Operators `yaml:"-" json:"-"`

	// ID is the optional id of the request
	ID string `yaml:"id,omitempty" json:"id,omitempty" jsonschema:"title=id of the request,description=ID is the optional ID of the Request"`
	// description: |
	//   Engine type
	Engine  []string `yaml:"engine,omitempty" json:"engine,omitempty" jsonschema:"title=engine,description=Engine"`
	Sandbox *Sandbox `yaml:"sandbox,omitempty" json:"sandbox,omitempty" jsonschema:"title=sandbox,description=Sandbox"`
	// description: |
	//   PreCondition is a condition which is evaluated before sending the request.
	PreCondition string `yaml:"pre-condition,omitempty" json:"pre-condition,omitempty" jsonschema:"title=pre-condition for the request,description=PreCondition is a condition which is evaluated before sending the request"`
	// description: |
	//   Engine Arguments
	Args []string `yaml:"args,omitempty" json:"args,omitempty" jsonschema:"title=args,description=Args"`
	// description: |
	//   Pattern preferred for file name
	Pattern string `yaml:"pattern,omitempty" json:"pattern,omitempty" jsonschema:"title=pattern,description=Pattern"`
	// description: |
	//   Source File/Snippet
	Source string `yaml:"source,omitempty" json:"source,omitempty" jsonschema:"title=source file/snippet,description=Source snippet"`

	options              *protocols.ExecutorOptions `yaml:"-" json:"-"`
	preConditionCompiled *goja.Program              `yaml:"-" json:"-"`
	gozero               *gozero.Gozero             `yaml:"-" json:"-"`
}

// Compile compiles the request generators preparing any requests possible.
func (request *Request) Compile(options *protocols.ExecutorOptions) error {
	request.options = options

	// A declared sandbox is the isolation the template asked for, so a partial
	// one is refused rather than dropped: gozero's docker sandbox needs both an
	// image and a working directory, and a request with either one missing
	// would otherwise run its source directly on the host.
	if request.Sandbox != nil {
		if request.Sandbox.Image == "" {
			return errkit.New("code request sandbox.image is required: a sandbox without an image would run on the host")
		}
		if request.Sandbox.WorkingDir == "" {
			return errkit.New("code request sandbox.working-dir is required: a sandbox without a working directory would run on the host")
		}
	}

	gozeroOptions := &gozero.Options{
		Engines:                  request.Engine,
		Args:                     request.Args,
		EarlyCloseFileDescriptor: true,
	}

	if options.Options.Debug || options.Options.DebugResponse {
		// enable debug mode for gozero
		gozeroOptions.DebugMode = true
	}

	engine, err := gozero.New(gozeroOptions)
	if err != nil {
		errMsg := fmt.Sprintf("[%s] engines '%s' not available on host", options.TemplateID, strings.Join(request.Engine, ","))

		// NOTE(dwisiswant0): In validation mode, skip engine avail check to
		// allow template validation w/o requiring all engines to be installed
		// on the host.
		//
		// TODO: Ideally, error checking should be done at the highest level
		// (e.g. runner, main function). For example, we can reuse errors[1][2]
		// from the `projectdiscovery/gozero` package and wrap (yes, not string
		// format[3][4]) em inside `projectdiscovery/utils/errors` package to
		// preserve error semantics and enable runtime type assertion via
		// builtin `errors.Is` func for granular err handling in the call stack.
		//
		// [1]: https://github.com/projectdiscovery/gozero/blob/v0.0.3/gozero.go#L20
		// [2]: https://github.com/projectdiscovery/gozero/blob/v0.0.3/gozero.go#L35
		// [3]: https://github.com/projectdiscovery/utils/blob/v0.4.21/errors/enriched.go#L85
		// [4]: https://github.com/projectdiscovery/utils/blob/v0.4.21/errors/enriched.go#L137
		if options.Options.Validate {
			options.Logger.Error().Msgf("%s <- %s", errMsg, err)
		} else {
			return errkit.Wrap(err, errMsg)
		}
	} else {
		request.gozero = engine
	}

	// The source is written out per run, the same way the input of a run is, so
	// nothing is left on disk or held open between runs. This one only proves
	// the source can be written at all.
	src, err := gozero.NewSourceWithString(request.Source, request.Pattern, request.options.TemporaryDirectory)
	if err != nil {
		return err
	}
	if cleanupErr := src.Cleanup(); cleanupErr != nil {
		return cleanupErr
	}

	if len(request.Matchers) > 0 || len(request.Extractors) > 0 {
		compiled := &request.Operators
		compiled.ExcludeMatchers = options.ExcludeMatchers
		compiled.TemplateID = options.TemplateID
		if err := compiled.Compile(); err != nil {
			return errkit.Wrap(err, "could not compile operators")
		}
		for _, matcher := range compiled.Matchers {
			// default matcher part for code protocol is response
			if matcher.Part == "" || matcher.Part == "body" {
				matcher.Part = "response"
			}
		}
		for _, extractor := range compiled.Extractors {
			// default extractor part for code protocol is response
			if extractor.Part == "" || extractor.Part == "body" {
				extractor.Part = "response"
			}
		}
		// llm operators only evaluate once they hold the scan's client; without
		// it every llm path returns a negative result instead of an error.
		protocols.BindLLMOperators(compiled, options)
		request.CompiledOperators = compiled
	}

	// compile pre-condition if any
	if request.PreCondition != "" {
		preConditionCompiled, err := compiler.SourceAutoMode(request.PreCondition, false)
		if err != nil {
			return errkit.Newf("could not compile pre-condition: %s", err)
		}
		request.preConditionCompiled = preConditionCompiled
	}
	return nil
}

// Requests returns the total number of requests the rule will perform
func (request *Request) Requests() int {
	return 1
}

// GetID returns the ID for the request if any.
func (request *Request) GetID() string {
	return request.ID
}

// ExecuteWithResults executes the protocol requests and returns results instead of writing them.
func (request *Request) ExecuteWithResults(input *contextargs.Context, dynamicValues, previous output.InternalEvent, callback protocols.OutputEventCallback) (err error) {
	// code execution requires the -code flag, enforced here as well as in the
	// loader so it also applies to the SDK/direct Parse and multiprotocol paths.
	if request.options == nil || request.options.Options == nil || !request.options.Options.EnableCodeTemplates {
		return errkit.New("code templates are disabled; enable them with -code to run this template")
	}

	// code templates must be signature-verified to run, enforced here so it
	// also applies to paths that do not go through the loader/workflow checks.
	if !request.options.Verified {
		return errkit.New("refusing to execute unverified code template; sign it (-sign) or run a verified template")
	}

	// validate mode deliberately compiles a request without its engine, so a
	// template can be validated on a host that does not have every engine
	// installed. Such a request has no runner, and running it has to report the
	// missing engine: the call below would dereference nil inside the execution
	// goroutine and take the whole process down instead of failing the request.
	if request.gozero == nil {
		return errkit.Newf("[%s] engines '%s' not available on host", request.options.TemplateID, strings.Join(request.Engine, ","))
	}

	metaSrc, err := gozero.NewSourceWithString(input.MetaInput.Input, "", request.options.TemporaryDirectory)
	if err != nil {
		return err
	}
	cleanupMetaInWorker := false
	defer func() {
		if cleanupMetaInWorker {
			return
		}
		if err := metaSrc.Cleanup(); err != nil {
			gologger.Warning().Msgf("%s\n", err)
		}
	}()

	// inject all template context values as gozero env allvars
	allvars := protocolutils.GenerateVariables(input.MetaInput.Input, false, nil)
	// add template context values if available
	if request.options.HasTemplateCtx(input.MetaInput) {
		allvars = generators.MergeMaps(allvars, request.options.GetTemplateCtx(input.MetaInput).GetAll())
	}
	// add dynamic and previous variables
	allvars = generators.MergeMaps(allvars, dynamicValues, previous)
	// optionvars are vars passed from CLI or env variables
	optionVars := generators.BuildPayloadFromOptions(request.options.Options)
	scope := request.options.NewVariablesScope(allvars, optionVars, request.options.Constants)
	evaluation := request.options.Variables.EvaluateWithInteractshScope(scope, request.options.Interactsh)
	variablesMap, interactshURLs := evaluation.Values, evaluation.InteractURLs
	// since we evaluate variables using allvars, give precedence to variablesMap
	allvars = generators.MergeMaps(allvars, variablesMap, optionVars, request.options.Constants)
	for name, value := range allvars {
		v := fmt.Sprint(value)
		allvars[name] = v
		// strip NUL bytes from values passed into the subprocess environment;
		// the raw value is preserved in allvars for downstream templating.
		metaSrc.AddVariable(gozerotypes.Variable{Name: name, Value: sanitizeEnvValue(v)})
	}
	// added after template variables so -proxy wins, and kept out of the
	// result event so proxy credentials never reach the output
	templateVarCount := len(metaSrc.Variables)
	metaSrc.AddVariable(proxyEnvVariables(request.options.Options)...)

	if request.PreCondition != "" {
		if request.options.Options.Debug || request.options.Options.DebugRequests {
			gologger.Debug().Msgf("[%s] Executing Precondition for Code request\n", request.TemplateID)
			var highlightFormatter = "terminal256"
			if request.options.Options.NoColor {
				highlightFormatter = "text"
			}
			var buff bytes.Buffer
			_ = quick.Highlight(&buff, beautifyJavascript(request.PreCondition), "javascript", highlightFormatter, "monokai")
			prettyPrint(request.TemplateID, buff.String())
		}

		args := compiler.NewExecuteArgs()
		args.TemplateCtx = allvars

		result, err := request.options.JsCompiler.ExecuteWithOptions(input.Context(), request.preConditionCompiled, args,
			&compiler.ExecuteOptions{
				ExecutionId:     request.options.Options.ExecutionId,
				TimeoutVariants: request.options.Options.GetTimeouts(),
				ProxyURL:        request.options.Options.AliveHttpProxy,
				Source:          &request.PreCondition,
				Callback:        registerPreConditionFunctions,
				Cleanup:         cleanUpPreConditionFunctions,
			})
		if err != nil {
			return errkit.Newf("could not execute pre-condition: %s", err)
		}
		if !result.GetSuccess() || types.ToString(result["error"]) != "" {
			gologger.Warning().Msgf("[%s] Precondition for request %s was not satisfied\n", request.TemplateID, request.PreCondition)
			request.options.Progress.IncrementFailedRequestsBy(1)
			return nil
		}
		if request.options.Options.Debug || request.options.Options.DebugRequests {
			gologger.Debug().Msgf("[%s] Precondition for request was satisfied\n", request.TemplateID)
		}
	}

	// The template source and the input are written to a temporary file for this
	// run and removed when it ends.
	src, err := gozero.NewSourceWithString(request.Source, request.Pattern, request.options.TemporaryDirectory)
	if err != nil {
		return err
	}
	cleanupMetaInWorker = true
	runMetaSrc := metaSrc
	ctx, cancel := context.WithTimeoutCause(input.Context(), request.options.Options.GetTimeouts().CodeExecutionTimeout, ErrCodeExecutionDeadline)
	defer cancel()
	// the run is given its own context with the code execution deadline
	gOutput, err, completed := execFuncWithOutcome(ctx, func() (*gozerotypes.Result, error) {
		// Cleanup runs in the worker so a timed-out run still owns its source
		// until the engine returns. gozero closes this descriptor before it runs
		// the source (EarlyCloseFileDescriptor), and its Cleanup stops at that
		// failed Close without removing the file, so both steps are done here.
		// Close is a no-op when gozero already closed it, and a run that never
		// reached the engine still releases the descriptor.
		defer func() {
			if err := runMetaSrc.Cleanup(); err != nil {
				gologger.Warning().Msgf("%s\n", err)
			}
			_ = src.Close()
			if removeErr := os.Remove(src.Filename); removeErr != nil && !os.IsNotExist(removeErr) {
				gologger.Warning().Msgf("could not remove code source %s: %s\n", src.Filename, removeErr)
			}
		}()
		if request.useSandbox() {
			return request.gozero.EvalWithVirtualEnv(
				ctx, gozero.VirtualEnvDocker,
				src,
				metaSrc,
				&sandbox.DockerConfiguration{
					WorkingDir: request.Sandbox.WorkingDir,
					Image:      request.Sandbox.Image,
				},
			)
		}
		return request.gozero.Eval(ctx, src, metaSrc)
	})
	// the outcome is the one the helper reported: a run that finished before its
	// deadline is a finished run, even if the deadline passes while its output is
	// logged, and reading ctx.Err() here could not tell the two apart
	unfinished := !completed
	if gOutput == nil {
		// write error to stderr buff
		var buff bytes.Buffer
		if err != nil {
			buff.WriteString(err.Error())
		} else {
			buff.WriteString("no output something went wrong")
		}
		gOutput = &gozerotypes.Result{
			Stderr: buff,
		}
	}
	if err != nil {
		gologger.Warning().Msgf("[%s] Could not execute code: %s", request.options.TemplateID, err)
	}
	gologger.Verbose().Msgf("[%s] Executed code on local machine %v", request.options.TemplateID, input.MetaInput.Input)

	if vardump.EnableVarDump {
		gologger.Debug().Msgf("Code Protocol request variables: %s\n", vardump.DumpVariables(allvars))
	}

	if request.options.Options.Debug || request.options.Options.DebugRequests {
		gologger.Debug().MsgFunc(func() string {
			dashes := strings.Repeat("-", 15)
			sb := &strings.Builder{}
			fmt.Fprintf(sb, "[%s] Dumped Executed Source Code for input/stdin: '%v'", request.options.TemplateID, input.MetaInput.Input)
			fmt.Fprintf(sb, "\n%v\n%v\n%v\n", dashes, "Source Code:", dashes)
			sb.WriteString(interpretEnvVars(request.Source, allvars))
			sb.WriteString("\n")
			fmt.Fprintf(sb, "\n%v\n%v\n%v\n", dashes, "Command Executed:", dashes)
			sb.WriteString(interpretEnvVars(gOutput.Command, allvars))
			sb.WriteString("\n")
			fmt.Fprintf(sb, "\n%v\n%v\n%v\n", dashes, "Command Output:", dashes)
			sb.WriteString(gOutput.DebugData.String())
			sb.WriteString("\n")
			sb.WriteString("[WRN] Command Output here is stdout+sterr, in response variables they are separate (use -v -svd flags for more details)")
			return sb.String()
		})
	}

	dataOutputString := fmtStdout(gOutput.Stdout.String())

	data := make(output.InternalEvent)
	// also include all request variables in result event
	for _, value := range metaSrc.Variables[:templateVarCount] {
		data[value.Name] = value.Value
	}

	data["type"] = request.Type().String()
	if !unfinished {
		data["response"] = dataOutputString // response contains filtered output (eg without trailing \n)
	}
	data["input"] = input.MetaInput.Input
	// host and matched are the parts the generated template docs promise for a
	// code request, and both are the target this request ran on, as they are in
	// the javascript protocol. Without them a matcher on either part found
	// nothing and silently never matched.
	if _, ok := data["host"]; !ok {
		data["host"] = input.MetaInput.Input
	}
	if _, ok := data["matched"]; !ok {
		data["matched"] = input.MetaInput.Input
	}
	data["template-path"] = request.options.TemplatePath
	data["template-id"] = request.options.TemplateID
	data["template-info"] = request.options.TemplateInfo
	// the stderr of a run that never finished holds the deadline's own text, not
	// the script's: a matcher on it would read the stop as the script's answer
	if gOutput.Stderr.Len() > 0 && !unfinished {
		data["stderr"] = fmtStdout(gOutput.Stderr.String())
	}

	request.dropInheritedOutput(input, data, unfinished)

	// expose response variables in proto_var format
	// this is no-op if the template is not a multi protocol template
	request.options.AddTemplateVars(input.MetaInput, request.Type(), request.ID, data)

	// add variables from template context before matching/extraction
	if request.options.HasTemplateCtx(input.MetaInput) {
		data = generators.MergeMaps(data, request.options.GetTemplateCtx(input.MetaInput).GetAll())
	}

	if request.options.Interactsh != nil {
		request.options.Interactsh.MakePlaceholders(interactshURLs, data)
	}

	if unfinished {
		// a run that never finished has no response: what it printed is not the
		// answer to the request. The key is removed rather than left out, so a
		// template variable named response cannot stand in for it, and so a flow
		// that repeats the request does not keep the previous answer.
		delete(data, "response")
		delete(data, "stderr")
		// the scan stopped, or the script ran past the deadline. A run the scan
		// itself stopped reports nothing, but a run that only ran out of time can
		// still be proven by an out-of-band callback: the request is registered
		// with an event that carries no response, so a callback that arrives
		// after the deadline is still attributed to this target and only a
		// matcher on the interaction itself can fire.
		if input.Context().Err() == nil {
			request.registerInteractshWithoutResponse(input, data, interactshURLs)
		}
		request.options.Progress.IncrementFailedRequestsBy(1)
		return stoppedRunError(ctx, err)
	}

	// todo #1: interactsh async callback should be eliminated as it lead to ton of code duplication
	// todo #2: various structs InternalWrappedEvent, InternalEvent should be unwrapped and merged into minimal callbacks and a unique struct (eg. event?)
	event := eventcreator.CreateEvent(request, data, request.options.Options.Debug || request.options.Options.DebugResponse)
	if request.options.Interactsh != nil {
		event.UsesInteractsh = true
		request.options.RegisterInteractshRequest(interactshURLs, &interactsh.RequestData{
			MakeResultFunc: request.MakeResultEvent,
			Event:          event,
			Operators:      request.CompiledOperators,
			MatchFunc:      request.Match,
			ExtractFunc:    request.Extract,
		})
	}

	if request.options.Options.Debug || request.options.Options.DebugResponse || request.options.Options.StoreResponse {
		msg := fmt.Sprintf("[%s] Dumped Code Execution for %s\n\n", request.options.TemplateID, input.MetaInput.Input)
		if request.options.Options.Debug || request.options.Options.DebugResponse {
			gologger.Debug().Msg(msg)
			gologger.Print().Msgf("%s\n\n", responsehighlighter.Highlight(event.OperatorsResult, dataOutputString, request.options.Options.NoColor, false))
			if gOutput.Stderr.Len() > 0 {
				gologger.Debug().Msgf("[%s] Code Stderr:\n%s", request.options.TemplateID, gOutput.Stderr.String())
			}
		}
		if request.options.Options.StoreResponse {
			request.options.Output.WriteStoreDebugData(input.MetaInput.Input, request.options.TemplateID, request.Type().String(), fmt.Sprintf("%s\n%s", msg, dataOutputString))
		}
	}

	callback(event)

	return nil
}

// dropInheritedOutput removes the response and stderr an earlier run of this
// request left in the template context of a multi protocol or flow template,
// from the context and from data, under the prefix this request writes: its id
// when it has one, code_ otherwise. data inherits them from the context, and AddTemplateVars writes
// its keys in map order, so an inherited code_response could win over the
// response of the run that just finished. A run that did not finish also drops
// the unprefixed response and stderr, so nothing stands in for its answer.
func (request *Request) dropInheritedOutput(input *contextargs.Context, data output.InternalEvent, unfinished bool) {
	if !request.options.IsMultiProtocol && request.options.Flow == "" {
		return
	}
	// the request exports its output under its own id when it has one, and under
	// the protocol's name otherwise: only the prefix this request wrote is
	// cleared, so a flow of code("code"); code("step") keeps the first request's
	// code_response when the second one runs
	prefix := request.Type().String()
	if request.ID != "" {
		prefix = request.ID
	}
	stale := []string{prefix + "_response", prefix + "_stderr"}
	for _, key := range stale {
		delete(data, key)
	}
	if unfinished {
		delete(data, "response")
		delete(data, "stderr")
	}
	request.options.GetTemplateCtx(input.MetaInput).ReplaceValues(nil, stale)
}

// registerInteractshWithoutResponse registers the request of a run that did not
// finish, so an out-of-band callback that arrives after the deadline is still
// attributed to it. The event carries no response: a matcher reading one has
// nothing to read, and only a matcher on the interaction itself can fire.
func (request *Request) registerInteractshWithoutResponse(input *contextargs.Context, data output.InternalEvent, interactshURLs []string) {
	if request.options == nil || request.options.Interactsh == nil || len(interactshURLs) == 0 {
		return
	}
	event := eventcreator.CreateEvent(request, data, request.options.Options.Debug || request.options.Options.DebugResponse)
	event.UsesInteractsh = true
	request.options.RegisterInteractshRequest(interactshURLs, &interactsh.RequestData{
		MakeResultFunc: request.MakeResultEvent,
		Event:          event,
		Operators:      request.CompiledOperators,
		MatchFunc:      request.matchWithoutResponse,
		ExtractFunc:    request.Extract,
	})
}

// matchWithoutResponse matches the event of a run that did not finish. Such a
// run has no response, no stderr and, in a flow or multi protocol template, none
// of the prefixed copies of them. An expression that reads a key the event does
// not have has nothing to read, so it is never a match, and a negation never
// turns it into one. A matcher on the interaction itself is matched as usual.
//
// With the and condition one such expression decides the matcher. With the or
// condition the expressions that can be read are still evaluated, as they are
// for any event, so a late interaction matches through its own expression. A
// negative matcher with such an expression does not match.
func (request *Request) matchWithoutResponse(data map[string]interface{}, matcher *matchers.Matcher) (bool, []string) {
	if matcher.GetType() != matchers.DSLMatcher {
		if matcher.NeedsResponse() {
			return false, nil
		}
		return request.Match(data, matcher)
	}
	var readable []string
	for _, expression := range matcher.DSL {
		if !dslEvaluates(data, expression, request.options.EvalContext()) {
			continue
		}
		readable = append(readable, expression)
	}
	if len(readable) == len(matcher.DSL) {
		return request.Match(data, matcher)
	}
	if len(readable) == 0 || matcher.Negative || strings.EqualFold(matcher.Condition, "and") {
		return false, nil
	}
	narrowed := *matcher
	narrowed.DSL = readable
	if err := narrowed.CompileMatchers(); err != nil {
		return false, nil
	}
	return request.Match(data, &narrowed)
}

// dslEvaluates reports whether a dsl expression can be read from the event at
// all. An expression that reads the response, which a stopped run never has,
// cannot be; neither can one whose evaluation fails, such as a comparison
// between a string and a number, which would otherwise answer false and let a
// negation turn it into a match. The evaluator's own short circuit decides the
// rest: "interactsh_protocol == \"dns\" || stderr == \"x\"" evaluates when the
// protocol is there, whether or not stderr is.
//
// The scan's evaluation context is passed through: without it the helpers that
// read a file or the network - file(), resolve(), jarm(), public_ip() - are
// denied, and an expression that uses one would be dropped as unreadable even
// though the matcher itself binds them through the same context.
func dslEvaluates(data map[string]interface{}, expression string, evalCtx *dsl.EvalContext) bool {
	if matchers.DSLMentionsResponse([]string{expression}) {
		return false
	}
	compiled, err := govaluate.NewEvaluableExpressionWithFunctions(expression, dsl.HelperFunctions)
	if err != nil {
		// the matcher reports its own compile problems
		return false
	}
	_, err = dsl.EvalWithContext(compiled, data, evalCtx)
	return err == nil
}

// RequestPartDefinitions contains a mapping of request part definitions and their
// description. Multiple definitions are separated by commas.
// Definitions not having a name (generated on runtime) are prefixed & suffixed by <>.
var RequestPartDefinitions = map[string]string{
	"type":    "Type is the type of request made",
	"host":    "Host is the input to the template",
	"matched": "Matched is the input which was matched upon",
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
	return templateTypes.CodeProtocol
}

func (request *Request) MakeResultEventItem(wrapped *output.InternalWrappedEvent) *output.ResultEvent {
	fields := protocolutils.GetJsonFieldsFromURL(types.ToString(wrapped.InternalEvent["input"]))
	if types.ToString(wrapped.InternalEvent["ip"]) != "" {
		fields.Ip = types.ToString(wrapped.InternalEvent["ip"])
	}
	data := &output.ResultEvent{
		TemplateID:       types.ToString(request.options.TemplateID),
		TemplatePath:     types.ToString(request.options.TemplatePath),
		Info:             request.options.TemplateInfo,
		TemplateVerifier: request.options.TemplateVerifier,
		Type:             types.ToString(wrapped.InternalEvent["type"]),
		Matched:          types.ToString(wrapped.InternalEvent["input"]),
		Host:             fields.Host,
		Port:             fields.Port,
		Scheme:           fields.Scheme,
		URL:              fields.URL,
		IP:               fields.Ip,
		Metadata:         wrapped.OperatorsResult.PayloadValues,
		ExtractedResults: wrapped.OperatorsResult.OutputExtracts,
		Timestamp:        time.Now(),
		MatcherStatus:    true,
		TemplateEncoded:  request.options.EncodeTemplate(),
		Error:            types.ToString(wrapped.InternalEvent["error"]),
	}
	return data
}

func fmtStdout(data string) string {
	return strings.Trim(data, " \n\r\t")
}

// interpretEnvVars replaces environment variables in the input string
func interpretEnvVars(source string, vars map[string]interface{}) string {
	if !strings.Contains(source, "$") && !strings.Contains(source, "os.getenv") {
		return source
	}
	names := make([]string, 0, len(vars))
	for k := range vars {
		// Environment variable names are arbitrary bytes on Unix; a name that
		// is not valid UTF-8 cannot appear in a regexp pattern (compilation
		// fails), so it can never be matched either and is skipped.
		if k != "" && utf8.ValidString(k) {
			names = append(names, k)
		}
	}
	if len(names) == 0 {
		return source
	}
	// Longer names first in the alternation, so "$HOMEDRIVE" is not corrupted
	// by an earlier "$HOME" replacement, and in a fixed order, so repeated
	// dumps of the same source read the same.
	slices.SortFunc(names, func(a, b string) int { return cmp.Or(cmp.Compare(len(b), len(a)), strings.Compare(a, b)) })
	quoted := make([]string, 0, len(names))
	for _, k := range names {
		quoted = append(quoted, regexp.QuoteMeta(k))
	}
	// Both modes substitute in a single pass over the original source: a match
	// is replaced once and its replacement is never rescanned, so an env value
	// that itself looks like a variable reference stays verbatim in the dump
	// ("$HOME" as a password does not expand to the home directory).
	combinedEnvRegex := regexp.MustCompile(pythonEnvRegex + `|\$(` + strings.Join(quoted, "|") + `)`)
	return combinedEnvRegex.ReplaceAllStringFunc(source, func(match string) string {
		if sub := pythonEnvRegexCompiled.FindStringSubmatch(match); sub != nil {
			if value, ok := vars[sub[1]]; ok {
				return pythonStringLiteral(fmt.Sprintf("%s", value))
			}
			return match
		}
		return fmt.Sprintf("%s", vars[match[1:]])
	})
}

// pythonStringLiteral renders value as a single-quoted python string literal,
// so the dumped source stays valid python for values containing quotes,
// backslashes or line breaks.
func pythonStringLiteral(value string) string {
	var sb strings.Builder
	sb.WriteByte('\'')
	for _, r := range value {
		switch r {
		case '\\':
			sb.WriteString(`\\`)
		case '\'':
			sb.WriteString(`\'`)
		case '\n':
			sb.WriteString(`\n`)
		case '\r':
			sb.WriteString(`\r`)
		case '\t':
			sb.WriteString(`\t`)
		default:
			sb.WriteRune(r)
		}
	}
	sb.WriteByte('\'')
	return sb.String()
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
	lines := strings.Split(buff, "\n")
	final := []string{}
	for _, v := range lines {
		if v != "" {
			final = append(final, "\t"+v)
		}
	}
	gologger.Debug().Msgf(" [%v] Pre-condition Code:\n\n%v\n\n", templateId, strings.Join(final, "\n"))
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

// useSandbox reports whether the request runs its source in a sandbox. Compile
// refuses a sandbox without an image or a working directory, so a declared
// sandbox is always a complete one here.
func (r *Request) useSandbox() bool {
	return r.Sandbox != nil
}

// proxyEnvNames are the variables common HTTP clients (curl, python, go,
// java via wrappers) read a proxy from.
var proxyEnvNames = []string{
	"HTTP_PROXY",
	"HTTPS_PROXY",
	"ALL_PROXY",
	"http_proxy",
	"https_proxy",
	"all_proxy",
}

// proxyEnvVariables returns the proxy selected with -proxy as environment
// variables for the code subprocess, or nil when no proxy is in use.
func proxyEnvVariables(options *types.Options) []gozerotypes.Variable {
	if options == nil {
		return nil
	}
	proxyURL := options.AliveHttpProxy
	if proxyURL == "" {
		proxyURL = options.AliveSocksProxy
	}
	if proxyURL == "" {
		return nil
	}
	vars := make([]gozerotypes.Variable, 0, len(proxyEnvNames))
	for _, name := range proxyEnvNames {
		vars = append(vars, gozerotypes.Variable{Name: name, Value: sanitizeEnvValue(proxyURL)})
	}
	return vars
}

// sanitizeEnvValue removes NUL bytes, which are invalid in a subprocess
// environment entry, from a value.
func sanitizeEnvValue(value string) string {
	if !strings.ContainsRune(value, 0) {
		return value
	}
	return strings.ReplaceAll(value, "\x00", "")
}
