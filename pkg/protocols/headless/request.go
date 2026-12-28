package headless

import (
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/projectdiscovery/retryablehttp-go"

	"github.com/pkg/errors"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/govaluate"
	"github.com/projectdiscovery/nuclei/v3/pkg/fuzz"
	useragent "github.com/projectdiscovery/nuclei/v3/pkg/model/types/userAgent"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/common/dsl"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/generators"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/helpers/eventcreator"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/helpers/responsehighlighter"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hostbackoff"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hostratelimit"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/interactsh"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/render"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/unresolvedvars"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/headless/engine"
	protocolutils "github.com/projectdiscovery/nuclei/v3/pkg/protocols/utils"
	templateTypes "github.com/projectdiscovery/nuclei/v3/pkg/templates/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	stringsutil "github.com/projectdiscovery/utils/strings"
	urlutil "github.com/projectdiscovery/utils/url"
)

var _ protocols.Request = &Request{}

const errCouldNotGetHtmlElement = "could not get html element"

// Type returns the type of the protocol request
func (request *Request) Type() templateTypes.ProtocolType {
	return templateTypes.HeadlessProtocol
}

// ExecuteWithResults executes the protocol requests and returns results instead of writing them.
func (request *Request) ExecuteWithResults(input *contextargs.Context, metadata, previous output.InternalEvent, callback protocols.OutputEventCallback) error {
	input, templateCtxInput, vars, interactshURLs, err := request.prepareVariables(input, metadata)
	if err != nil {
		return err
	}

	// check for operator matches by wrapping callback
	gotmatches := false
	wrappedCallback := func(results *output.InternalWrappedEvent) {
		callback(results)
		if results != nil && results.OperatorsResult != nil {
			gotmatches = results.OperatorsResult.Matched
		}
	}
	// verify if fuzz elaboration was requested
	if len(request.Fuzzing) > 0 {
		return request.executeFuzzingRule(input, templateCtxInput, vars, previous, interactshURLs, wrappedCallback)
	}
	if request.generator != nil {
		iterator := request.generator.NewIterator()
		for {
			value, ok := iterator.Value()
			if !ok {
				break
			}

			if gotmatches && (request.StopAtFirstMatch || request.options.Options.StopAtFirstMatch || request.options.StopAtFirstMatch) {
				return nil
			}

			renderedValue, err := render.RenderMap(render.MapInput{
				EvalContext:  request.options.EvalContext(),
				Source:       value,
				Data:         vars,
				Values:       generators.MergeMaps(value, vars),
				Interactsh:   request.options.Interactsh,
				InteractURLs: interactshURLs,
			})
			if err != nil {
				return errors.Wrap(err, "could not evaluate payload helper expressions")
			}

			if err := request.executeRequestWithPayloads(input, templateCtxInput, renderedValue.Values, previous, renderedValue.InteractURLs, wrappedCallback); err != nil {
				return err
			}
		}
	} else {
		value := maps.Clone(vars)
		if err := request.executeRequestWithPayloads(input, templateCtxInput, value, previous, interactshURLs, wrappedCallback); err != nil {
			return err
		}
	}

	return nil
}

func (request *Request) prepareVariables(input *contextargs.Context, metadata output.InternalEvent) (*contextargs.Context, *contextargs.MetaInput, map[string]interface{}, []string, error) {
	templateCtxInput := input.MetaInput
	if request.SelfContained {
		url, err := extractBaseURLFromActions(request.Steps)
		if err != nil {
			return nil, nil, nil, nil, err
		}
		input = contextargs.NewWithInput(input.Context(), url)
	}

	vars := protocolutils.GenerateVariablesWithContextArgs(input, false)
	optionVars := generators.BuildPayloadFromOptions(request.options.Options)
	scope := request.options.NewVariablesScope(vars)
	templateVars := request.options.TemplateVariables(templateCtxInput)
	if request.options.HasTemplateCtx(templateCtxInput) {
		request.options.AddTemplateCtxToVariablesScope(templateCtxInput, scope)
	}

	scope.AddDataIgnoringTemplate(metadata, templateVars)
	scope.AddData(optionVars, request.options.Constants)
	evaluation := request.options.Variables.EvaluateWithInteractshScope(scope, request.options.Interactsh)
	variablesMap, interactshURLs := evaluation.Values, evaluation.InteractURLs
	if request.options.HasTemplateCtx(templateCtxInput) {
		vars = generators.MergeMaps(vars, request.options.GetTemplateCtx(templateCtxInput).GetAll())
	}
	vars = generators.MergeMaps(vars, metadata, optionVars, variablesMap, request.options.Constants)
	return input, templateCtxInput, vars, interactshURLs, nil
}

// recordUnresolved counts a headless run skipped for unresolved variables as
// processed, as in http and network, and not as an error.
func (request *Request) recordUnresolved(input *contextargs.Context, err error) {
	unresolvedvars.Skip(request.options.Progress, request.options.Options, request.options.TemplateID, input.MetaInput.Input, err)
	request.options.Progress.IncrementRequests()
}

// This function extracts the base URL from actions.
func extractBaseURLFromActions(steps []*engine.Action) (string, error) {
	for _, action := range steps {
		if action.ActionType.ActionType == engine.ActionNavigate {
			navigateURL := action.GetArg("url")
			url, err := urlutil.Parse(navigateURL)
			if err != nil {
				return "", errors.Errorf("could not parse URL '%s': %s", navigateURL, err.Error())
			}
			return fmt.Sprintf("%s://%s", url.Scheme, url.Host), nil
		}
	}
	return "", errors.New("no navigation action found")
}

func (request *Request) executeRequestWithPayloads(input *contextargs.Context, templateCtxInput *contextargs.MetaInput, payloads map[string]interface{}, previous output.InternalEvent, interactshURLs []string, callback protocols.OutputEventCallback) error {
	pageTimeout := time.Duration(request.options.Options.PageTimeout) * time.Second
	if _, err := url.Parse(input.MetaInput.Input); err != nil {
		request.options.Output.Request(request.options.TemplatePath, input.MetaInput.Input, request.Type().String(), err)
		request.options.Progress.IncrementFailedRequestsBy(1)
		return errors.Wrap(err, errCouldNotGetHtmlElement)
	}
	backoffKey := hostratelimit.NormalizeHostPort(input.MetaInput.Input)
	// User agent precedence, the same as in the http and websocket protocols: a
	// user agent set with -H wins, then the template's own user_agent, then the
	// browser's own agent. A template's agent belongs to that request's page, so
	// concurrent templates never share or overwrite it. A template with the
	// default setting names none and keeps the browser's own agent.
	requestAgent := ""
	switch {
	case request.options.Browser.HasHeaderUserAgent():
		// -H decided for the whole scan, so nothing a template says replaces it
	case request.UserAgent.Value == useragent.Random, request.UserAgent.Value == useragent.Custom, request.UserAgent.Value == useragent.Off:
		requestAgent = request.compiledUserAgent
	}

	options := &engine.Options{
		Timeout:       pageTimeout,
		DisableCookie: request.DisableCookie,
		Options:       request.options.Options,
		EvalContext:   request.options.EvalContext(),
		// the user agent belongs to this request, so it travels with the page
		// rather than through the shared browser
		UserAgent: requestAgent,
		// only the navigation's status speaks for the host: a failed step or
		// a subresource from another origin does not
		OnNavigationResponse: func(resp *http.Response) {
			if request.options.HostBackoff != nil {
				request.options.HostBackoff.Observe(backoffKey, resp.StatusCode, hostbackoff.RetryAfter(resp.Header.Get("Retry-After")), nil)
			}
		},
	}

	if !options.DisableCookie && input.CookieJar == nil {
		return errors.New("cookie reuse enabled but cookie-jar is nil")
	}

	if err := request.options.HostBackoffWait(input.Context(), input.MetaInput.Input); err != nil {
		return err
	}
	// limited as one request per run of the steps, the unit progress counts
	if err := request.options.RateLimitTakeContext(input.Context(), input.MetaInput.Input); err != nil {
		request.options.Output.Request(request.options.TemplatePath, input.MetaInput.Input, request.Type().String(), err)
		request.options.Progress.IncrementFailedRequestsBy(1)
		return errors.Wrap(err, "could not take rate limit")
	}

	instance, err := request.options.Browser.NewInstanceWithContext(input.Context(), pageTimeout)
	if err != nil {
		request.options.Output.Request(request.options.TemplatePath, input.MetaInput.Input, request.Type().String(), err)
		request.options.Progress.IncrementFailedRequestsBy(1)
		return errors.Wrap(err, errCouldNotGetHtmlElement)
	}
	var page *engine.Page
	defer func() {
		if closeErr := instance.CloseWithPage(page); closeErr != nil {
			gologger.Warning().Msgf("Could not close headless browser instance: %s", closeErr)
		}
	}()
	instance.SetInteractsh(request.options.Interactsh)

	timeStart := time.Now()
	out, createdPage, err := instance.Run(input, request.Steps, payloads, options)
	runDuration := time.Since(timeStart)
	if unresolvedvars.Is(err) {
		request.recordUnresolved(input, err)
		return nil
	}
	if err != nil {
		request.options.Output.Request(request.options.TemplatePath, input.MetaInput.Input, request.Type().String(), err)
		request.options.Progress.IncrementFailedRequestsBy(1)
		return errors.Wrap(err, errCouldNotGetHtmlElement)
	}
	page = createdPage

	page.InteractshURLs = append(interactshURLs, page.InteractshURLs...)

	reqLog := instance.GetRequestLog()
	navigatedURL := request.getLastNavigationURLWithLog(reqLog) // also known as matchedURL if there is a match

	request.options.Output.Request(request.options.TemplatePath, input.MetaInput.Input, request.Type().String(), nil)
	request.options.Progress.IncrementRequests()
	gologger.Verbose().Msgf("Sent Headless request to %s", navigatedURL)

	reqBuilder := &strings.Builder{}
	if request.options.Options.Debug || request.options.Options.DebugRequests || request.options.Options.DebugResponse {
		gologger.Info().Msgf("[%s] Dumped Headless request for %s", request.options.TemplateID, navigatedURL)

		for _, act := range request.Steps {
			if act.ActionType.ActionType == engine.ActionNavigate {
				value := act.GetArg("url")
				if reqLog[value] != "" {
					_, _ = fmt.Fprintf(reqBuilder, "\tnavigate => %v\n", reqLog[value])
				} else {
					_, _ = fmt.Fprintf(reqBuilder, "%v not found in %v\n", value, reqLog)
				}
			} else {
				actStepStr := act.String()
				_, _ = fmt.Fprintf(reqBuilder, "\t%s\n", actStepStr)
			}
		}
		gologger.Debug().Msg(reqBuilder.String())
	}

	var responseBody string
	html, err := page.Page().Element("html")
	if err == nil {
		responseBody, _ = html.HTML()
	}

	header := stringOutput(out, "header")

	// NOTE(dwisiswant0): `status_code` key should be an integer type.
	// Ref: https://github.com/projectdiscovery/nuclei/pull/5545#discussion_r1721291013
	statusCode := stringOutput(out, "status_code")

	outputEvent := request.responseToDSLMap(responseBody, header, statusCode, reqBuilder.String(), input.MetaInput.Input, navigatedURL, page.DumpHistory())
	addHeadlessDurationFields(outputEvent, page.ActionDurations, runDuration)
	return request.completeExecution(input, templateCtxInput, outputEvent, out, payloads, page.InteractshURLs, responseBody, callback)
}

func (request *Request) completeExecution(
	input *contextargs.Context,
	templateCtxInput *contextargs.MetaInput,
	outputEvent output.InternalEvent,
	out engine.ActionData,
	payloads map[string]interface{},
	interactshURLs []string,
	responseBody string,
	callback protocols.OutputEventCallback,
) error {
	// add response fields to template context and merge templatectx variables to output event
	request.options.AddTemplateVars(templateCtxInput, request.Type(), request.ID, outputEvent)
	request.options.MergeTemplateCtxToEvent(templateCtxInput, outputEvent, payloads)

	warnReservedKeys(request.options.TemplateID, "action output", mergeEventVariables(outputEvent, out))
	warnReservedKeys(request.options.TemplateID, "payload", mergeEventVariables(outputEvent, payloads))

	if request.options.Interactsh != nil && len(interactshURLs) > 0 {
		request.options.Interactsh.MakePlaceholders(interactshURLs, outputEvent)
	}

	hasInteractMatchers := hasInteractshOperators(request.CompiledOperators)
	event := eventcreator.CreateEvent(request, outputEvent, request.options.Options.Debug || request.options.Options.DebugResponse)
	if len(interactshURLs) > 0 && hasInteractMatchers {
		event.UsesInteractsh = true
	}

	dumpResponse(event, request.options, responseBody, input.MetaInput.Input)
	callback(event)

	matched := event.HasOperatorResult() && (len(interactshURLs) == 0 || !hasInteractMatchers || (event.OperatorsResult != nil && event.OperatorsResult.Matched))
	if len(interactshURLs) > 0 && hasInteractMatchers && request.options.Interactsh != nil {
		requestData := &interactsh.RequestData{
			MakeResultFunc: request.MakeResultEvent,
			Event:          event,
			Operators:      request.CompiledOperators,
			MatchFunc:      request.Match,
			ExtractFunc:    request.Extract,
		}
		request.options.RegisterInteractshRequest(interactshURLs, requestData)
		matched = matched || request.options.Interactsh.AlreadyMatched(requestData)
	}

	shouldStopAtFirstMatch := request.StopAtFirstMatch || request.options.StopAtFirstMatch || request.options.Options.StopAtFirstMatch
	if shouldStopAtFirstMatch && matched {
		return types.ErrNoMoreRequests
	}
	return nil
}

// hasInteractshOperators reports whether op has an Interactsh matcher/part or
// a DSL extractor that references an interactsh* variable (ignoring string
// literals such as contains(body, 'interactsh')).
func hasInteractshOperators(op *operators.Operators) bool {
	if interactsh.HasMatchers(op) {
		return true
	}
	if op == nil {
		return false
	}
	for _, extractor := range op.Extractors {
		for _, expr := range extractor.DSL {
			compiled, err := govaluate.NewEvaluableExpressionWithFunctions(expr, dsl.HelperFunctions)
			if err != nil {
				continue
			}
			for _, name := range compiled.Vars() {
				if stringsutil.HasPrefixI(name, "interactsh") {
					return true
				}
			}
		}
	}
	return false
}

// stringOutput returns the string value of an action output, or "" when it is
// missing or not a string. An action output named header or status_code survives
// when no response was recorded, and it is not necessarily a string.
func stringOutput(out map[string]interface{}, key string) string {
	value, _ := out[key].(string)
	return value
}

// mergeEventVariables merges action outputs and payload values into the
// response event. Fields the protocol owns (status_code, header, duration_N,
// ...) win over both, the same rule the engine applies to target-controlled
// headers and the HTTP protocol applies to its own fields; otherwise a
// payload or an action named like a response field would replace the response
// its matchers see. It returns the sorted reserved keys that were skipped
// while holding a value other than the one in the event, so the caller can
// tell the template author. The engine's own copy of a response field is not
// reported.
func mergeEventVariables(event output.InternalEvent, values map[string]interface{}) []string {
	var skipped []string
	for k, v := range values {
		if engine.ReservedResponseKey(k) {
			if current, ok := event[k]; !ok || !reflect.DeepEqual(current, v) {
				skipped = append(skipped, k)
			}
			continue
		}
		event[k] = v
	}
	slices.Sort(skipped)
	return skipped
}

// warnedReservedKeys remembers the template and key pairs that were warned
// about, so a name that clashes is reported once, not for every target.
var warnedReservedKeys sync.Map

// warnReservedKeys logs a warning for keys of a template that could not be
// merged into the event because the protocol owns them.
func warnReservedKeys(templateID, source string, keys []string) {
	for _, key := range keys {
		if _, seen := warnedReservedKeys.LoadOrStore(templateID+"\x00"+source+"\x00"+key, struct{}{}); seen {
			continue
		}
		gologger.Warning().Msgf("[%s] headless: %s %q is a reserved response field and was ignored, rename it", templateID, source, key)
	}
}

func addHeadlessDurationFields(event output.InternalEvent, actionDurations []time.Duration, runDuration time.Duration) {
	if len(actionDurations) == 0 {
		event["duration"] = runDuration.Seconds()
		return
	}
	for i, duration := range actionDurations {
		seconds := duration.Seconds()
		event[fmt.Sprintf("duration_%d", i+1)] = seconds
		event["duration"] = seconds
	}
}

func dumpResponse(event *output.InternalWrappedEvent, requestOptions *protocols.ExecutorOptions, responseBody string, input string) {
	if requestOptions.Options.Debug || requestOptions.Options.DebugResponse || requestOptions.Options.StoreResponse {
		msg := fmt.Sprintf("[%s] Dumped Headless response for %s\n\n", requestOptions.TemplateID, input)
		if requestOptions.Options.Debug || requestOptions.Options.DebugResponse {
			resp := responsehighlighter.Highlight(event.OperatorsResult, responseBody, requestOptions.Options.NoColor, false)
			gologger.Debug().Msgf("%s%s", msg, resp)
		}
		if requestOptions.Options.StoreResponse {
			requestOptions.Output.WriteStoreDebugData(input, requestOptions.TemplateID, "headless", fmt.Sprintf("%s%s", msg, responseBody))
		}
	}
}

// executeFuzzingRule executes a fuzzing rule in the template request
func (request *Request) executeFuzzingRule(input *contextargs.Context, templateCtxInput *contextargs.MetaInput, payloads map[string]interface{}, previous output.InternalEvent, interactshURLs []string, callback protocols.OutputEventCallback) error {
	// check for operator matches by wrapping callback
	gotmatches := false
	fuzzRequestCallback := func(gr fuzz.GeneratedRequest) bool {
		if gotmatches && (request.StopAtFirstMatch || request.options.Options.StopAtFirstMatch || request.options.StopAtFirstMatch) {
			return true
		}
		newInput := input.Clone()
		newInput.MetaInput.Input = gr.Request.String()

		values := valuesForFuzzedRequest(gr.DynamicValues, newInput)
		if err := request.executeRequestWithPayloads(newInput, templateCtxInput, values, previous, gr.InteractURLs, callback); err != nil {
			return false
		}

		return true
	}

	if _, err := urlutil.Parse(input.MetaInput.Input); err != nil {
		return errors.Wrap(err, "could not parse url")
	}

	baseRequest, err := retryablehttp.NewRequest("GET", input.MetaInput.Input, nil)
	if err != nil {
		return errors.Wrap(err, "could not create base request")
	}

	for _, rule := range request.Fuzzing {
		err := rule.Execute(&fuzz.ExecuteRuleInput{
			Input:        input,
			Callback:     fuzzRequestCallback,
			InteractURLs: interactshURLs,
			Values:       payloads,
			BaseRequest:  baseRequest,
		})
		if err == types.ErrNoMoreRequests {
			return nil
		}
		if err != nil {
			return errors.Wrap(err, "could not execute rule")
		}
	}
	return nil
}

// valuesForFuzzedRequest returns the dynamic values for one fuzzed request.
//
// DynamicValues carries the URL variables (BaseURL, Path, Query, ...) that
// were generated from the original input. The engine merges payloads over
// the variables it generates from the fuzzed input, so those stale values
// win and a navigate step using {{BaseURL}} goes to the original URL: a
// part: path payload never reaches the page. Regenerate the known URL
// variables from the fuzzed input so they override the original ones.
// Non-URL values (payloads, template variables, constants) are preserved,
// and header/cookie fuzzing leaves the URL unchanged, so the regenerated
// values are identical to the original ones in that case.
func valuesForFuzzedRequest(dynamicValues map[string]interface{}, fuzzedInput *contextargs.Context) map[string]interface{} {
	values := generators.MergeMaps(dynamicValues)
	urlVariables := protocolutils.GenerateVariablesWithContextArgs(fuzzedInput, false)
	for _, name := range protocolutils.KnownVariables {
		if value, ok := urlVariables[name]; ok {
			values[name] = value
		}
	}
	return values
}

// getLastNavigationURLWithLog returns last successfully navigated URL
func (request *Request) getLastNavigationURLWithLog(reqLog map[string]string) string {
	for i := len(request.Steps) - 1; i >= 0; i-- {
		if request.Steps[i].ActionType.ActionType == engine.ActionNavigate {
			templateURL := request.Steps[i].GetArg("url")
			if reqLog[templateURL] != "" {
				return reqLog[templateURL]
			}
		}
	}
	return ""
}
