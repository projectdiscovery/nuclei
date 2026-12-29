package http

// === Fuzzing Documentation (Scoped to this File) =====
// -> request.executeFuzzingRule   [iterates over payloads(+requests) and executes]
//	-> request.executePayloadUsingRules [executes single payload on all rules (if more than 1)]
//		-> request.executeGeneratedFuzzingRequest [execute final generated fuzzing request and get result]

//nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/pkg/errors"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/fuzz"
	"github.com/projectdiscovery/nuclei/v3/pkg/fuzz/analyzers"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/generators"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hosterrorscache"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/interactsh"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/utils/vardump"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/http/httpclientpool"
	protocolutils "github.com/projectdiscovery/nuclei/v3/pkg/protocols/utils"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/projectdiscovery/useragent"
	urlutil "github.com/projectdiscovery/utils/url"
)

// executeFuzzingRule executes fuzzing request for a URL
// TODO:
// 1. use SPMHandler and rewrite stop at first match logic here
// 2. use scanContext instead of contextargs.Context
func (request *Request) executeFuzzingRule(input *contextargs.Context, previous output.InternalEvent, callback protocols.OutputEventCallback) error {
	// methdology:
	// to check applicability of rule, we first try to execute it with one value
	// if it is applicable, we execute all requests
	// if it is not applicable, we log and fail silently

	// check if target should be fuzzed or not
	if !request.ShouldFuzzTarget(input) {
		// A fuzz pre-condition that does not match sends nothing, which was as
		// silent as a rule that matches no part: say it once per template.
		request.reportNoRequest(fuzzTargetLabel(input), "the fuzz pre-condition did not match")
		return nil
	}

	if input.MetaInput.Input == "" && input.MetaInput.ReqResp == nil {
		return errors.New("empty input provided for fuzzing")
	}

	// ==== fuzzing when full HTTP request is provided =====

	if input.MetaInput.ReqResp != nil {
		baseRequest, err := input.MetaInput.ReqResp.BuildRequest()
		if err != nil {
			return errors.Wrap(err, "fuzz: could not build request obtained from target file")
		}
		request.addHeadersToRequest(baseRequest)
		// named before the input is replaced by the serialized request, so a
		// diagnostic does not carry the whole request
		target := fuzzTargetLabel(input)
		input.MetaInput.Input = baseRequest.String()
		// execute with one value first to checks its applicability
		err = request.executeAllFuzzingRules(input, target, previous, baseRequest, callback)
		if err != nil {
			// in case of any error, return it
			if errors.Is(err, errNoRuleApplicable) {
				// the rule-level notice already said the template sent nothing
				return nil
			}
			if fuzz.IsErrRuleNotApplicable(err) {
				// log and fail silently
				gologger.Verbose().Msgf("[%s] fuzz: %s\n", request.options.TemplateID, err)
				return nil
			}

			if errors.Is(err, ErrMissingVars) || errors.Is(err, hosterrorscache.ErrUnresponsiveHost) {
				return err
			}
			request.reportFuzzFailure(target, err)
		}
		return nil
	}

	// ==== fuzzing when only URL is provided =====

	// we need to use this url instead of input
	inputx := input.Clone()
	parsed, err := urlutil.ParseAbsoluteURL(input.MetaInput.Input, true)
	if err != nil {
		return errors.Wrap(err, "fuzz: could not parse input url")
	}
	baseRequest, err := retryablehttp.NewRequestFromURL(http.MethodGet, parsed, nil)
	if err != nil {
		return errors.Wrap(err, "fuzz: could not build request from url")
	}
	userAgent := useragent.PickRandom()
	baseRequest.Header.Set("User-Agent", userAgent.Raw)
	// marked like build_request does: the key leaves the pick out only while
	// it is still the value sent, so a template header or a fuzzed User-Agent
	// that replaces it stays in the key
	baseRequest.WithContext(httpclientpool.WithPickedUserAgent(baseRequest.Context(), userAgent.Raw))
	request.addHeadersToRequest(baseRequest)

	// execute with one value first to checks its applicability
	err = request.executeAllFuzzingRules(inputx, fuzzTargetLabel(inputx), previous, baseRequest, callback)
	if err != nil {
		// in case of any error, return it
		if errors.Is(err, errNoRuleApplicable) {
			return nil
		}
		if fuzz.IsErrRuleNotApplicable(err) {
			// log and fail silently
			gologger.Verbose().Msgf("[%s] fuzz: %s\n", request.options.TemplateID, err)
			return nil
		}

		if errors.Is(err, ErrMissingVars) || errors.Is(err, hosterrorscache.ErrUnresponsiveHost) {
			return err
		}
		request.reportFuzzFailure(fuzzTargetLabel(inputx), err)
	}
	return nil
}

func (request *Request) addHeadersToRequest(baseRequest *retryablehttp.Request) {
	for k, v := range request.Headers {
		baseRequest.Header.Set(k, v)
	}
}

// errNoRuleApplicable is returned when no rule of the request could apply to the
// target. It is a separate error from a rule that failed, so the callers do not
// report it as an execution failure after the rule-level notice already said the
// template sent nothing.
var errNoRuleApplicable = errors.New("no rule was applicable for this request")

// executeAllFuzzingRules executes all fuzzing rules defined in template for a given base request
func (request *Request) executeAllFuzzingRules(input *contextargs.Context, target string, values map[string]interface{}, baseRequest *retryablehttp.Request, callback protocols.OutputEventCallback) error {
	applicable := false
	values = generators.MergeMaps(request.filterDataMap(input), values)
	for _, rule := range request.Fuzzing {
		select {
		case <-input.Context().Done():
			return input.Context().Err()
		default:
		}

		var callbackErr error
		input := &fuzz.ExecuteRuleInput{
			Input:             input,
			DisplayFuzzPoints: request.options.Options.DisplayFuzzPoints,
			Callback: func(gr fuzz.GeneratedRequest) bool {
				select {
				case <-input.Context().Done():
					return false
				default:
				}

				// the fuzz components clone the request without its context
				if picked := httpclientpool.PickedUserAgent(baseRequest.Context()); picked != "" && gr.Request != nil {
					gr.Request.WithContext(httpclientpool.WithPickedUserAgent(gr.Request.Context(), picked))
				}
				// TODO: replace this after scanContext Refactor
				keepGoing, err := request.executeGeneratedFuzzingRequest(gr, input, callback)
				if err != nil {
					callbackErr = err
					return false
				}
				return keepGoing
			},
			Values:      values,
			BaseRequest: baseRequest.Clone(context.TODO()),
		}
		if request.Analyzer != nil {
			analyzer := analyzers.GetAnalyzer(request.Analyzer.Name)
			input.ApplyPayloadInitialTransformation = analyzer.ApplyInitialTransformation
			input.AnalyzerParams = request.Analyzer.Parameters
		}
		err := rule.Execute(input)
		if callbackErr != nil {
			return callbackErr
		}
		if err == nil {
			applicable = true
			continue
		}
		if fuzz.IsErrRuleNotApplicable(err) {
			gologger.Verbose().Msgf("[%s] fuzz: %s\n", request.options.TemplateID, err)
			continue
		}
		if err == types.ErrNoMoreRequests {
			return nil
		}
		return errors.Wrap(err, "could not execute rule")
	}

	if !applicable {
		// The template sent nothing for this target, and the run used to report
		// that as "No results found" like any other scan: the only trace was a
		// verbose line per rule. One line per template says it at the default
		// verbosity; the rest stay verbose so a scan of many targets stays
		// readable.
		request.reportNoRequest(target, "no fuzzing rule matched")
		return fmt.Errorf("%w: %v", errNoRuleApplicable, input.MetaInput.Input)
	}

	return nil
}

// executeGeneratedFuzzingRequest executes a generated fuzzing request after building it using rules and payloads
func (request *Request) executeGeneratedFuzzingRequest(gr fuzz.GeneratedRequest, input *contextargs.Context, callback protocols.OutputEventCallback) (bool, error) {
	hasInteractMatchers := interactsh.HasMatchers(request.CompiledOperators)
	hasInteractMarkers := len(gr.InteractURLs) > 0
	if request.options.HostErrorsCache != nil && request.options.HostErrorsCache.Check(request.options.ProtocolType.String(), input) {
		return false, hosterrorscache.ErrUnresponsiveHost
	}
	req := &generatedRequest{
		request:              gr.Request,
		dynamicValues:        gr.DynamicValues,
		interactshURLs:       gr.InteractURLs,
		original:             request,
		fuzzGeneratedRequest: gr,
	}
	// Same key executeRequest will observe, including a host or port the fuzz rule rewrote.
	if err := request.rateLimitTake(input.Context(), hostBackoffKey(req, input)); err != nil {
		return false, err
	}
	var gotMatches bool
	requestErr := request.executeRequest(input, req, gr.DynamicValues, hasInteractMatchers, func(event *output.InternalWrappedEvent) {
		for _, result := range event.Results {
			result.IsFuzzingResult = true
			result.FuzzingMethod = gr.Request.Method
			result.FuzzingParameter = gr.Parameter
			result.FuzzingPosition = gr.Component.Name()
		}

		setInteractshCallback := false
		if hasInteractMarkers && hasInteractMatchers && request.options.Interactsh != nil {
			requestData := &interactsh.RequestData{
				MakeResultFunc: request.MakeResultEvent,
				Event:          event,
				Operators:      request.CompiledOperators,
				MatchFunc:      request.Match,
				ExtractFunc:    request.Extract,
				Parameter:      gr.Parameter,
				Request:        gr.Request,
			}
			setInteractshCallback = true
			request.options.RegisterInteractshRequest(gr.InteractURLs, requestData)
			gotMatches = request.options.Interactsh.AlreadyMatched(requestData)
		} else {
			callback(event)
		}
		// Add the extracts to the dynamic values if any.
		if event.OperatorsResult != nil {
			gotMatches = event.OperatorsResult.Matched
		}
		if request.options.FuzzParamsFrequency != nil && !setInteractshCallback {
			if !gotMatches {
				request.options.FuzzParamsFrequency.MarkParameter(gr.Parameter, gr.Request.String(), request.options.TemplateID)
			} else {
				request.options.FuzzParamsFrequency.UnmarkParameter(gr.Parameter, gr.Request.String(), request.options.TemplateID)
			}
		}
	}, 0)
	// If a variable is unresolved, skip all further requests
	if errors.Is(requestErr, ErrMissingVars) {
		return false, nil
	}
	// executeRequest sent nothing, so there is no outcome to record or count.
	if errors.Is(requestErr, hosterrorscache.ErrUnresponsiveHost) {
		return false, requestErr
	}
	if requestErr != nil {
		gologger.Verbose().Msgf("[%s] Error occurred in request: %s\n", request.options.TemplateID, requestErr)
	}
	request.recordHostResult(input, requestErr)
	// Requests() cannot count fuzzing requests up front since they depend on the
	// input's parameters, so the total grows with each request actually sent.
	request.options.Progress.AddToTotal(1)
	request.options.Progress.IncrementRequests()

	// If this was a match, and we want to stop at first match, skip all further requests.
	shouldStopAtFirstMatch := request.options.Options.StopAtFirstMatch || request.StopAtFirstMatch
	if shouldStopAtFirstMatch && gotMatches {
		return false, nil
	}
	return true, nil
}

// ShouldFuzzTarget checks if given target should be fuzzed or not using `filter` field in template
func (request *Request) ShouldFuzzTarget(input *contextargs.Context) bool {
	if len(request.FuzzPreCondition) == 0 {
		return true
	}
	status := []bool{}
	for index, filter := range request.FuzzPreCondition {
		dataMap := request.filterDataMap(input)
		// dump if svd is enabled
		if request.options.Options.ShowVarDump {
			gologger.Debug().Msgf("Fuzz Filter Variables: \n%s\n", vardump.DumpVariables(dataMap))
		}
		isMatch, _ := request.Match(dataMap, filter)
		status = append(status, isMatch)
		if request.options.Options.MatcherStatus {
			gologger.Debug().Msgf("[%s] [%s] Filter => %s : %v", input.MetaInput.Target(), request.options.TemplateID, operators.GetMatcherName(filter, index), isMatch)
		}
	}
	if len(status) == 0 {
		return true
	}
	var matched bool
	if request.fuzzPreConditionOperator == matchers.ANDCondition {
		matched = operators.EvalBoolSlice(status, true)
	} else {
		matched = operators.EvalBoolSlice(status, false)
	}
	if request.options.Options.MatcherStatus {
		gologger.Debug().Msgf("[%s] [%s] Final Filter Status =>  %v", input.MetaInput.Target(), request.options.TemplateID, matched)
	}
	return matched
}

// input data map returns map[string]interface{} from input
func (request *Request) filterDataMap(input *contextargs.Context) map[string]interface{} {
	m := make(map[string]interface{})
	parsed, err := input.MetaInput.URL()
	if err != nil {
		m["host"] = input.MetaInput.Input
		return m
	}
	m = protocolutils.GenerateVariables(parsed, true, m)
	for k, v := range m {
		m[strings.ToLower(k)] = v
	}
	m["path"] = parsed.Path // override existing
	m["query"] = parsed.RawQuery
	// add request data like headers, body etc
	if input.MetaInput.ReqResp != nil && input.MetaInput.ReqResp.Request != nil {
		req := input.MetaInput.ReqResp.Request
		m["method"] = req.Method
		m["body"] = req.Body

		sb := &strings.Builder{}
		req.Headers.Iterate(func(k, v string) bool {
			k = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(k), "-", "_"))
			if strings.EqualFold(k, "Cookie") {
				m["cookie"] = v
			}
			if strings.EqualFold(k, "User_Agent") {
				m["user_agent"] = v
			}
			if strings.EqualFold(k, "content_type") {
				m["content_type"] = v
			}
			_, _ = fmt.Fprintf(sb, "%s: %s\n", k, v)
			return true
		})
		m["header"] = sb.String()
	} else {
		// add default method value
		m["method"] = http.MethodGet
	}
	return m
}

// fuzzLogger is the logger the execution was configured with, so an SDK caller's
// writer and level apply to the fuzzing diagnostics.
func (request *Request) fuzzLogger() *gologger.Logger {
	if request.options != nil && request.options.Logger != nil {
		return request.options.Logger
	}
	return gologger.DefaultLogger
}

// fuzzTargetLabel names a target in a fuzzing diagnostic. The URL is preferred
// because the full-request path replaces the input with its serialized request
// before the rules run, and a diagnostic should not carry a whole request.
func fuzzTargetLabel(input *contextargs.Context) string {
	if urlx, err := input.MetaInput.URL(); err == nil && urlx != nil {
		return urlx.String()
	}
	if input.MetaInput.Input != "" {
		return input.MetaInput.Input
	}
	return "the target"
}

// reportNoRequest says that no request was sent for a target, once per template:
// the first target is reported at info level, which shows at the default
// verbosity and drops under -silent, and later ones only with -v so a scan of
// many targets stays readable. A report shared by the template's blocks comes
// from compile time; a request built directly keeps a local one, so concurrent
// targets never race to publish it and the line may repeat for that request.
func (request *Request) reportNoRequest(target, reason string) {
	report := request.fuzzNoMatch
	if report == nil {
		report = &FuzzNoMatchReport{}
	}
	logger := request.fuzzLogger()
	if !report.reported.Swap(true) {
		logger.Info().Msgf("[%s] fuzz: %s %s, so no request was sent for it; further targets of this template report this only with -v\n", request.options.TemplateID, reason, target)
		return
	}
	logger.Verbose().Msgf("[%s] fuzz: %s %s\n", request.options.TemplateID, reason, target)
}

// reportFuzzFailure says once per template that a rule could not run for a
// target. The failure was logged only with -v, so a DAST template that fails on
// every target looked like a template that found nothing.
func (request *Request) reportFuzzFailure(target string, err error) {
	report := request.fuzzNoMatch
	if report == nil {
		report = &FuzzNoMatchReport{}
	}
	logger := request.fuzzLogger()
	if !report.reportedFailure.Swap(true) {
		logger.Info().Msgf("[%s] fuzz: the rules could not run for %s: %s; further targets of this template report this only with -v\n", request.options.TemplateID, target, err)
		return
	}
	logger.Verbose().Msgf("[%s] fuzz: the rules could not run for %s: %s\n", request.options.TemplateID, target, err)
}
