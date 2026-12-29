package whois

import (
	"net/url"
	"strings"
	"time"

	"github.com/openrdap/rdap"
	"github.com/pkg/errors"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/extractors"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/generators"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/helpers/eventcreator"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/helpers/responsehighlighter"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/replacer"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/utils/vardump"
	protocolutils "github.com/projectdiscovery/nuclei/v3/pkg/protocols/utils"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/whois/rdapclientpool"
	templateTypes "github.com/projectdiscovery/nuclei/v3/pkg/templates/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/json"
)

// Request is a request for the WHOIS protocol
type Request struct {
	// Operators for the current request go here.
	operators.Operators `yaml:",inline,omitempty" json:",inline,omitempty"`
	CompiledOperators   *operators.Operators `yaml:"-" json:"-"`

	// ID is the optional id of the request
	ID string `yaml:"id,omitempty" json:"id,omitempty" jsonschema:"title=id of the request,description=ID of the network request"`

	// description: |
	//   Query contains query for the request
	Query string `yaml:"query,omitempty" json:"query,omitempty" jsonschema:"title=query for the WHOIS request,description=Query contains query for the request"`

	// description: |
	// 	 Optional WHOIS server URL.
	//
	// 	 If present, specifies the WHOIS server to execute the Request on.
	//   Otherwise, nil enables bootstrapping
	Server string `yaml:"server,omitempty" json:"server,omitempty" jsonschema:"title=server url to execute the WHOIS request on,description=Server contains the server url to execute the WHOIS request on"`
	// description: |
	//   Retries is the number of times the query is sent again when it fails.
	//
	//   Defaults to the scan's retries value. A cancelled scan is not retried.
	Retries *int `yaml:"retries,omitempty" json:"retries,omitempty" jsonschema:"title=number of retries for the query,description=Retries is the number of times the query is sent again when it fails"`
	// retries is the retry count the request compiled with.
	retries int
	// cache any variables that may be needed for operation.
	client          *rdapclientpool.Client
	options         *protocols.ExecutorOptions
	// debugRedactor masks credentials in the dumps -debug prints and -svd writes.
	debugRedactor *output.Redactor
	parsedServerURL *url.URL
}

// Compile compiles the request generators preparing any requests possible.
func (request *Request) Compile(options *protocols.ExecutorOptions) error {
	request.debugRedactor = output.NewRedactor(options.Options.Redact, options.Options.NoRedact)
	var err error
	if request.Server != "" {
		request.parsedServerURL, err = url.Parse(request.Server)
		if err != nil {
			return errors.Wrap(err, "failed to parse server URL")
		}
	}

	request.options = options
	request.retries = options.Options.Retries
	if request.Retries != nil {
		request.retries = *request.Retries
	}
	// retries counts the sends after the first one, and a scan without retries
	// sends the query once.
	request.retries = max(request.retries, 0)
	request.client, _ = rdapclientpool.Get(options.Options, nil)

	if len(request.Matchers) > 0 || len(request.Extractors) > 0 {
		compiled := &request.Operators
		compiled.ExcludeMatchers = options.ExcludeMatchers
		compiled.TemplateID = options.TemplateID
		if err := compiled.Compile(); err != nil {
			return errors.Wrap(err, "could not compile operators")
		}
		// llm operators only evaluate once they hold the scan's client; without
		// it every llm path returns a negative result instead of an error.
		protocols.BindLLMOperators(compiled, options)
		request.CompiledOperators = compiled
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
func (request *Request) ExecuteWithResults(input *contextargs.Context, dynamicValues, previous output.InternalEvent, callback protocols.OutputEventCallback) error {
	// generate variables
	defaultVars := protocolutils.GenerateVariables(input.MetaInput.Input, false, nil)
	optionVars := generators.BuildPayloadFromOptions(request.options.Options)
	// add templatectx variables to varMap
	scope := request.options.NewVariablesScope(defaultVars, optionVars, dynamicValues, previous)

	request.options.AddTemplateCtxToVariablesScope(input.MetaInput, scope)
	if request.options.Flow != "" {
		scope.AddData(dynamicValues)
		request.options.AddTemplateVariablesToVariablesScope(input.MetaInput, scope)
	}
	scope.AddData(request.options.Constants)

	vars := request.options.Variables.EvaluateScope(scope).Values
	variables := generators.MergeMaps(vars, defaultVars, optionVars, dynamicValues, previous)
	if request.options.HasTemplateCtx(input.MetaInput) {
		variables = generators.MergeMaps(variables, request.options.GetTemplateCtx(input.MetaInput).GetAll())
	}
	if request.options.Flow != "" {
		variables = generators.MergeMaps(variables, dynamicValues, vars)
	}
	variables = generators.MergeMaps(variables, request.options.Constants)

	if vardump.EnableVarDump {
		gologger.Debug().Msgf("Whois Protocol request variables: %s\n", vardump.DumpVariables(variables))
	}

	// and replace placeholders
	query := replacer.Replace(request.Query, variables)
	// validate a template-specified server against the network policy.
	if request.parsedServerURL != nil {
		if host := request.parsedServerURL.Hostname(); host != "" {
			if !protocolstate.IsHostAllowed(request.options.Options.ExecutionId, host) {
				return errors.Errorf("whois server %s is blocked by network policy", host)
			}
		}
	}
	// build an rdap request
	rdapReq := rdap.NewAutoRequest(query)
	rdapReq.Server = request.parsedServerURL
	scanContext := input.Context()
	if err := scanContext.Err(); err != nil {
		return err
	}
	if err := request.options.RateLimitTakeContext(scanContext, query); err != nil {
		return errors.Wrap(err, "could not take rate limit")
	}

	// Every send is bounded by the http timeout of the request, and every send
	// belongs to the scan, so a cancelled scan stops waiting for the server
	// instead of sitting out the timeout of the query that is in flight. A send
	// that times out is a failed attempt: the client tries the remaining servers
	// of the registry, and the retry count decides whether the query is sent
	// again.
	timeStart := time.Now()
	var res *rdap.Response
	var err error
	for attempt := 0; attempt <= request.retries; attempt++ {
		if attempt > 0 {
			// a resend is another request, so it takes a token of its own.
			if err := request.options.RateLimitTakeContext(scanContext, query); err != nil {
				return errors.Wrap(err, "could not take rate limit")
			}
		}
		res, err = request.client.Do(scanContext, rdapReq)
		if err == nil {
			break
		}
		// a cancelled scan is not a failed attempt.
		if scanErr := scanContext.Err(); scanErr != nil {
			return scanErr
		}
		// a 404, a body the client refused and a bootstrap answer are the
		// server's answer, not a failed send: sending them again asks the same
		// server the same question and doubles the requests of every whois
		// template that gets one.
		if rdapclientpool.ObjectDoesNotExist(err) || rdapclientpool.AnswerIsFinal(err) {
			break
		}
		if attempt < request.retries {
			gologger.Verbose().Msgf("[%s] WHOIS query for %s failed (%s), sending it again (%d/%d)", request.options.TemplateID, query, err, attempt+1, request.retries)
		}
	}
	duration := time.Since(timeStart)
	if err != nil {
		request.options.Output.Request(request.options.TemplateID, query, request.Type().String(), err)
		request.options.Progress.IncrementFailedRequestsBy(1)
		return errors.Wrap(err, "could not make whois request")
	}
	request.options.Progress.IncrementRequests()
	gologger.Verbose().Msgf("Sent WHOIS request to %s", query)
	if request.options.Options.Debug || request.options.Options.DebugRequests {
		gologger.Debug().Msgf("[%s] Dumped WHOIS request for %s", request.options.TemplateID, query)
	}

	data := make(map[string]interface{})
	var response interface{}
	switch rdapReq.Type {
	case rdap.DomainRequest:
		// convert the rdap response to a whois style response (for domain request type only)
		whoisResp := res.ToWhoisStyleResponse()
		if servers, ok := whoisResp.Data["WHOIS Server"]; ok {
			delete(whoisResp.Data, "WHOIS Server")
			whoisResp.Data["Registrar WHOIS Server"] = servers
			for i, key := range whoisResp.KeyDisplayOrder {
				if key == "WHOIS Server" {
					whoisResp.KeyDisplayOrder[i] = "Registrar WHOIS Server"
				}
			}
		}
		for k, v := range whoisResp.Data {
			data[strings.ToLower(k)] = strings.Join(v, ",")
		}
		response = whoisResp
	default:
		response = res.Object
	}
	jsonData, _ := json.Marshal(response)
	jsonDataString := string(jsonData)

	data["type"] = request.Type().String()
	data["host"] = query
	data["response"] = jsonDataString
	data["duration"] = duration.Seconds()

	// add response fields to template context and merge templatectx variables to output event
	request.options.AddTemplateVars(input.MetaInput, request.Type(), request.ID, data)
	data = generators.MergeMaps(data, request.options.GetTemplateCtx(input.MetaInput).GetAll())

	event := eventcreator.CreateEvent(request, data, request.options.Options.Debug || request.options.Options.DebugResponse)
	dumpResponse(event, request, jsonDataString, query)

	callback(event)
	return nil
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

func (request *Request) MakeResultEventItem(wrapped *output.InternalWrappedEvent) *output.ResultEvent {
	data := &output.ResultEvent{
		TemplateID:       types.ToString(request.options.TemplateID),
		TemplatePath:     types.ToString(request.options.TemplatePath),
		Info:             request.options.TemplateInfo,
		TemplateVerifier: request.options.TemplateVerifier,
		Type:             types.ToString(wrapped.InternalEvent["type"]),
		Host:             types.ToString(wrapped.InternalEvent["host"]),
		Metadata:         wrapped.OperatorsResult.PayloadValues,
		ExtractedResults: wrapped.OperatorsResult.OutputExtracts,
		Timestamp:        time.Now(),
		MatcherStatus:    true,
		Request:          types.ToString(wrapped.InternalEvent["request"]),
		Response:         types.ToString(wrapped.InternalEvent["response"]),
		TemplateEncoded:  request.options.EncodeTemplate(),
		Error:            types.ToString(wrapped.InternalEvent["error"]),
	}
	return data
}

// RequestPartDefinitions contains a mapping of request part definitions and their
// description. Multiple definitions are separated by commas.
// Definitions not having a name (generated on runtime) are prefixed & suffixed by <>.
var RequestPartDefinitions = map[string]string{
	"type":     "Type is the type of request made",
	"host":     "Host is the input to the template",
	"response": "WHOIS response data",
	"duration": "Protocol operation duration in seconds",
}

// Type returns the type of the protocol request
func (request *Request) Type() templateTypes.ProtocolType {
	return templateTypes.WHOISProtocol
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

// dumpResponse prints the registry answer. The copy that leaves the process is
// masked, because an answer can echo a token back; the event keeps it as read.
func dumpResponse(event *output.InternalWrappedEvent, request *Request, response, query string) {
	if !request.options.Options.Debug && !request.options.Options.DebugResponse {
		return
	}
	gologger.Debug().Msgf("[%s] Dumped WHOIS response for %s", request.options.TemplateID, query)
	gologger.Print().Msgf("%s", responsehighlighter.Highlight(event.OperatorsResult, request.debugRedactor.Redact(response), request.options.Options.NoColor, false))
}
