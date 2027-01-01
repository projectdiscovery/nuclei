package headless

import (
	"context"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/fuzz"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/extractors"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/expressions"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/generators"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/interactsh"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/variables"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/headless/engine"
	protocolutils "github.com/projectdiscovery/nuclei/v3/pkg/protocols/utils"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils"
	"github.com/projectdiscovery/retryablehttp-go"
)

func TestRequestsIncludesPayloadExecutions(t *testing.T) {
	payloads := map[string]interface{}{
		"username": []string{"admin", "root"},
		"password": []string{"password", "toor", "guest"},
	}
	generator, err := generators.New(payloads, generators.ClusterBombAttack, "", nil, "", types.DefaultOptions())
	require.NoError(t, err)

	request := &Request{
		AttackType: generators.AttackTypeHolder{Value: generators.ClusterBombAttack},
		Payloads:   payloads,
		generator:  generator,
	}
	require.Equal(t, 6, request.Requests())
}

// DynamicValues carries URL variables generated from the original input, and
// the engine merges payloads over the variables generated from the fuzzed
// input. Without regeneration, {{BaseURL}} in a navigate step renders as the
// original URL and a part: path payload never reaches the page (#8690).
func TestValuesForFuzzedRequestUsesFuzzedURL(t *testing.T) {
	original := contextargs.NewWithInput(context.Background(), "http://127.0.0.1:18765/one/two/three?q=1")
	dynamicValues := protocolutils.GenerateVariablesWithContextArgs(original, false)
	dynamicValues["marker"] = "FUZZED"

	fuzzed := original.Clone()
	fuzzed.MetaInput.Input = "http://127.0.0.1:18765/one/twoFUZZED/three?q=1"

	values := valuesForFuzzedRequest(dynamicValues, fuzzed)
	require.Equal(t, "http://127.0.0.1:18765/one/twoFUZZED/three", values["BaseURL"])
	require.Equal(t, "/one/twoFUZZED", values["Path"])
	require.Equal(t, "FUZZED", values["marker"], "non-URL values are preserved")
	require.Equal(t, "http://127.0.0.1:18765/one/two/three", dynamicValues["BaseURL"], "input map is not mutated")
}

// Query fuzzing updates Query; header/cookie fuzzing leaves the URL (and so
// the regenerated URL variables) unchanged.
func TestValuesForFuzzedRequestQueryAndUnchangedURL(t *testing.T) {
	original := contextargs.NewWithInput(context.Background(), "http://127.0.0.1:18765/one/two/three?q=1")
	dynamicValues := protocolutils.GenerateVariablesWithContextArgs(original, false)
	dynamicValues["marker"] = "FUZZED"

	queryFuzzed := original.Clone()
	queryFuzzed.MetaInput.Input = "http://127.0.0.1:18765/one/two/three?q=1FUZZED"
	values := valuesForFuzzedRequest(dynamicValues, queryFuzzed)
	require.Equal(t, "?q=1FUZZED", values["Query"])
	require.Equal(t, "http://127.0.0.1:18765/one/two/three", values["BaseURL"])

	headerFuzzed := original.Clone() // header/cookie fuzzing does not change the URL
	values = valuesForFuzzedRequest(dynamicValues, headerFuzzed)
	require.Equal(t, dynamicValues["BaseURL"], values["BaseURL"])
	require.Equal(t, dynamicValues["Path"], values["Path"])
	require.Equal(t, "FUZZED", values["marker"])
}

// Action outputs and payload values must not replace the response fields a
// matcher sees. The response owns status_code, header, duration_N and the
// other reserved keys, the same rule the engine applies to target-controlled
// headers and the HTTP protocol applies to its own fields.
func TestMergeEventVariablesKeepsResponseFields(t *testing.T) {
	event := output.InternalEvent{
		"status_code": "200",
		"header":      "Server: nginx",
		"host":        "https://example.com",
		"duration":    1.5,
	}
	out := map[string]interface{}{
		"status_code": "500",          // an action output spoofing the status
		"header":      true,           // a dialog action named "header" stores a bool
		"screenshot":  "page-123.png", // a normal action output survives
	}
	payloads := map[string]interface{}{
		"status_code": "404",   // a payload named like a response field
		"username":    "admin", // a normal payload survives
		"duration_1":  9.9,     // duration_N is protocol-owned
	}
	skippedOut := mergeEventVariables(event, out)
	skippedPayloads := mergeEventVariables(event, payloads)
	require.Equal(t, "200", event["status_code"], "the response status wins over an action output and a payload")
	require.Equal(t, "Server: nginx", event["header"])
	require.Equal(t, "https://example.com", event["host"])
	require.Equal(t, 1.5, event["duration"])
	require.Equal(t, "page-123.png", event["screenshot"], "non-reserved action outputs still merge")
	require.Equal(t, "admin", event["username"], "non-reserved payloads still merge")
	require.NotContains(t, event, "duration_1")

	// a reserved name that holds another value is reported, not dropped silently
	require.Equal(t, []string{"header", "status_code"}, skippedOut)
	require.Equal(t, []string{"duration_1", "status_code"}, skippedPayloads)
}

// The engine puts its own header, all_headers and status_code in the action
// output. They equal the event fields, so they are not reported.
func TestMergeEventVariablesDoesNotReportEngineFields(t *testing.T) {
	event := output.InternalEvent{"status_code": "200", "header": "Server: nginx", "all_headers": "Server: nginx"}
	out := map[string]interface{}{"status_code": "200", "header": "Server: nginx", "all_headers": "Server: nginx", "token": "x"}

	require.Empty(t, mergeEventVariables(event, out))
	require.Equal(t, "x", event["token"])
}

// An action output named header or status_code is not a string when no
// response was recorded. Reading it with a bare type assertion panicked.
func TestStringOutputDoesNotPanicOnNonString(t *testing.T) {
	out := map[string]interface{}{"header": true, "status_code": 200, "text": "ok"}
	require.NotPanics(t, func() {
		require.Equal(t, "", stringOutput(out, "header"))
		require.Equal(t, "", stringOutput(out, "status_code"))
		require.Equal(t, "", stringOutput(out, "missing"))
		require.Equal(t, "ok", stringOutput(out, "text"))
	})
}

type unresolvedSkipProgress struct {
	testutils.MockProgressClient
	requests atomic.Int64
	skipped  atomic.Int64
}

func (p *unresolvedSkipProgress) IncrementRequests() { p.requests.Add(1) }
func (p *unresolvedSkipProgress) IncrementSkippedUnresolved(count int64) {
	p.skipped.Add(count)
}
func (p *unresolvedSkipProgress) SkippedUnresolved() uint64 {
	return uint64(p.skipped.Load())
}

// A headless run skipped for unresolved variables counts as a processed
// request, with no error, as http and network requests do.
func TestUnresolvedVariableSkipCountsRequest(t *testing.T) {
	prog := &unresolvedSkipProgress{}
	request := &Request{options: &protocols.ExecutorOptions{
		TemplateID: "unresolved-headless",
		Options:    &types.Options{},
		Progress:   prog,
	}}
	input := contextargs.NewWithInput(context.Background(), "http://127.0.0.1")

	err := expressions.ContainsUnresolvedVariables("{{missing}}")
	require.Error(t, err)

	request.recordUnresolved(input, err)

	require.Equal(t, int64(1), prog.requests.Load())
	require.Equal(t, uint64(1), prog.SkippedUnresolved())
}

type headlessRequestCapture struct {
	*testutils.MockOutputWriter
	inputs []string
}

func (w *headlessRequestCapture) Request(_, input, _ string, _ error) {
	w.inputs = append(w.inputs, input)
}

func TestHeadlessEvaluatesTemplateVariablesWithTemplateCtx(t *testing.T) {
	modes := []struct {
		name     string
		multi    bool
		flowExpr string
	}{
		{name: "multiproto", multi: true},
		{name: "flow", flowExpr: "headless();"},
	}

	for _, mode := range modes {
		t.Run(mode.name, func(t *testing.T) {
			options := testutils.DefaultOptions.Copy()
			options.SetExecutionID(t.Name())
			options.InteractionsCoolDownPeriod = 0
			testutils.Init(options)
			t.Cleanup(func() { testutils.Cleanup(options) })

			capture := &headlessRequestCapture{MockOutputWriter: testutils.NewMockOutputWriter(options.OmitTemplate)}
			executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "headless-template-ctx-vars"})
			executerOpts.Output = capture
			executerOpts.Browser = &engine.Browser{}
			executerOpts.IsMultiProtocol = mode.multi
			executerOpts.Flow = mode.flowExpr

			templateVars := variables.Variable{
				LazyEval:                  true,
				InsertionOrderedStringMap: *utils.NewEmptyInsertionOrderedStringMap(2),
			}
			templateVars.Set("target_url", "{{BaseURL}}/admin")
			templateVars.Set("callback", "{{interactsh-url}}")
			executerOpts.Variables = templateVars

			serverURL, httpClient := testutils.NewInteractshServer(t)
			client, err := interactsh.New(&interactsh.Options{
				ServerURL:           serverURL,
				HTTPClient:          httpClient,
				CacheSize:           options.InteractionsCacheSize,
				Eviction:            time.Duration(options.InteractionsEviction) * time.Second,
				CooldownPeriod:      time.Duration(options.InteractionsCoolDownPeriod) * time.Second,
				PollDuration:        time.Duration(options.InteractionsPollDuration) * time.Second,
				DisableHttpFallback: true,
			})
			require.NoError(t, err)
			t.Cleanup(func() { client.Close() })
			executerOpts.Interactsh = client

			request := &Request{
				ID:            "headless-template-ctx-vars",
				DisableCookie: true,
				Fuzzing: []*fuzz.Rule{{
					Part: "query",
					Type: "replace",
					Mode: "single",
					Fuzz: fuzz.SliceOrMapSlice{Value: []string{"{{target_url}}|{{callback}}|{{extracted}}"}},
				}},
			}
			require.NoError(t, request.Compile(executerOpts))

			canceledCtx, cancel := context.WithCancel(context.Background())
			cancel()
			target := contextargs.NewWithInput(canceledCtx, "https://example.com?q=init")
			ctx := executerOpts.GetTemplateCtx(target.MetaInput)
			stale := map[string]interface{}{
				"target_url": "{{BaseURL}}/admin",
				"callback":   "{{interactsh-url}}",
			}
			ctx.Merge(stale)
			ctx.MergeTemplateVariables(stale)
			ctx.Set("extracted", "{{BaseURL}}")

			_ = request.ExecuteWithResults(target, output.InternalEvent(ctx.GetAll()), nil, func(*output.InternalWrappedEvent) {})
			require.Len(t, capture.inputs, 1)

			parsed, err := url.Parse(capture.inputs[0])
			require.NoError(t, err)
			parts := strings.Split(parsed.Query().Get("q"), "|")
			require.Len(t, parts, 3)
			require.Equal(t, "https://example.com/admin", parts[0])
			require.NotEmpty(t, parts[1])
			require.NotContains(t, parts[1], "{{interactsh-url}}")
			require.Equal(t, "{{BaseURL}}", parts[2], "runtime data must stay literal")
		})
	}
}

func TestHeadlessSelfContainedEvaluatesTemplateVariablesWithTemplateCtx(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	options.InteractionsCoolDownPeriod = 0
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "headless-self-contained-vars"})
	executerOpts.Browser = &engine.Browser{}
	executerOpts.Flow = "headless();"

	templateVars := variables.Variable{
		LazyEval:                  true,
		InsertionOrderedStringMap: *utils.NewEmptyInsertionOrderedStringMap(2),
	}
	templateVars.Set("target_url", "{{BaseURL}}/admin")
	templateVars.Set("callback", "{{interactsh-url}}")
	executerOpts.Variables = templateVars

	serverURL, httpClient := testutils.NewInteractshServer(t)
	client, err := interactsh.New(&interactsh.Options{
		ServerURL:           serverURL,
		HTTPClient:          httpClient,
		CacheSize:           options.InteractionsCacheSize,
		Eviction:            time.Duration(options.InteractionsEviction) * time.Second,
		CooldownPeriod:      time.Duration(options.InteractionsCoolDownPeriod) * time.Second,
		PollDuration:        time.Duration(options.InteractionsPollDuration) * time.Second,
		DisableHttpFallback: true,
	})
	require.NoError(t, err)
	t.Cleanup(func() { client.Close() })
	executerOpts.Interactsh = client

	request := &Request{
		ID:            "headless-self-contained-vars",
		SelfContained: true,
		Steps: []*engine.Action{{
			ActionType: engine.ActionTypeHolder{ActionType: engine.ActionNavigate},
			Data:       map[string]string{"url": "https://example.com/login"},
		}},
	}
	require.NoError(t, request.Compile(executerOpts))

	target := contextargs.NewWithInput(context.Background(), "")
	ctx := executerOpts.GetTemplateCtx(target.MetaInput)
	stale := map[string]interface{}{
		"target_url": "{{BaseURL}}/admin",
		"callback":   "{{interactsh-url}}",
	}
	ctx.Merge(stale)
	ctx.MergeTemplateVariables(stale)

	_, templateCtxInput, vars, interactURLs, err := request.prepareVariables(target, output.InternalEvent(ctx.GetAll()))
	require.NoError(t, err)
	require.Equal(t, target.MetaInput, templateCtxInput)
	require.Equal(t, "https://example.com/admin", vars["target_url"])
	require.Len(t, interactURLs, 1)
	require.Equal(t, interactURLs[0], vars["callback"])
}

func TestHeadlessUnusedInteractshVariableStillDeliversCallback(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	options.InteractionsCoolDownPeriod = 0
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "headless-unused-oast"})
	executerOpts.Flow = "headless() && http();"

	serverURL, httpClient := testutils.NewInteractshServer(t)
	client, err := interactsh.New(&interactsh.Options{
		ServerURL:           serverURL,
		HTTPClient:          httpClient,
		CacheSize:           options.InteractionsCacheSize,
		Eviction:            time.Duration(options.InteractionsEviction) * time.Second,
		CooldownPeriod:      time.Duration(options.InteractionsCoolDownPeriod) * time.Second,
		PollDuration:        time.Duration(options.InteractionsPollDuration) * time.Second,
		DisableHttpFallback: true,
	})
	require.NoError(t, err)
	t.Cleanup(func() { client.Close() })
	executerOpts.Interactsh = client

	request := &Request{
		ID: "headless-unused-oast",
		Operators: operators.Operators{
			MatchersCondition: "and",
			Matchers: []*matchers.Matcher{
				{
					Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
					Words: []string{"ready"},
				},
				{
					Type: matchers.MatcherTypeHolder{MatcherType: matchers.DSLMatcher},
					DSL:  []string{`expected_host == "example.com"`},
				},
			},
			Extractors: []*extractors.Extractor{{
				Type:       extractors.ExtractorTypeHolder{ExtractorType: extractors.RegexExtractor},
				Name:       "token",
				Internal:   true,
				Regex:      []string{"token=([a-z0-9]+)"},
				RegexGroup: 1,
			}},
		},
	}
	require.NoError(t, request.Compile(executerOpts))

	input := contextargs.NewWithInput(context.Background(), "https://example.com")
	ctx := executerOpts.GetTemplateCtx(input.MetaInput)
	stale := map[string]interface{}{"expected_host": "{{Host}}"}
	ctx.Merge(stale)
	ctx.MergeTemplateVariables(stale)
	outputEvent := request.responseToDSLMap("ready token=abc123", "", "200", "", input.MetaInput.Input, input.MetaInput.Input, "")

	var gotEvent *output.InternalWrappedEvent
	err = request.completeExecution(
		input,
		input.MetaInput,
		outputEvent,
		engine.ActionData{},
		map[string]interface{}{"oast": "unused.oast.test", "expected_host": "example.com"},
		[]string{"unused.oast.test"},
		"ready token=abc123",
		func(event *output.InternalWrappedEvent) {
			gotEvent = event
		},
	)
	require.NoError(t, err)
	require.NotNil(t, gotEvent, "callback must run synchronously when headless has no interactsh matcher")
	require.NotNil(t, gotEvent.OperatorsResult)
	require.True(t, gotEvent.OperatorsResult.Matched)
	require.Equal(t, "example.com", gotEvent.InternalEvent["expected_host"])
	require.Equal(t, []string{"abc123"}, gotEvent.OperatorsResult.DynamicValues["token"])
	require.False(t, gotEvent.UsesInteractsh)

	// When an interactsh matcher is present with an internal extractor and
	// stop-at-first-match enabled, callback still fires synchronously while
	// Interactsh registration stays active, and the unmatched sync extractor
	// must not stop the payload loop early.
	oastReq := &Request{
		ID:               "headless-active-oast",
		StopAtFirstMatch: true,
		Operators: operators.Operators{
			Matchers: []*matchers.Matcher{{
				Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
				Part:  "interactsh_protocol",
				Words: []string{"http"},
			}},
			Extractors: []*extractors.Extractor{{
				Type:       extractors.ExtractorTypeHolder{ExtractorType: extractors.RegexExtractor},
				Name:       "token",
				Internal:   true,
				Regex:      []string{"token=([a-z0-9]+)"},
				RegexGroup: 1,
			}},
		},
	}
	require.NoError(t, oastReq.Compile(executerOpts))

	oastURL, err := client.URL()
	require.NoError(t, err)
	var oastEvent *output.InternalWrappedEvent
	err = oastReq.completeExecution(
		input,
		input.MetaInput,
		oastReq.responseToDSLMap("token=xyz789", "", "200", "", input.MetaInput.Input, input.MetaInput.Input, ""),
		engine.ActionData{},
		map[string]interface{}{"oast": oastURL},
		[]string{oastURL},
		"token=xyz789",
		func(event *output.InternalWrappedEvent) {
			oastEvent = event
		},
	)
	require.NoError(t, err, "unmatched sync extractor must not return ErrNoMoreRequests on an OOB template")
	require.NotNil(t, oastEvent)
	require.True(t, oastEvent.UsesInteractsh)
	require.NotNil(t, oastEvent.OperatorsResult)
	require.False(t, oastEvent.OperatorsResult.Matched, "interactsh matcher must not match synchronously before OOB hit")
	require.Equal(t, []string{"xyz789"}, oastEvent.OperatorsResult.DynamicValues["token"])

	// A DSL extractor reading interactsh_request must keep registration active,
	// while a string literal containing "interactsh" must not.
	dslExtractorReq := &Request{
		ID: "headless-dsl-oast-extractor",
		Operators: operators.Operators{
			Extractors: []*extractors.Extractor{{
				Type: extractors.ExtractorTypeHolder{ExtractorType: extractors.DSLExtractor},
				DSL:  []string{"interactsh_request"},
			}},
		},
	}
	require.NoError(t, dslExtractorReq.Compile(executerOpts))

	var dslEvent *output.InternalWrappedEvent
	err = dslExtractorReq.completeExecution(
		input,
		input.MetaInput,
		dslExtractorReq.responseToDSLMap("ok", "", "200", "", input.MetaInput.Input, input.MetaInput.Input, ""),
		engine.ActionData{},
		map[string]interface{}{"oast": oastURL},
		[]string{oastURL},
		"ok",
		func(event *output.InternalWrappedEvent) {
			dslEvent = event
		},
	)
	require.NoError(t, err)
	require.NotNil(t, dslEvent)
	require.True(t, dslEvent.UsesInteractsh)

	literalDSLReq := &Request{
		ID: "headless-dsl-literal-interactsh",
		Operators: operators.Operators{
			Extractors: []*extractors.Extractor{{
				Type: extractors.ExtractorTypeHolder{ExtractorType: extractors.DSLExtractor},
				DSL:  []string{"contains(body, 'interactsh')"},
			}},
		},
	}
	require.NoError(t, literalDSLReq.Compile(executerOpts))
	require.False(t, hasInteractshOperators(literalDSLReq.CompiledOperators), "string literal must not count as an interactsh variable")
}

func TestHeadlessFuzzingForwardsPreparedInteractshURLs(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	options.InteractionsCoolDownPeriod = 0
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "headless-fuzz-oast-forward"})
	executerOpts.Browser = &engine.Browser{}
	executerOpts.Flow = "headless();"

	templateVars := variables.Variable{
		LazyEval:                  true,
		InsertionOrderedStringMap: *utils.NewEmptyInsertionOrderedStringMap(1),
	}
	templateVars.Set("oast", "{{interactsh-url}}")
	executerOpts.Variables = templateVars

	serverURL, httpClient := testutils.NewInteractshServer(t)
	client, err := interactsh.New(&interactsh.Options{
		ServerURL:           serverURL,
		HTTPClient:          httpClient,
		CacheSize:           options.InteractionsCacheSize,
		Eviction:            time.Duration(options.InteractionsEviction) * time.Second,
		CooldownPeriod:      time.Duration(options.InteractionsCoolDownPeriod) * time.Second,
		PollDuration:        time.Duration(options.InteractionsPollDuration) * time.Second,
		DisableHttpFallback: true,
	})
	require.NoError(t, err)
	t.Cleanup(func() { client.Close() })
	executerOpts.Interactsh = client

	rule := &fuzz.Rule{
		Part: "query",
		Type: "replace",
		Mode: "single",
		Fuzz: fuzz.SliceOrMapSlice{Value: []string{"{{oast}}"}},
	}
	request := &Request{
		ID:      "headless-fuzz-oast-forward",
		Fuzzing: []*fuzz.Rule{rule},
	}
	require.NoError(t, request.Compile(executerOpts))

	target := contextargs.NewWithInput(context.Background(), "https://example.com?q=init")
	ctx := executerOpts.GetTemplateCtx(target.MetaInput)
	stale := map[string]interface{}{"oast": "{{interactsh-url}}"}
	ctx.Merge(stale)
	ctx.MergeTemplateVariables(stale)

	preparedInput, _, vars, interactURLs, err := request.prepareVariables(target, output.InternalEvent(ctx.GetAll()))
	require.NoError(t, err)
	require.Len(t, interactURLs, 1)

	baseReq, err := retryablehttp.NewRequest("GET", preparedInput.MetaInput.Input, nil)
	require.NoError(t, err)

	var gotURLs []string
	err = rule.Execute(&fuzz.ExecuteRuleInput{
		Input:        preparedInput,
		InteractURLs: interactURLs,
		Values:       vars,
		BaseRequest:  baseReq,
		Callback: func(gr fuzz.GeneratedRequest) bool {
			gotURLs = append(gotURLs, gr.InteractURLs...)
			return true
		},
	})
	require.NoError(t, err)
	require.Equal(t, interactURLs, gotURLs)
}
