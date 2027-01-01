package javascript_test

import (
	"context"
	"fmt"
	"log"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/disk"
	"github.com/projectdiscovery/nuclei/v3/pkg/loader/workflow"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers" //nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/progress"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/helpers/writer" //nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hostlimit"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/interactsh"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/variables"
	javascript "github.com/projectdiscovery/nuclei/v3/pkg/protocols/javascript"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils"
	"github.com/projectdiscovery/ratelimit"
	"github.com/stretchr/testify/require"
)

var (
	testcases = []string{
		"testcases/ms-sql-detect.yaml",
		"testcases/redis-pass-brute.yaml",
		"testcases/ssh-server-fingerprint.yaml",
	}
	executerOpts *protocols.ExecutorOptions
)

func setup() {
	options := testutils.DefaultOptions
	testutils.Init(options)
	progressImpl, _ := progress.NewStatsTicker(0, false, false, false, 0)

	executerOpts = &protocols.ExecutorOptions{
		Output:       testutils.NewMockOutputWriter(options.OmitTemplate),
		Options:      options,
		Progress:     progressImpl,
		ProjectFile:  nil,
		IssuesClient: nil,
		Browser:      nil,
		Catalog:      disk.NewCatalog(config.DefaultConfig.TemplatesDirectory),
		RateLimiter:  ratelimit.New(context.Background(), uint(options.RateLimit), time.Second),
		Parser:       templates.NewParser(),
	}
	workflowLoader, err := workflow.NewLoader(executerOpts)
	if err != nil {
		log.Fatalf("Could not create workflow loader: %s\n", err)
	}
	executerOpts.WorkflowLoader = workflowLoader
}

func TestCompile(t *testing.T) {
	setup()
	for index, tpl := range testcases {
		// parse template
		template, err := templates.Parse(tpl, nil, executerOpts)
		require.Nilf(t, err, "failed to parse %v", tpl)

		// compile template
		err = template.Executer.Compile()
		require.Nilf(t, err, "failed to compile %v", tpl)

		switch index {
		case 0:
			// requests count should be 1
			require.Equal(t, 1, template.TotalRequests, "template : %v", tpl)
		case 1:
			// requests count should be 6 i.e 5 generator payloads + 1 precondition request
			require.Equal(t, 5+1, template.TotalRequests, "template : %v", tpl)
		case 2:
			// requests count should be 1
			require.Equal(t, 1, template.TotalRequests, "template : %v", tpl)
		}
	}
}

func TestExecuteWithResultsReturnsArgEvaluationErrorWithoutPanic(t *testing.T) {
	options := testutils.DefaultOptions
	tmplInfo := &testutils.TemplateInfo{ID: "execute-with-results-arg-evaluation-error"}

	testutils.Init(options)

	t.Cleanup(func() {
		testutils.Cleanup(options)
	})

	executorOptions := testutils.NewMockExecuterOptions(options, tmplInfo)
	executorOptions.JsCompiler = templates.GetJsCompiler()
	executorOptions.Verified = true

	request := &javascript.Request{
		Args: map[string]interface{}{
			"token": "{{base64()}}",
		},
		Code: `module.exports = { success: true, response: "ok" }`,
	}
	require.NoError(t, request.Compile(executorOptions))

	target := contextargs.NewWithInput(context.Background(), "https://example.com:443")

	var err error
	require.NotPanics(t, func() {
		err = request.ExecuteWithResults(target, nil, nil, func(*output.InternalWrappedEvent) {
			t.Fatal("unexpected callback on argument evaluation failure")
		})
	})
	require.ErrorContains(t, err, `failed to evaluate expression "base64()"`)
}

func TestExecuteWithResultsRejectsUnverifiedTemplate(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() {
		testutils.Cleanup(options)
	})

	executorOptions := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "unverified-javascript"})
	executorOptions.JsCompiler = templates.GetJsCompiler()

	request := &javascript.Request{Code: `module.exports = { success: true, response: "unexpected" }`}
	require.NoError(t, request.Compile(executorOptions))

	target := contextargs.NewWithInput(context.Background(), "https://example.com:443")
	err := request.ExecuteWithResults(target, nil, nil, func(*output.InternalWrappedEvent) {
		t.Fatal("unexpected callback for unverified javascript template")
	})
	require.ErrorContains(t, err, "refusing to execute unverified javascript template")
}

func TestGenerateEventDataHandlesMissingDialers(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executorOptions := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "missing-dialers"})
	executorOptions.JsCompiler = templates.GetJsCompiler()
	executorOptions.Verified = true
	executorOptions.Options.ExecutionId = "non-existent-id"

	request := &javascript.Request{
		Code: `module.exports = { success: true, response: "ok" }`,
	}
	require.NoError(t, request.Compile(executorOptions))

	target := contextargs.NewWithInput(context.Background(), "https://example.com:443")

	var err error
	require.NotPanics(t, func() {
		err = request.ExecuteWithResults(target, nil, nil, func(*output.InternalWrappedEvent) {
			t.Fatal("unexpected callback")
		})
	})
	require.Error(t, err)
}

func TestJavascriptRequestsTakeFromRateLimiter(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executorOptions := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "javascript-rate-limit"})
	executorOptions.JsCompiler = templates.GetJsCompiler()
	executorOptions.Verified = true
	executorOptions.RateLimiter.Stop()
	executorOptions.RateLimiter = ratelimit.New(context.Background(), 1, 300*time.Millisecond)
	t.Cleanup(executorOptions.RateLimiter.Stop)

	request := &javascript.Request{
		ID:   "javascript-rate-limit",
		Code: "function run() { return { success: true, response: \"ok\" }; }\nrun();",
	}
	require.NoError(t, request.Compile(executorOptions))

	start := time.Now()
	for range 4 {
		target := contextargs.NewWithInput(context.Background(), "https://example.com:443")
		require.NoError(t, request.ExecuteWithResults(target, nil, nil, func(*output.InternalWrappedEvent) {}))
	}
	// 4 executions at 1 per 300ms cannot finish in under ~900ms when limited
	require.GreaterOrEqual(t, time.Since(start), 800*time.Millisecond)
}

func TestRequestsCountsEveryPort(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() {
		testutils.Cleanup(options)
	})

	tests := []struct {
		name         string
		port         string
		payloads     map[string]interface{}
		preCondition string
		want         int
	}{
		{name: "no port", want: 1},
		{name: "single port", port: "80", want: 1},
		{name: "multiple ports", port: "80, 443,8080", want: 3},
		{name: "duplicate ports", port: "80,80", want: 1},
		{name: "ports with payloads", port: "80,443", payloads: map[string]interface{}{"user": []interface{}{"a", "b", "c"}}, want: 6},
		{name: "ports with pre-condition", port: "80,443", preCondition: "true", want: 4},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			executorOptions := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "requests-per-port"})
			request := &javascript.Request{
				Args:         map[string]interface{}{},
				Payloads:     tt.payloads,
				PreCondition: tt.preCondition,
				Code:         `true`,
			}
			if tt.port != "" {
				request.Args["Port"] = tt.port
			}
			require.NoError(t, request.Compile(executorOptions))
			require.Equal(t, tt.want, request.Requests())
		})
	}
}

type countingProgress struct {
	testutils.MockProgressClient
	requests atomic.Int64
	errors   atomic.Int64
	matched  atomic.Int64
}

func (p *countingProgress) IncrementRequests()        { p.requests.Add(1) }
func (p *countingProgress) SetRequests(count uint64)  { p.requests.Add(int64(count)) }
func (p *countingProgress) IncrementMatched()         { p.matched.Add(1) }
func (p *countingProgress) IncrementErrorsBy(n int64) { p.errors.Add(n) }
func (p *countingProgress) IncrementFailedRequestsBy(n int64) {
	p.requests.Add(n)
	p.errors.Add(n)
}

func TestPreConditionRequestsAreCounted(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() {
		testutils.Cleanup(options)
	})

	tests := []struct {
		name         string
		port         string
		preCondition string
		payloads     map[string]interface{}
		wantErrors   int64
	}{
		{name: "pass", preCondition: "true"},
		{name: "pass with payloads", preCondition: "true", payloads: map[string]interface{}{"user": []interface{}{"a", "b", "c"}}},
		{name: "fail", preCondition: "false"},
		{name: "fail with payloads", preCondition: "false", payloads: map[string]interface{}{"user": []interface{}{"a", "b", "c"}}},
		{name: "error with payloads", preCondition: "throw new Error('boom')", payloads: map[string]interface{}{"user": []interface{}{"a", "b", "c"}}, wantErrors: 3},
		{name: "fail with payloads on two ports", port: "80,443", preCondition: "false", payloads: map[string]interface{}{"user": []interface{}{"a", "b", "c"}}},
		{name: "error with payloads on two ports", port: "80,443", preCondition: "throw new Error('boom')", payloads: map[string]interface{}{"user": []interface{}{"a", "b", "c"}}, wantErrors: 6},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			executorOptions := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "pre-condition-count"})
			executorOptions.JsCompiler = templates.GetJsCompiler()
			executorOptions.Verified = true
			progress := &countingProgress{}
			executorOptions.Progress = progress

			request := &javascript.Request{
				Args:         map[string]interface{}{},
				PreCondition: tt.preCondition,
				Payloads:     tt.payloads,
				Code:         `true`,
			}
			if tt.port != "" {
				request.Args["Port"] = tt.port
			}
			require.NoError(t, request.Compile(executorOptions))

			target := contextargs.NewWithInput(context.Background(), "127.0.0.1:1")
			_ = request.ExecuteWithResults(target, nil, nil, func(*output.InternalWrappedEvent) {})

			require.Equal(t, int64(request.Requests()), progress.requests.Load())
			require.Equal(t, tt.wantErrors, progress.errors.Load())
		})
	}
}

// A precondition can make network calls, so it must wait for a stream slot of
// the endpoint like the main script does.
//
//nolint:exhaustruct,exhaustruct_v5,paralleltest // fixtures keep zero-value defaults; the test options are global
func TestPreConditionWaitsForStreamLimit(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executorOptions := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "pre-condition-stream-limit"})
	executorOptions.JsCompiler = templates.GetJsCompiler()
	executorOptions.Verified = true
	executorOptions.StreamLimit = hostlimit.New(hostlimit.Config{Initial: 1, Min: 1, Max: 1})
	progress := &countingProgress{}
	executorOptions.Progress = progress

	// A false precondition ends the run, so only the precondition can wait.
	request := &javascript.Request{
		Args:         map[string]interface{}{},
		PreCondition: "false",
		Code:         `true`,
	}
	require.NoError(t, request.Compile(executorOptions))

	const endpoint = "127.0.0.1:1"
	held, err := executorOptions.StreamLimit.Acquire(context.Background(), endpoint)
	require.NoError(t, err)

	done := make(chan error, 1)
	go func() {
		target := contextargs.NewWithInput(context.Background(), endpoint)
		done <- request.ExecuteWithResults(target, nil, nil, func(*output.InternalWrappedEvent) {})
	}()

	select {
	case err := <-done:
		t.Fatalf("precondition ran while the endpoint had no free stream slot: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	require.Zero(t, progress.requests.Load(), "precondition must not run before admission")

	held.Release(hostlimit.Outcome{})
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("precondition did not run after the stream slot was released")
	}
	require.Equal(t, int64(request.Requests()), progress.requests.Load())
}

// A pre-condition that enters the pooled runtime (for example via ExportAs or
// Export) must still gate the main script when it returns a falsy JS value.
//
//nolint:exhaustruct,exhaustruct_v5,paralleltest // fixtures keep zero-value defaults; the test options are global
func TestPreConditionPooledFalsyReturnSkipsMainScript(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	tests := []struct {
		name         string
		preCondition string
		wantMainRun  bool
	}{
		{
			name:         "false with ExportAs",
			preCondition: `ExportAs("probe", "checked"); return false;`,
		},
		{
			name:         "zero with ExportAs",
			preCondition: `ExportAs("probe", "checked"); return 0;`,
		},
		{
			name:         "NaN with ExportAs",
			preCondition: `ExportAs("probe", "checked"); return NaN;`,
		},
		{
			name:         "0n with ExportAs",
			preCondition: `ExportAs("probe", "checked"); return 0n;`,
		},
		{
			name:         "false with Export comment",
			preCondition: "// Export check\nreturn false;",
		},
		{
			name:         "false after Export",
			preCondition: `Export("banner"); return false;`,
		},
		{
			name:         "true with ExportAs runs main script",
			preCondition: `ExportAs("probe", "checked"); return true;`,
			wantMainRun:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			executorOptions := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "pre-condition-pooled-falsy"})
			executorOptions.JsCompiler = templates.GetJsCompiler()
			executorOptions.Verified = true
			progress := &countingProgress{}
			executorOptions.Progress = progress

			request := &javascript.Request{
				Args:         map[string]interface{}{},
				PreCondition: tt.preCondition,
				Code:         `"main-script-executed"`,
			}
			require.NoError(t, request.Compile(executorOptions))

			var events []*output.InternalWrappedEvent
			target := contextargs.NewWithInput(context.Background(), "127.0.0.1:1")
			err := request.ExecuteWithResults(target, nil, nil, func(event *output.InternalWrappedEvent) {
				events = append(events, event)
			})
			require.NoError(t, err)
			require.Len(t, events, 1)
			require.Equal(t, int64(request.Requests()), progress.requests.Load())

			if tt.wantMainRun {
				require.Equal(t, "main-script-executed", events[0].InternalEvent["response"])
				require.NotContains(t, events[0].InternalEvent, "error")
			} else {
				require.NotEqual(t, "main-script-executed", events[0].InternalEvent["response"])
				require.Contains(t, fmt.Sprint(events[0].InternalEvent["error"]), "pre-condition not satisfied")
			}
		})
	}
}

//nolint:exhaustruct,exhaustruct_v5,paralleltest // fixtures keep zero-value defaults; the test options are global
func TestMatchedCountsEachPayloadResultOnce(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() {
		testutils.Cleanup(options)
	})

	// 1 thread sends the payloads one at a time, 3 sends them in parallel.
	for _, threads := range []int{1, 3} {
		t.Run(fmt.Sprintf("threads %d", threads), func(t *testing.T) {
			executorOptions := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "matched-count"})
			executorOptions.JsCompiler = templates.GetJsCompiler()
			executorOptions.Verified = true
			progress := &countingProgress{}
			executorOptions.Progress = progress

			request := &javascript.Request{
				Args:     map[string]any{},
				Threads:  threads,
				Payloads: map[string]any{"word": []any{"one", "two", "three"}},
				Code:     "function run() { return { success: true, response: \"pong\" }; }\nrun();",
				Matchers: []*matchers.Matcher{{
					Type: matchers.MatcherTypeHolder{MatcherType: matchers.DSLMatcher},
					DSL:  []string{`contains(response, "pong")`},
				}},
			}
			require.NoError(t, request.Compile(executorOptions))

			// The executer writes each result through writer.WriteResult, which
			// counts it. The request must not count it again.
			var written atomic.Int64

			target := contextargs.NewWithInput(context.Background(), "127.0.0.1:1")
			require.NoError(t, request.ExecuteWithResults(target, nil, nil, func(event *output.InternalWrappedEvent) {
				if writer.WriteResult(event, executorOptions.Output, progress, nil) {
					written.Add(1)
				}
			}))

			require.Equal(t, int64(3), written.Load())
			require.Equal(t, int64(3), progress.matched.Load())
		})
	}
}

// A flow request receives the first match of a multi-value extract for its
// args, while the template context keeps the whole list for the flow script to
// read later. The JavaScript request must not overwrite that list with the
// reduced value it was handed.
//
//nolint:paralleltest // fixtures keep zero-value defaults; the test options are global
func TestFlowJavaScriptKeepsMultiValueExtractInTemplateContext(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executorOptions := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID: "javascript-flow-multi-value",
	})
	executorOptions.JsCompiler = templates.GetJsCompiler()
	executorOptions.Verified = true
	executorOptions.Flow = "javascript();"

	request := &javascript.Request{
		ID:   "javascript-flow-multi-value",
		Args: map[string]interface{}{"arg": "{{token}}"},
		Code: `function run() {
			const token = template["token"];
			const list = Array.isArray(token) ? token.join(",") : String(token);
			return { success: true, response: list + "|" + template["arg"] };
		}
		run();`,
	}
	require.NoError(t, request.Compile(executorOptions))

	target := contextargs.NewWithInput(context.Background(), "https://example.com:443")
	executorOptions.GetTemplateCtx(target.MetaInput).Set("token", []string{"alpha", "beta"})

	var response interface{}
	err := request.ExecuteWithResults(target, map[string]interface{}{"token": "alpha"}, nil, func(event *output.InternalWrappedEvent) {
		response = event.InternalEvent["response"]
	})
	require.NoError(t, err)
	returned, ok := response.(map[string]interface{})
	require.True(t, ok)
	require.Equal(t, "alpha,beta|alpha", fmt.Sprint(returned["response"]),
		"the arg renders the first value and the template context keeps the list")
	require.Equal(t, []string{"alpha", "beta"}, executorOptions.GetTemplateCtx(target.MetaInput).GetAll()["token"])
}

// A template variable that aliases a multi-value extract is an alias like any
// other: in a flow request it resolves to the value the flow receives, not to
// the whole list, which stays in the template context for the flow script.
//
//nolint:paralleltest // fixtures keep zero-value defaults; the test options are global
func TestFlowJavaScriptAliasOfMultiValueExtractTakesTheFirstValue(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executorOptions := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID: "javascript-flow-multi-value-alias",
	})
	executorOptions.JsCompiler = templates.GetJsCompiler()
	executorOptions.Verified = true
	executorOptions.Flow = "javascript();"
	templateVars := variables.Variable{
		InsertionOrderedStringMap: *utils.NewEmptyInsertionOrderedStringMap(1),
	}
	templateVars.Set("addr", "{{token}}")
	executorOptions.Variables = templateVars

	request := &javascript.Request{
		ID:   "javascript-flow-multi-value-alias",
		Args: map[string]interface{}{"arg": "{{addr}}"},
		Code: `function run() {
			return { success: true, response: String(template["arg"]) };
		}
		run();`,
	}
	require.NoError(t, request.Compile(executorOptions))

	target := contextargs.NewWithInput(context.Background(), "https://example.com:443")
	executorOptions.GetTemplateCtx(target.MetaInput).Set("token", []string{"alpha", "beta"})

	var response interface{}
	err := request.ExecuteWithResults(target, map[string]interface{}{"token": "alpha"}, nil, func(event *output.InternalWrappedEvent) {
		response = event.InternalEvent["response"]
	})
	require.NoError(t, err)
	returned, ok := response.(map[string]interface{})
	require.True(t, ok)
	require.Equal(t, "alpha", fmt.Sprint(returned["response"]),
		"an alias of a multi-value extract resolves to the first value in a flow request")
	require.Equal(t, []string{"alpha", "beta"}, executorOptions.GetTemplateCtx(target.MetaInput).GetAll()["token"],
		"the template context keeps the list for the flow script")
}

//nolint:paralleltest // fixtures keep zero-value defaults; the test options are global
func TestJavaScriptEvaluatesTemplateVariablesWithTemplateCtx(t *testing.T) {
	modes := []struct {
		name     string
		multi    bool
		flowExpr string
	}{
		{name: "multiproto", multi: true},
		{name: "flow", flowExpr: "javascript();"},
	}

	for _, mode := range modes {
		t.Run(mode.name, func(t *testing.T) {
			options := testutils.DefaultOptions.Copy()
			options.SetExecutionID(t.Name())
			options.InteractionsCoolDownPeriod = 0
			testutils.Init(options)
			t.Cleanup(func() { testutils.Cleanup(options) })

			executorOptions := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
				ID: "javascript-template-ctx-vars",
			})
			executorOptions.JsCompiler = templates.GetJsCompiler()
			executorOptions.Verified = true
			executorOptions.IsMultiProtocol = mode.multi
			executorOptions.Flow = mode.flowExpr

			templateVars := variables.Variable{
				LazyEval:                  true,
				InsertionOrderedStringMap: *utils.NewEmptyInsertionOrderedStringMap(3),
			}
			templateVars.Set("addr", "{{Host}}")
			templateVars.Set("callback", "{{interactsh-url}}")
			templateVars.Set("alias", "{{token}}")
			executorOptions.Variables = templateVars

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
			executorOptions.Interactsh = client

			request := &javascript.Request{
				ID: "javascript-template-ctx-vars",
				Args: map[string]interface{}{
					"addr_arg":      "{{addr}}",
					"callback_arg":  "{{callback}}",
					"alias_arg":     "{{alias}}",
					"extracted_arg": "{{extracted}}",
				},
				Code: `function run() {
					return {
						success: true,
						response: [template["addr_arg"], template["callback_arg"], template["alias_arg"], template["extracted_arg"]].join("|")
					};
				}
				run();`,
			}
			require.NoError(t, request.Compile(executorOptions))

			target := contextargs.NewWithInput(context.Background(), "https://example.com:443")
			ctx := executorOptions.GetTemplateCtx(target.MetaInput)
			stale := map[string]interface{}{
				"addr":     "{{Host}}",
				"callback": "{{interactsh-url}}",
				"alias":    "{{token}}",
			}
			ctx.Merge(stale)
			ctx.MergeTemplateVariables(stale)
			ctx.Set("extracted", "{{Host}}")

			if mode.flowExpr != "" {
				ctx.Set("token", []string{"alpha", "beta"})
			} else {
				ctx.Set("token", "alpha")
			}
			dynamicValues := ctx.GetAll()
			if mode.flowExpr != "" {
				dynamicValues["token"] = "alpha"
			}

			calledSync := false
			err = request.ExecuteWithResults(target, dynamicValues, nil, func(_ *output.InternalWrappedEvent) {
				calledSync = true
			})
			require.NoError(t, err)
			require.False(t, calledSync, "allocated interactsh URL must register async interactsh callback")

			all := ctx.GetAll()
			returned, ok := all["javascript-template-ctx-vars_response"].(map[string]interface{})
			require.True(t, ok)

			gotCallback, ok := all["callback"].(string)
			require.True(t, ok)
			require.NotEmpty(t, gotCallback)
			require.NotContains(t, gotCallback, "{{interactsh-url}}")
			require.Equal(t, "example.com|"+gotCallback+"|alpha|{{Host}}", fmt.Sprint(returned["response"]))

			if mode.flowExpr != "" {
				require.Equal(t, []string{"alpha", "beta"}, all["token"])
			}

			owned := ctx.GetTemplateVariables()
			require.Contains(t, owned, "addr")
			require.Contains(t, owned, "callback")
			require.Contains(t, owned, "alias")
			require.NotContains(t, owned, "extracted")
			require.NotContains(t, owned, "token")
		})
	}
}

func TestJavascriptMultiPortEvaluatesTemplateVariablesPerPort(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executorOptions := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "javascript-multiport-vars"})
	executorOptions.JsCompiler = templates.GetJsCompiler()
	executorOptions.Verified = true
	executorOptions.Flow = "javascript();"

	templateVars := variables.Variable{
		LazyEval:                  true,
		InsertionOrderedStringMap: *utils.NewEmptyInsertionOrderedStringMap(2),
	}
	templateVars.Set("endpoint", "{{Host}}:{{Port}}")
	templateVars.Set("auth", "seed")
	executorOptions.Variables = templateVars

	request := &javascript.Request{
		ID: "javascript-multiport-vars",
		Args: map[string]interface{}{
			"Port":         "8080,8443",
			"endpoint_arg": "{{endpoint}}|{{auth}}",
		},
		Code: `template["endpoint_arg"];`,
	}
	require.NoError(t, request.Compile(executorOptions))

	target := contextargs.NewWithInput(context.Background(), "example.com")
	ctx := executorOptions.GetTemplateCtx(target.MetaInput)
	stale := map[string]interface{}{
		"endpoint": "{{Host}}:{{Port}}",
		"auth":     "seed",
	}
	ctx.Merge(stale)
	ctx.MergeTemplateVariables(stale)

	var seen []string
	err := request.ExecuteWithResults(target, output.InternalEvent(ctx.GetAll()), nil, func(event *output.InternalWrappedEvent) {
		if event != nil {
			seen = append(seen, fmt.Sprint(event.InternalEvent["response"]))
		}
		// Simulate an internal extractor on port 1 updating auth in templateCtx.
		if len(seen) == 1 {
			ctx.Set("auth", "fresh")
		}
	})
	require.NoError(t, err)
	require.Equal(t, []string{"example.com:8080|seed", "example.com:8443|fresh"}, seen, "every port must evaluate template variables and preserve values extracted by earlier ports")
}
