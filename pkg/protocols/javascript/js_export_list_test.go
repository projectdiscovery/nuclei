package javascript_test

import (
	"context"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers" //nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	javascript "github.com/projectdiscovery/nuclei/v3/pkg/protocols/javascript"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

// runJavascriptRequest executes one javascript request against a single target
// and returns the events it emitted.
func runJavascriptRequest(t *testing.T, request *javascript.Request) ([]*output.InternalWrappedEvent, error) {
	t.Helper()
	return runJavascriptRequestWithOptions(t, request, nil)
}

// runJavascriptRequestWithOptions is runJavascriptRequest with the scan options
// changed by configure before the request runs.
func runJavascriptRequestWithOptions(t *testing.T, request *javascript.Request, configure func(*types.Options)) ([]*output.InternalWrappedEvent, error) {
	t.Helper()
	return runJavascriptRequestWithContext(t, request, context.Background(), nil, configure)
}

// runJavascriptRequestWithContext is runJavascriptRequestWithOptions with the
// scan context and a callback run on each emitted event.
func runJavascriptRequestWithContext(t *testing.T, request *javascript.Request, ctx context.Context, onEvent func(*output.InternalWrappedEvent), configure func(*types.Options)) ([]*output.InternalWrappedEvent, error) {
	t.Helper()
	return runJavascriptRequestWithData(t, request, ctx, nil, onEvent, configure)
}

// runJavascriptRequestWithData is runJavascriptRequestWithContext with the
// dynamic values passed to the request execution.
func runJavascriptRequestWithData(t *testing.T, request *javascript.Request, ctx context.Context, dynamicValues output.InternalEvent, onEvent func(*output.InternalWrappedEvent), configure func(*types.Options)) ([]*output.InternalWrappedEvent, error) {
	t.Helper()

	options := testutils.DefaultOptions.Copy()
	if configure != nil {
		configure(options)
	}
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executorOptions := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "javascript-export-list"})
	executorOptions.JsCompiler = templates.GetJsCompiler()
	executorOptions.Verified = true
	require.NoError(t, request.Compile(executorOptions))

	var events []*output.InternalWrappedEvent
	target := contextargs.NewWithInput(ctx, "https://example.com:443")
	err := request.ExecuteWithResults(target, dynamicValues, nil, func(event *output.InternalWrappedEvent) {
		if event != nil {
			events = append(events, event)
			if onEvent != nil {
				onEvent(event)
			}
		}
	})
	return events, err
}

// A list exported with ExportAsList becomes one event per element, each event
// carrying its own element, so a matcher can decide per element instead of once
// for the whole array.
func TestExportAsListEmitsOneEventPerElement(t *testing.T) {
	request := &javascript.Request{
		ID: "export-as-list",
		Code: `
			const users = [{name: "a"}, {name: "b"}, {name: "c"}];
			ExportAsList("users", users);
			Export("3 users");
		`,
		Matchers: []*matchers.Matcher{{
			Type: matchers.MatcherTypeHolder{MatcherType: matchers.DSLMatcher},
			DSL:  []string{`contains(users, "b")`},
		}},
	}

	events, err := runJavascriptRequest(t, request)
	require.NoError(t, err)
	require.Len(t, events, 3)

	var matched []string
	for _, event := range events {
		require.Contains(t, event.InternalEvent, "users")
		require.Contains(t, event.InternalEvent, "response")
		if event.OperatorsResult != nil && event.OperatorsResult.Matched {
			matched = append(matched, event.InternalEvent["users"].(string))
		}
	}
	require.Equal(t, []string{`{"name":"b"}`}, matched)
}

// An empty list has no element to report, so it emits no event.
func TestExportAsListEmptyEmitsNothing(t *testing.T) {
	request := &javascript.Request{
		ID: "export-as-list-empty",
		Code: `
			ExportAsList("users", []);
			Export("no users");
		`,
	}

	events, err := runJavascriptRequest(t, request)
	require.NoError(t, err)
	require.Empty(t, events)
}

// Elements of two lists are paired by index, so lists of different lengths
// cannot be reported. The execution fails as one event instead of emitting rows
// that pair unrelated elements, and the failure has to be visible with payloads
// too, where the caller drops a returned non-permanent error.
func TestExportAsListDifferentLengthsFailsAsOneEvent(t *testing.T) {
	t.Run("without payloads", func(t *testing.T) {
		request := &javascript.Request{
			ID: "export-as-list-length-mismatch",
			Code: `
				ExportAsList("users", [{name: "a"}, {name: "b"}]);
				ExportAsList("roles", ["admin"]);
				Export("ok");
			`,
			// the script succeeds, so only the failure event can keep a success
			// matcher from reporting the mismatch as a match
			Matchers: []*matchers.Matcher{{
				Type: matchers.MatcherTypeHolder{MatcherType: matchers.DSLMatcher},
				DSL:  []string{`success == true`},
			}},
		}

		events, err := runJavascriptRequest(t, request)
		require.NoError(t, err)
		require.Len(t, events, 1)
		require.Contains(t, events[0].InternalEvent["error"], "different lengths")
		// the whole list is reported once and no element row is emitted
		require.Equal(t, `[{"name":"a"},{"name":"b"}]`, events[0].InternalEvent["users"])
		// the script returned success, but a failure must not read as a match
		require.Equal(t, false, events[0].InternalEvent["success"])
		require.False(t, events[0].OperatorsResult != nil && events[0].OperatorsResult.Matched, "a success matcher must not match the failure")
	})

	t.Run("with payloads", func(t *testing.T) {
		request := &javascript.Request{
			ID:       "export-as-list-length-mismatch-payloads",
			Payloads: map[string]interface{}{"target": []interface{}{"one"}},
			Code: `
				ExportAsList("users", [{name: "a"}, {name: "b"}]);
				ExportAsList("roles", ["admin"]);
				Export("ok");
			`,
			Matchers: []*matchers.Matcher{{
				Type: matchers.MatcherTypeHolder{MatcherType: matchers.DSLMatcher},
				DSL:  []string{`success == true`},
			}},
		}

		events, err := runJavascriptRequest(t, request)
		require.NoError(t, err)
		require.Len(t, events, 1)
		require.Contains(t, events[0].InternalEvent["error"], "different lengths")
		// the whole list is reported once and no element row is emitted
		require.Equal(t, `[{"name":"a"},{"name":"b"}]`, events[0].InternalEvent["users"])
		require.Equal(t, false, events[0].InternalEvent["success"])
		require.False(t, events[0].OperatorsResult != nil && events[0].OperatorsResult.Matched, "a success matcher must not match the failure")
	})
}

// A precondition that exports a list under success fails, and its failure
// event does not carry the encoded list as success.
func TestExportAsListSuccessKeyInPreconditionIsNotASuccess(t *testing.T) {
	request := &javascript.Request{
		ID:           "export-as-list-success-key-precondition",
		PreCondition: `ExportAsList("success", ["a"]); return true;`,
		Code:         `Export("ok");`,
	}

	events, err := runJavascriptRequest(t, request)
	require.NoError(t, err)
	require.Len(t, events, 1)
	require.Contains(t, events[0].InternalEvent["error"], "pre-condition not satisfied")
	require.Equal(t, false, events[0].InternalEvent["success"], "a precondition with a success list is not a success")
}

// A structured element is JSON, and the characters a query string carries have
// to survive it: an escaped "&" makes a word matcher and a json extractor miss
// the value they are looking for.
func TestExportAsListKeepsMarkupCharacters(t *testing.T) {
	request := &javascript.Request{
		ID: "export-as-list-markup",
		Code: `
			ExportAsList("urls", [{u: "/?a=1&b=2"}, {u: "/<x>"}]);
		`,
		Matchers: []*matchers.Matcher{{
			Type: matchers.MatcherTypeHolder{MatcherType: matchers.DSLMatcher},
			DSL:  []string{`contains(urls, "a=1&b=2")`},
		}},
	}

	events, err := runJavascriptRequest(t, request)
	require.NoError(t, err)
	require.Len(t, events, 2)
	require.Equal(t, `{"u":"/?a=1&b=2"}`, events[0].InternalEvent["urls"])
	require.Equal(t, `{"u":"/<x>"}`, events[1].InternalEvent["urls"])
	require.NotNil(t, events[0].OperatorsResult)
	require.True(t, events[0].OperatorsResult.Matched, "the matcher has to read the value as written")
}

// An exported list named after a key the event path owns would replace the
// value the result is built from, and template-info is read with a type
// assertion, so the template fails as one event instead of panicking.
func TestExportAsListRejectsReservedKeys(t *testing.T) {
	request := &javascript.Request{
		ID: "export-as-list-reserved-key",
		Code: `
			ExportAsList("template-info", ["x"]);
			Export("ok");
		`,
	}

	events, err := runJavascriptRequest(t, request)
	require.NoError(t, err)
	require.Len(t, events, 1)
	require.Contains(t, events[0].InternalEvent["error"], "cannot use the reserved key")
	require.Contains(t, events[0].InternalEvent["error"], "template-info")
	require.IsType(t, model.Info{}, events[0].InternalEvent["template-info"])
}

// A list exported under the response key is a reserved-key failure, not a
// success: the compiler keeps the registration and this path refuses it before
// any row is emitted.
func TestExportAsListRejectsTheResponseKey(t *testing.T) {
	request := &javascript.Request{
		ID: "export-as-list-response-key",
		Code: `
			ExportAsList("response", ["a", "b"]);
			Export("ok");
		`,
	}

	events, err := runJavascriptRequest(t, request)
	require.NoError(t, err)
	require.Len(t, events, 1)
	require.Contains(t, events[0].InternalEvent["error"], "cannot use the reserved key")
	require.Equal(t, false, events[0].InternalEvent["success"], "a rejected export is not a success")
}

// A list exported under the success key is rejected too: the compiler keeps
// the registration and the event path refuses it before emitting a row.
func TestExportAsListRejectsTheSuccessKey(t *testing.T) {
	request := &javascript.Request{
		ID: "export-as-list-success-key",
		Code: `
			ExportAsList("success", ["a"]);
			return true;
		`,
	}

	events, err := runJavascriptRequest(t, request)
	require.NoError(t, err)
	require.Len(t, events, 1)
	require.Contains(t, events[0].InternalEvent["error"], "cannot use the reserved key")
	require.Contains(t, events[0].InternalEvent["error"], "success")
	require.Equal(t, false, events[0].InternalEvent["success"], "a rejected export is not a success")
}

// In a flow, a multi-value extract reaches the script as the whole list in the
// template context while the request payload carries its first value. Each row
// of an exported list must merge the same payload values as the single event,
// so an unrelated field is not the raw list in a row and a scalar in a single
// event.
//
//nolint:paralleltest // fixtures keep zero-value defaults; the test options are global
func TestExportAsListRowsCarrySingleEventPayloadValues(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executorOptions := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID: "javascript-export-list-flow",
	})
	executorOptions.JsCompiler = templates.GetJsCompiler()
	executorOptions.Verified = true
	executorOptions.Flow = "javascript();"

	target := contextargs.NewWithInput(context.Background(), "https://example.com:443")
	executorOptions.GetTemplateCtx(target.MetaInput).Set("token", []string{"alpha", "beta"})

	single := &javascript.Request{
		ID:   "export-single-event-flow",
		Code: `ExportAs("users", ["a"]); Export("ok");`,
	}
	require.NoError(t, single.Compile(executorOptions))

	var singleToken interface{}
	err := single.ExecuteWithResults(target, map[string]interface{}{"token": "alpha"}, nil, func(event *output.InternalWrappedEvent) {
		singleToken = event.InternalEvent["token"]
	})
	require.NoError(t, err)
	require.Equal(t, "alpha", singleToken)

	request := &javascript.Request{
		ID:   "export-as-list-flow",
		Code: `ExportAsList("users", ["a", "b"]); Export("ok");`,
	}
	require.NoError(t, request.Compile(executorOptions))

	var rows []*output.InternalWrappedEvent
	err = request.ExecuteWithResults(target, map[string]interface{}{"token": "alpha"}, nil, func(event *output.InternalWrappedEvent) {
		rows = append(rows, event)
	})
	require.NoError(t, err)
	require.Len(t, rows, 2)
	for i, event := range rows {
		require.Equal(t, []string{"a", "b"}[i], event.InternalEvent["users"])
		require.Equal(t, singleToken, event.InternalEvent["token"], "a row carries the same unrelated payload value as a single event")
	}
}

// The payload keeps the precedence it has on the single-event path for a key
// that is not an exported list, while the element still wins for its own key.
func TestExportAsListKeepsPayloadPrecedenceForOtherKeys(t *testing.T) {
	request := &javascript.Request{
		ID:       "export-as-list-payload-precedence",
		Payloads: map[string]interface{}{"note": []interface{}{"from-payload"}},
		Code: `
			ExportAsList("users", ["a", "b"]);
			ExportAs("note", "from-script");
		`,
	}

	events, err := runJavascriptRequest(t, request)
	require.NoError(t, err)
	require.Len(t, events, 2)
	for i, event := range events {
		require.Equal(t, "from-payload", event.InternalEvent["note"])
		require.Equal(t, []string{"a", "b"}[i], event.InternalEvent["users"])
	}
}

// A null element is not an empty string: a matcher or a json extractor has to
// be able to tell them apart.
func TestExportAsListKeepsNullElements(t *testing.T) {
	request := &javascript.Request{
		ID: "export-as-list-null-element",
		Code: `
			ExportAsList("value", [null, ""]);
		`,
	}

	events, err := runJavascriptRequest(t, request)
	require.NoError(t, err)
	require.Len(t, events, 2)
	require.Equal(t, "null", events[0].InternalEvent["value"])
	require.Equal(t, "", events[1].InternalEvent["value"])
}

// A payload value with the same name as an exported list must not replace the
// element: every event reports its own element, and the payload is still
// available to the event as payload values.
func TestExportAsListElementWinsOverAPayloadOfTheSameName(t *testing.T) {
	request := &javascript.Request{
		ID:       "export-as-list-payload-name-clash",
		Payloads: map[string]interface{}{"users": []interface{}{"original"}},
		Code: `
			ExportAsList("users", ["a", "b"]);
		`,
	}

	events, err := runJavascriptRequest(t, request)
	require.NoError(t, err)
	require.Len(t, events, 2)
	require.Equal(t, "a", events[0].InternalEvent["users"])
	require.Equal(t, "b", events[1].InternalEvent["users"])
}

// Export and ExportAs keep their single event and flattened value: a template
// that does not ask for one event per element must not change.
func TestExportStillEmitsASingleEvent(t *testing.T) {
	request := &javascript.Request{
		ID: "export-single-event",
		Code: `
			ExportAs("users", [{name: "a"}, {name: "b"}]);
			Export("2 users");
		`,
	}

	events, err := runJavascriptRequest(t, request)
	require.NoError(t, err)
	require.Len(t, events, 1)
	require.Contains(t, events[0].InternalEvent, "users")
	require.IsType(t, "", events[0].InternalEvent["users"])
}

// A hole in the exported array is a null element, not a panic: three elements
// still make three events, and the hole carries null.
func TestExportAsListHoleIsANullElement(t *testing.T) {
	request := &javascript.Request{
		ID: "export-as-list-hole",
		Code: `
			const users = [{name: "a"}, , {name: "c"}];
			ExportAsList("users", users);
			Export("3 users");
		`,
	}

	events, err := runJavascriptRequest(t, request)
	require.NoError(t, err)
	require.Len(t, events, 3)

	var elements []string
	for _, event := range events {
		elements = append(elements, event.InternalEvent["users"].(string))
	}
	require.Equal(t, []string{`{"name":"a"}`, "null", `{"name":"c"}`}, elements)
}

// A list the encoder refuses must not reach the event: a matcher on that key
// formats its value, and a cycle never ends. The export is refused where it is
// made, so the value cannot reach the event at all.
func TestExportAsListEncodeErrorLeavesTheValueOut(t *testing.T) {
	request := &javascript.Request{
		ID: "export-as-list-cycle",
		Code: `
			const item = {name: "a"};
			item.self = item;
			ExportAsList("items", [item]);
			Export("ok");
		`,
		Matchers: []*matchers.Matcher{{
			Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
			Words: []string{"a"},
			Part:  "items",
		}},
	}

	events, err := runJavascriptRequest(t, request)
	require.ErrorContains(t, err, "cannot export an element the event encoder cannot write")
	require.Len(t, events, 1, "the refused export still produces the event that carries the failure")
	// the value the encoder refused is not in the event, so the matcher above
	// has nothing to format
	require.NotContains(t, events[0].InternalEvent, "items")
	require.Equal(t, false, events[0].InternalEvent["success"])
}

// With stop-at-first-match, the first element that matches is the last event:
// the rows after it are not emitted.
func TestExportAsListStopsAtFirstMatch(t *testing.T) {
	request := &javascript.Request{
		ID:               "export-as-list-stop",
		StopAtFirstMatch: true,
		Code:             `ExportAsList("users", ["b1", "a1", "a2", "a3"]); Export("x");`,
		Matchers: []*matchers.Matcher{{
			Type: matchers.MatcherTypeHolder{MatcherType: matchers.DSLMatcher},
			DSL:  []string{`contains(users, "a")`},
		}},
	}

	events, err := runJavascriptRequest(t, request)
	require.NoError(t, err)
	require.Len(t, events, 2)
	require.False(t, events[0].OperatorsResult != nil && events[0].OperatorsResult.Matched)
	require.True(t, events[1].OperatorsResult.Matched)
	require.Equal(t, "a1", events[1].InternalEvent["users"])
}

// A cancelled scan stops emitting the remaining rows of an exported list.
func TestExportAsListHonorsCancelledScan(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	request := &javascript.Request{
		ID:   "export-as-list-cancelled",
		Code: `ExportAsList("users", ["a", "b", "c"]); Export("ok");`,
	}

	events, err := runJavascriptRequestWithContext(t, request, ctx, func(*output.InternalWrappedEvent) {
		cancel()
	}, nil)
	require.ErrorIs(t, err, context.Canceled)
	require.Len(t, events, 1)
}

// childEnv names the test a child process runs for runInChild.
const childEnv = "NUCLEI_EXPORT_LIST_CHILD"

// runInChild runs the calling test again in a child process, with childEnv set
// to its name, and fails unless the child passes. A stack overflow cannot be
// recovered, so a test that would die of one runs where it cannot take the
// whole test binary with it. It reports whether this is the child.
func runInChild(t *testing.T) bool {
	t.Helper()
	if os.Getenv(childEnv) == t.Name() {
		return true
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^"+t.Name()+"$", "-test.count=1")
	cmd.Env = append(os.Environ(), childEnv+"="+t.Name())
	out, err := cmd.CombinedOutput()
	if len(out) > 4096 {
		out = out[:4096]
	}
	require.NoError(t, err, "child process failed:\n%s", out)
	return false
}

// cyclicList is a script that exports, under key, a list whose element refers
// to itself.
func cyclicList(key string) string {
	return `
		const ` + key + `Item = {name: "a"};
		` + key + `Item.self = ` + key + `Item;
		ExportAsList("` + key + `", [` + key + `Item]);
	`
}

// debugAndStore turns on the response dump of -debug and -store-resp.
func debugAndStore(options *types.Options) {
	options.Debug = true
	options.StoreResponse = true
}

// The response dump under -debug and -store-resp formats every value the script
// exported, so a list the encoder refuses must not reach it either: a cycle
// never ends and the stack overflow kills the scan.
func TestExportAsListEncodeErrorLeavesTheResponseDump(t *testing.T) {
	if !runInChild(t) {
		return
	}
	request := &javascript.Request{
		ID:   "export-as-list-cycle-dump",
		Code: cyclicList("items") + `Export("ok");`,
	}
	events, err := runJavascriptRequestWithOptions(t, request, debugAndStore)
	require.ErrorContains(t, err, "cannot export an element the event encoder cannot write")
	require.Len(t, events, 1)
	require.NotContains(t, events[0].InternalEvent, "items", "the dump must not carry the list the encoder refused")
}

// A precondition that fails emits an event with what the precondition script
// exported, so a list it exported must not reach that event as the raw list.
func TestExportAsListInAPreconditionLeavesItsEvent(t *testing.T) {
	if !runInChild(t) {
		return
	}
	request := &javascript.Request{
		ID:           "export-as-list-cycle-precondition",
		PreCondition: cyclicList("items") + `false;`,
		Code:         `Export("ok");`,
		Matchers: []*matchers.Matcher{{
			Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
			Words: []string{"a"},
			Part:  "items",
		}},
	}
	events, err := runJavascriptRequestWithOptions(t, request, debugAndStore)
	require.ErrorContains(t, err, "cannot export an element the event encoder cannot write")
	require.Len(t, events, 1)
	require.NotContains(t, events[0].InternalEvent, "items")
}

// The init script's error and response are formatted when the template
// compiles, so a list it exported under either key must not reach them as the
// raw list. The export is refused while the init script runs, which is at
// compile time, so the refusal is the error the compile returns.
func TestExportAsListInInitLeavesItsResult(t *testing.T) {
	if !runInChild(t) {
		return
	}
	request := &javascript.Request{
		ID:   "export-as-list-cycle-init",
		Init: cyclicList("error") + cyclicList("response"),
		Code: `Export("ok");`,
	}

	options := testutils.DefaultOptions.Copy()
	debugAndStore(options)
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executorOptions := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "javascript-export-list"})
	executorOptions.JsCompiler = templates.GetJsCompiler()
	executorOptions.Verified = true

	err := request.Compile(executorOptions)
	require.ErrorContains(t, err, "cannot export an element the event encoder cannot write")
}

// The synthetic failure fields win over a payload key of the same name, so the
// cause and cleared success still reach the event.
func TestExportAsListFailureFieldsWinOverPayload(t *testing.T) {
	for _, payloadKey := range []string{"error", "success"} {
		t.Run(payloadKey, func(t *testing.T) {
			request := &javascript.Request{
				ID:       "export-as-list-failure-fields-payload",
				Payloads: map[string]interface{}{payloadKey: []interface{}{"from-payload"}},
				Code: `
					ExportAsList("users", ["a"]);
					ExportAsList("roles", ["x", "y"]);
					Export("ok");
				`,
				Matchers: []*matchers.Matcher{{
					Type: matchers.MatcherTypeHolder{MatcherType: matchers.DSLMatcher},
					DSL:  []string{`success == true`},
				}},
			}

			events, err := runJavascriptRequest(t, request)
			require.NoError(t, err)
			require.Len(t, events, 1)
			require.Contains(t, events[0].InternalEvent["error"], "different lengths")
			require.Equal(t, false, events[0].InternalEvent["success"])
			require.False(t, events[0].OperatorsResult != nil && events[0].OperatorsResult.Matched)
		})
	}
}
