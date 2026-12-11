package javascript_test

import (
	"context"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers" //nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	javascript "github.com/projectdiscovery/nuclei/v3/pkg/protocols/javascript"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/stretchr/testify/require"
)

// runJavascriptRequest executes one javascript request against a single target
// and returns the events it emitted.
func runJavascriptRequest(t *testing.T, request *javascript.Request) ([]*output.InternalWrappedEvent, error) {
	t.Helper()

	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executorOptions := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "javascript-export-list"})
	executorOptions.JsCompiler = templates.GetJsCompiler()
	executorOptions.Verified = true
	require.NoError(t, request.Compile(executorOptions))

	var events []*output.InternalWrappedEvent
	target := contextargs.NewWithInput(context.Background(), "https://example.com:443")
	err := request.ExecuteWithResults(target, nil, nil, func(event *output.InternalWrappedEvent) {
		if event != nil {
			events = append(events, event)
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
			`,
		}

		events, err := runJavascriptRequest(t, request)
		require.NoError(t, err)
		require.Len(t, events, 1)
		require.Contains(t, events[0].InternalEvent["error"], "different lengths")
		// the whole list is reported once and no element row is emitted
		require.Equal(t, `[{"name":"a"},{"name":"b"}]`, events[0].InternalEvent["users"])
	})

	t.Run("with payloads", func(t *testing.T) {
		request := &javascript.Request{
			ID:       "export-as-list-length-mismatch-payloads",
			Payloads: map[string]interface{}{"target": []interface{}{"one"}},
			Code: `
				ExportAsList("users", [{name: "a"}, {name: "b"}]);
				ExportAsList("roles", ["admin"]);
			`,
		}

		events, err := runJavascriptRequest(t, request)
		require.NoError(t, err)
		require.Len(t, events, 1)
		require.Contains(t, events[0].InternalEvent["error"], "different lengths")
		// the whole list is reported once and no element row is emitted
		require.Equal(t, `[{"name":"a"},{"name":"b"}]`, events[0].InternalEvent["users"])
	})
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
