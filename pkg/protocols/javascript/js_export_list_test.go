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
// cannot be reported and the execution fails instead of guessing.
func TestExportAsListDifferentLengthsIsAnError(t *testing.T) {
	request := &javascript.Request{
		ID: "export-as-list-length-mismatch",
		Code: `
			ExportAsList("users", [{name: "a"}, {name: "b"}]);
			ExportAsList("roles", ["admin"]);
		`,
	}

	events, err := runJavascriptRequest(t, request)
	require.ErrorContains(t, err, "different lengths")
	require.Empty(t, events)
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
