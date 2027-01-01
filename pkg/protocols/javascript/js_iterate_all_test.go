package javascript_test

import (
	"context"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/extractors"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	javascript "github.com/projectdiscovery/nuclei/v3/pkg/protocols/javascript"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/stretchr/testify/require"
)

// A javascript template that exports a list of directory entries and reads it
// with an iterate-all json extractor reports one result event per entry,
// instead of every entry's fields landing in a single event. This is the
// ldap GetADUsers shape from the feature request, with the list exported as
// JSON because ExportAs values reach the operators as strings.
//
//nolint:paralleltest // fixtures keep zero-value defaults; the test options are global
func TestJavaScriptIterateAllExtractorOneEventPerElement(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executorOptions := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID: "javascript-iterate-all-users",
	})
	executorOptions.JsCompiler = templates.GetJsCompiler()
	executorOptions.Verified = true

	request := &javascript.Request{
		ID: "javascript-iterate-all-users",
		Code: `
			const users = [
				{ DistinguishedName: "CN=Alice,DC=example,DC=com", SAMAccountName: "alice" },
				{ DistinguishedName: "CN=Bob,DC=example,DC=com", SAMAccountName: "bob" },
			];
			ExportAs("users", to_json(users));
			true;`,
		Operators: operators.Operators{
			Extractors: []*extractors.Extractor{
				{
					Name:       "ad-users",
					Type:       extractors.ExtractorTypeHolder{ExtractorType: extractors.JSONExtractor},
					Part:       "users",
					IterateAll: true,
					JSON: []string{
						`"DistinguishedName: " + .DistinguishedName`,
						`"SAMAccountName: " + .SAMAccountName`,
					},
				},
			},
		},
	}
	require.NoError(t, request.Compile(executorOptions))

	target := contextargs.NewWithInput(context.Background(), "https://example.com:443")
	var events []*output.ResultEvent
	err := request.ExecuteWithResults(target, nil, nil, func(event *output.InternalWrappedEvent) {
		events = append(events, request.MakeResultEvent(event)...)
	})
	require.NoError(t, err)
	require.Len(t, events, 2)
	require.Equal(t,
		[]string{"DistinguishedName: CN=Alice,DC=example,DC=com", "SAMAccountName: alice"},
		events[0].ExtractedResults)
	require.Equal(t,
		[]string{"DistinguishedName: CN=Bob,DC=example,DC=com", "SAMAccountName: bob"},
		events[1].ExtractedResults)
}

// An iterate-all operator without an explicit part is a compile error in a
// javascript template too: the default response part must not be filled in
// before validation, or the omission would silently iterate the response.
//
//nolint:paralleltest // fixtures keep zero-value defaults; the test options are global
func TestJavaScriptIterateAllWithoutPartFailsCompile(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executorOptions := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID: "javascript-iterate-all-no-part",
	})
	executorOptions.JsCompiler = templates.GetJsCompiler()
	executorOptions.Verified = true

	extractorRequest := &javascript.Request{
		ID:   "javascript-iterate-all-no-part",
		Code: `ExportAs("users", "[]"); true;`,
		Operators: operators.Operators{
			Extractors: []*extractors.Extractor{
				{
					Name:       "ad-users",
					Type:       extractors.ExtractorTypeHolder{ExtractorType: extractors.JSONExtractor},
					IterateAll: true,
					JSON:       []string{".name"},
				},
			},
		},
	}
	require.ErrorContains(t, extractorRequest.Compile(executorOptions), "iterate-all")

	matcherRequest := &javascript.Request{
		ID:   "javascript-iterate-all-no-part",
		Code: `ExportAs("users", "[]"); true;`,
		Operators: operators.Operators{
			Matchers: []*matchers.Matcher{
				{
					Name:       "admins",
					Type:       matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
					IterateAll: true,
					Words:      []string{"alice"},
				},
			},
		},
	}
	require.ErrorContains(t, matcherRequest.Compile(executorOptions), "iterate-all")
}
