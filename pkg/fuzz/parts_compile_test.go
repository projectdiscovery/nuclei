package fuzz

import (
	"context"
	"net/http"
	"testing"
	"unicode/utf8"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

// newPartsRule returns a replace rule over the given parts list.
func newPartsRule(parts ...string) *Rule {
	return &Rule{
		Parts: parts,
		Type:  "replace",
		Mode:  "single",
		Fuzz:  SliceOrMapSlice{Value: []string{"FUZZED"}},
	}
}

// TestCompileRejectsUnknownParts pins that a name in the parts list is
// checked the same way a name in part is. An unchecked name compiles, matches
// no component, and the rule then fuzzes nothing at all, which looks exactly
// like a target with no fuzz points.
func TestCompileRejectsUnknownParts(t *testing.T) {
	for _, part := range []string{"qry", "bdy", "Request", "pathh", "all"} {
		t.Run(part, func(t *testing.T) {
			err := newPartsRule(part).Compile(nil, nil)
			require.Error(t, err, "parts entry %q should be rejected", part)
			require.Contains(t, err.Error(), "invalid part value specified")
		})
	}
}

// TestCompileAcceptsEveryDocumentedPart keeps the documented part names
// working in the list form, including request, which means every part.
func TestCompileAcceptsEveryDocumentedPart(t *testing.T) {
	for _, part := range []string{"body", "query", "header", "path", "cookie", "request"} {
		t.Run(part, func(t *testing.T) {
			rule := newPartsRule(part)
			require.NoError(t, rule.Compile(nil, nil))
			if part == "request" {
				require.Equal(t, requestPartType, rule.partType, "request in parts must mean every part")
			}
		})
	}
}

// TestPartsRequestFuzzesEveryComponent is the behavioral half: request in the
// parts list must reach the query component of a request, exactly as
// part: request does.
func TestPartsRequestFuzzesEveryComponent(t *testing.T) {
	target := "http://127.0.0.1/echo?p=SEED"

	execute := func(t *testing.T, rule *Rule) []GeneratedRequest {
		t.Helper()
		req, err := retryablehttp.NewRequest(http.MethodGet, target, nil)
		require.NoError(t, err)

		var got []GeneratedRequest
		err = rule.Execute(&ExecuteRuleInput{
			Input:       contextargs.NewWithInput(context.Background(), target),
			BaseRequest: req,
			Callback: func(gr GeneratedRequest) bool {
				got = append(got, gr)
				return true
			},
		})
		require.NoError(t, err)
		return got
	}

	options := func() *protocols.ExecutorOptions {
		return &protocols.ExecutorOptions{Variables: newFuzzTestVariables(), Options: &types.Options{}}
	}

	singular := &Rule{Part: "request", Type: "replace", Mode: "single", Fuzz: SliceOrMapSlice{Value: []string{"FUZZED"}}}
	require.NoError(t, singular.Compile(nil, options()))
	require.NotEmpty(t, execute(t, singular), "part: request should fuzz the query")

	plural := newPartsRule("request")
	require.NoError(t, plural.Compile(nil, options()))
	require.NotEmpty(t, execute(t, plural), "parts: [request] should fuzz the query")

	// a named component in the list keeps working
	named := newPartsRule("query")
	require.NoError(t, named.Compile(nil, options()))
	generated := execute(t, named)
	require.NotEmpty(t, generated)
	require.Equal(t, "FUZZED", generated[0].Request.URL.Query().Get("p"))
}

// TestInfixKeepsRunesWhole pins that an infix payload lands on a rune
// boundary. The value is split at its middle, and a middle taken in bytes cuts
// a multi-byte rune in half, which sends invalid UTF-8 in the request and
// makes the fuzzed value unreadable in the output.
func TestInfixKeepsRunesWhole(t *testing.T) {
	rule := &Rule{Part: "query", Type: "infix"}
	require.NoError(t, rule.Compile(nil, nil))

	tests := []struct {
		value string
		want  string
	}{
		{value: "abcd", want: "abXcd"},
		{value: "abcde", want: "abXcde"},
		{value: "héllo", want: "héXllo"},
		{value: "日本語", want: "日X本語"},
		{value: "a", want: "aX"},
		{value: "é", want: "éX"},
		{value: "", want: "X"},
	}
	for _, test := range tests {
		t.Run(test.value, func(t *testing.T) {
			got := rule.executeRuleTypes(nil, test.value, "X", false, nil)
			require.True(t, utf8.ValidString(got), "fuzzed value must stay valid UTF-8")
			require.Equal(t, test.want, got)
		})
	}
}

// TestReplaceRegexErrorMatchesTheCheck pins the error text to the rule the
// check actually enforces: replace-regex belongs to the replace-regex type
// alone, so the message must not offer the replace type as valid.
func TestReplaceRegexErrorMatchesTheCheck(t *testing.T) {
	rule := &Rule{Part: "query", Type: "replace", ReplaceRegex: "a"}
	err := rule.Compile(nil, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "replace-regex")
	require.NotContains(t, err.Error(), "for replace and replace-regex")
}
