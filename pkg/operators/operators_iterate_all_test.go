package operators

import (
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/operators/extractors"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// adUser mirrors the shape a javascript module hands back from Export: a
// slice of structs, one per directory entry.
type adUser struct {
	Name string `json:"name"`
	SAM  string `json:"sam"`
}

// extractFromPart mimics a protocol extract function: it reads the part as
// text and runs the extractor over it.
func extractFromPart(data map[string]interface{}, extractor *extractors.Extractor) map[string]struct{} {
	corpus, _ := data[extractor.Part].(string)
	switch extractor.GetType() {
	case extractors.JSONExtractor:
		return extractor.ExtractJSON(corpus)
	case extractors.RegexExtractor:
		return extractor.ExtractRegex(corpus)
	}
	return nil
}

func matchFromPart(data map[string]interface{}, matcher *matchers.Matcher) (bool, []string) {
	corpus, _ := data[matcher.Part].(string)
	return matcher.ResultWithMatchedSnippet(matcher.MatchWords(corpus, data))
}

// An iterate-all json extractor over a slice part extracts once per element
// and keeps each element's values in its own group, in element order, so the
// result events built from it report one finding per element. The list part
// itself is left untouched for whatever reads it next.
func TestExecuteIterateAllExtractorGroupsPerElement(t *testing.T) {
	ops := &Operators{
		Extractors: []*extractors.Extractor{
			{
				Name:       "ad-users",
				Type:       extractors.ExtractorTypeHolder{ExtractorType: extractors.JSONExtractor},
				Part:       "users",
				IterateAll: true,
				JSON:       []string{`"Name: " + .name`, `"SAM: " + .sam`},
			},
		},
	}
	require.NoError(t, ops.Compile())

	users := []adUser{{Name: "Alice", SAM: "alice"}, {Name: "Bob", SAM: "bob"}}
	data := map[string]interface{}{"users": users}
	result, ok := ops.Execute(data, matchFromPart, extractFromPart, false)
	require.True(t, ok)
	require.Equal(t, [][]string{
		{"Name: Alice", "SAM: alice"},
		{"Name: Bob", "SAM: bob"},
	}, result.IteratedExtracts)
	require.Equal(t, "ad-users", result.IteratedExtractorName)
	require.ElementsMatch(t,
		[]string{"Name: Alice", "SAM: alice", "Name: Bob", "SAM: bob"},
		result.OutputExtracts)
	require.Equal(t, users, data["users"], "the list part must be restored after iteration")
}

// An element that extracts nothing keeps an empty group so the groups stay
// aligned with the elements, and a value repeated across elements is kept
// in each group even though the flat output list de-duplicates it.
func TestExecuteIterateAllExtractorKeepsEmptyAndRepeatedGroups(t *testing.T) {
	ops := &Operators{
		Extractors: []*extractors.Extractor{
			{
				Type:       extractors.ExtractorTypeHolder{ExtractorType: extractors.RegexExtractor},
				Part:       "lines",
				IterateAll: true,
				Regex:      []string{`token=([a-z]+)`},
				RegexGroup: 1,
			},
		},
	}
	require.NoError(t, ops.Compile())

	data := map[string]interface{}{"lines": []string{"token=abc", "nothing here", "token=abc"}}
	result, ok := ops.Execute(data, matchFromPart, extractFromPart, false)
	require.True(t, ok)
	require.Equal(t, [][]string{{"abc"}, nil, {"abc"}}, result.IteratedExtracts)
	require.Equal(t, []string{"abc"}, result.OutputExtracts)
}

// Without iterate-all the same extractor runs once on the part as a whole,
// and a part that is not a list is extracted exactly as before even with
// iterate-all set.
func TestExecuteIterateAllFallsBackForScalarPart(t *testing.T) {
	ops := &Operators{
		Extractors: []*extractors.Extractor{
			{
				Type:       extractors.ExtractorTypeHolder{ExtractorType: extractors.JSONExtractor},
				Part:       "response",
				IterateAll: true,
				JSON:       []string{".name"},
			},
		},
	}
	require.NoError(t, ops.Compile())

	data := map[string]interface{}{"response": `{"name":"Alice"}`}
	result, ok := ops.Execute(data, matchFromPart, extractFromPart, false)
	require.True(t, ok)
	require.Empty(t, result.IteratedExtracts)
	require.Equal(t, []string{"Alice"}, result.OutputExtracts)
}

// An iterate-all word matcher over a slice of structs matches when any
// element matches, reading each element as JSON, and does not match when no
// element carries the word.
func TestExecuteIterateAllMatcherMatchesAnyElement(t *testing.T) {
	newOps := func(word string) *Operators {
		ops := &Operators{
			Matchers: []*matchers.Matcher{
				{
					Name:       "admins",
					Type:       matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
					Part:       "users",
					IterateAll: true,
					Words:      []string{word},
				},
			},
		}
		require.NoError(t, ops.Compile())
		return ops
	}
	users := []adUser{{Name: "Alice", SAM: "alice"}, {Name: "Bob", SAM: "bob"}}

	data := map[string]interface{}{"users": users}
	result, ok := newOps("bob").Execute(data, matchFromPart, extractFromPart, false)
	require.True(t, ok)
	require.True(t, result.Matched)
	require.Equal(t, users, data["users"], "the list part must be restored after iteration")

	data = map[string]interface{}{"users": users}
	result, ok = newOps("carol").Execute(data, matchFromPart, extractFromPart, false)
	require.False(t, ok)
	require.Nil(t, result)
}

// iterate-all combinations that cannot mean what the author wrote are
// compile errors instead of silent no-ops.
func TestCompileIterateAllValidation(t *testing.T) {
	extractorCases := map[string]*extractors.Extractor{
		"extractor without part": {
			Type: extractors.ExtractorTypeHolder{ExtractorType: extractors.JSONExtractor},
			JSON: []string{".name"}, IterateAll: true,
		},
		"internal extractor": {
			Type: extractors.ExtractorTypeHolder{ExtractorType: extractors.JSONExtractor},
			Part: "users", JSON: []string{".name"}, IterateAll: true, Internal: true,
		},
		"kval extractor": {
			Type: extractors.ExtractorTypeHolder{ExtractorType: extractors.KValExtractor},
			Part: "users", KVal: []string{"server"}, IterateAll: true,
		},
	}
	for name, extractor := range extractorCases {
		t.Run(name, func(t *testing.T) {
			require.ErrorContains(t, extractor.CompileExtractors(), "iterate-all")
		})
	}

	matcherCases := map[string]*matchers.Matcher{
		"matcher without part": {
			Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
			Words: []string{"bob"}, IterateAll: true,
		},
		"negative matcher": {
			Type: matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
			Part: "users", Words: []string{"bob"}, IterateAll: true, Negative: true,
		},
		"status matcher": {
			Type:   matchers.MatcherTypeHolder{MatcherType: matchers.StatusMatcher},
			Part:   "users",
			Status: []int{200}, IterateAll: true,
		},
	}
	for name, matcher := range matcherCases {
		t.Run(name, func(t *testing.T) {
			require.ErrorContains(t, matcher.CompileMatchers(), "iterate-all")
		})
	}
}

// A javascript template exports values as strings, so a list reaches the
// operators as a JSON array in the part. That form iterates the same way a
// native slice does, and a string that is not a JSON array stays a single
// corpus.
func TestExecuteIterateAllExtractorOverJSONArrayPart(t *testing.T) {
	ops := &Operators{
		Extractors: []*extractors.Extractor{
			{
				Name:       "ad-users",
				Type:       extractors.ExtractorTypeHolder{ExtractorType: extractors.JSONExtractor},
				Part:       "users",
				IterateAll: true,
				JSON:       []string{`"Name: " + .name`, `"SAM: " + .sam`},
			},
		},
	}
	require.NoError(t, ops.Compile())

	data := map[string]interface{}{
		"users": `[{"name":"Alice","sam":"alice"},{"name":"Bob","sam":"bob"}]`,
	}
	result, ok := ops.Execute(data, matchFromPart, extractFromPart, false)
	require.True(t, ok)
	require.Equal(t, [][]string{
		{"Name: Alice", "SAM: alice"},
		{"Name: Bob", "SAM: bob"},
	}, result.IteratedExtracts)
	require.Equal(t, `[{"name":"Alice","sam":"alice"},{"name":"Bob","sam":"bob"}]`, data["users"],
		"the part must be restored after iteration")
}

// The template syntax from the feature request parses and compiles as
// written: iterate-all on the extractor, with the list named by part.
func TestIterateAllTemplateSyntax(t *testing.T) {
	var ops Operators
	require.NoError(t, yaml.Unmarshal([]byte(`
extractors:
  - type: json
    part: users
    iterate-all: true
    json:
      - '"DistinguishedName: " + .DistinguishedName'
      - '"SAMAccountName: " + .SAMAccountName'
matchers:
  - type: word
    part: users
    iterate-all: true
    words:
      - alice
`), &ops))
	require.NoError(t, ops.Compile())
	require.True(t, ops.Extractors[0].IterateAll)
	require.True(t, ops.Matchers[0].IterateAll)
}
