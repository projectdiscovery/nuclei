package operators

import (
	"encoding/json"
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

// extractFromAliasedPart mimics a protocol whose event stores the response
// under a different key than the part name: network and headless resolve
// body to data, file and dns resolve it to raw.
func extractFromAliasedPart(data map[string]interface{}, extractor *extractors.Extractor) map[string]struct{} {
	part := extractor.Part
	switch part {
	case "body", "all", "":
		if _, ok := data["data"]; ok {
			part = "data"
		} else {
			part = "raw"
		}
	}
	corpus, _ := data[part].(string)
	switch extractor.GetType() {
	case extractors.JSONExtractor:
		return extractor.ExtractJSON(corpus)
	case extractors.RegexExtractor:
		return extractor.ExtractRegex(corpus)
	}
	return nil
}

func matchFromAliasedPart(data map[string]interface{}, matcher *matchers.Matcher) (bool, []string) {
	part := matcher.Part
	if part == "body" || part == "all" || part == "" {
		if _, ok := data["data"]; ok {
			part = "data"
		} else {
			part = "raw"
		}
	}
	corpus, _ := data[part].(string)
	return matcher.ResultWithMatchedSnippet(matcher.MatchWords(corpus, data))
}

// A network or headless event holds the response under data while the
// template names part: body. The iterate-all lookup resolves the alias,
// substitutes each element where the protocol reads it, and leaves the
// event exactly as it found it.
func TestExecuteIterateAllResolvesPartAliases(t *testing.T) {
	ops := &Operators{
		Extractors: []*extractors.Extractor{
			{
				Name:       "names",
				Type:       extractors.ExtractorTypeHolder{ExtractorType: extractors.JSONExtractor},
				Part:       "body",
				IterateAll: true,
				JSON:       []string{".name"},
			},
		},
		Matchers: []*matchers.Matcher{
			{
				Name:       "has-bob",
				Type:       matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
				Part:       "body",
				IterateAll: true,
				Words:      []string{"Bob"},
			},
		},
	}
	require.NoError(t, ops.Compile())

	data := map[string]interface{}{
		"data": `[{"name":"Alice"},{"name":"Bob"}]`,
	}
	result, ok := ops.Execute(data, matchFromAliasedPart, extractFromAliasedPart, false)
	require.True(t, ok)
	require.True(t, result.Matched)
	require.Equal(t, [][]string{{"Alice"}, {"Bob"}}, result.IteratedExtracts)
	require.Equal(t, `[{"name":"Alice"},{"name":"Bob"}]`, data["data"],
		"the aliased part must be restored after iteration")
	_, bodyPresent := data["body"]
	require.False(t, bodyPresent, "the absent part name must not be left on the event")

	// File and dns events store the same payload under raw.
	data = map[string]interface{}{
		"raw": `[{"name":"Alice"},{"name":"Bob"}]`,
	}
	result, ok = ops.Execute(data, matchFromAliasedPart, extractFromAliasedPart, false)
	require.True(t, ok)
	require.Equal(t, [][]string{{"Alice"}, {"Bob"}}, result.IteratedExtracts)
	require.Equal(t, `[{"name":"Alice"},{"name":"Bob"}]`, data["raw"])
}

// A string part is only a list when the whole string is the one JSON
// array: a trailing extra delimiter or trailing content keeps it a single
// corpus, while trailing whitespace still iterates.
func TestExecuteIterateAllJSONArrayPartMustBeWholeDocument(t *testing.T) {
	newOps := func() *Operators {
		ops := &Operators{
			Extractors: []*extractors.Extractor{
				{
					Name:       "names",
					Type:       extractors.ExtractorTypeHolder{ExtractorType: extractors.JSONExtractor},
					Part:       "users",
					IterateAll: true,
					JSON:       []string{".name"},
				},
			},
		}
		require.NoError(t, ops.Compile())
		return ops
	}

	for _, corpus := range []string{
		`[{"name":"Alice"}]]`,
		`[{"name":"Alice"}] garbage`,
		`[{"name":"Alice"}] [{"name":"Bob"}]`,
	} {
		data := map[string]interface{}{"users": corpus}
		result, ok := newOps().Execute(data, matchFromPart, extractFromPart, false)
		require.False(t, ok, "corpus %q must not iterate", corpus)
		require.Nil(t, result)
	}

	data := map[string]interface{}{"users": "[{\"name\":\"Alice\"}]  \n"}
	result, ok := newOps().Execute(data, matchFromPart, extractFromPart, false)
	require.True(t, ok)
	require.Equal(t, [][]string{{"Alice"}}, result.IteratedExtracts)
}

// A list of plain strings reaches a json extractor as JSON strings, so
// each element extracts; a string element that already holds a JSON
// document is passed through as that document.
func TestExecuteIterateAllJSONExtractorOverStringElements(t *testing.T) {
	ops := &Operators{
		Extractors: []*extractors.Extractor{
			{
				Name:       "names",
				Type:       extractors.ExtractorTypeHolder{ExtractorType: extractors.JSONExtractor},
				Part:       "names",
				IterateAll: true,
				JSON:       []string{"."},
			},
		},
	}
	require.NoError(t, ops.Compile())

	data := map[string]interface{}{"names": []string{"Alice", "Bob"}}
	result, ok := ops.Execute(data, matchFromPart, extractFromPart, false)
	require.True(t, ok)
	require.Equal(t, [][]string{{"Alice"}, {"Bob"}}, result.IteratedExtracts)

	ops = &Operators{
		Extractors: []*extractors.Extractor{
			{
				Name:       "names",
				Type:       extractors.ExtractorTypeHolder{ExtractorType: extractors.JSONExtractor},
				Part:       "names",
				IterateAll: true,
				JSON:       []string{".name"},
			},
		},
	}
	require.NoError(t, ops.Compile())

	data = map[string]interface{}{"names": []string{`{"name":"Alice"}`, `{"name":"Bob"}`}}
	result, ok = ops.Execute(data, matchFromPart, extractFromPart, false)
	require.True(t, ok)
	require.Equal(t, [][]string{{"Alice"}, {"Bob"}}, result.IteratedExtracts)
}

// A regex extractor over structured elements reads each element as JSON,
// the same rendering word matchers already got, instead of Go's map form.
func TestExecuteIterateAllRegexExtractorOverMapElements(t *testing.T) {
	ops := &Operators{
		Extractors: []*extractors.Extractor{
			{
				Name:       "names",
				Type:       extractors.ExtractorTypeHolder{ExtractorType: extractors.RegexExtractor},
				Part:       "users",
				IterateAll: true,
				Regex:      []string{`"name":"([A-Za-z]+)"`},
				RegexGroup: 1,
			},
		},
	}
	require.NoError(t, ops.Compile())

	data := map[string]interface{}{"users": []map[string]interface{}{
		{"name": "Alice"},
		{"name": "Bob"},
	}}
	result, ok := ops.Execute(data, matchFromPart, extractFromPart, false)
	require.True(t, ok)
	require.Equal(t, [][]string{{"Alice"}, {"Bob"}}, result.IteratedExtracts)
}

// Element rendering per operator kind: text operators keep plain strings
// and JSON-render structured elements, a json extractor encodes plain
// strings and keeps JSON documents, and a DSL operator keeps the element.
func TestElementCorpusKinds(t *testing.T) {
	element := map[string]interface{}{"name": "Alice"}
	require.Equal(t, `{"name":"Alice"}`, elementCorpus(element, corpusText))
	require.Equal(t, `{"name":"Alice"}`, elementCorpus(element, corpusJSON))
	require.Equal(t, element, elementCorpus(element, corpusRaw))

	require.Equal(t, "Alice", elementCorpus("Alice", corpusText))
	require.Equal(t, `"Alice"`, elementCorpus("Alice", corpusJSON))
	require.Equal(t, `{"name":"Alice"}`, elementCorpus(`{"name":"Alice"}`, corpusJSON))
	require.Equal(t, []byte("Alice"), elementCorpus([]byte("Alice"), corpusText))
	require.Equal(t, `"Alice"`, elementCorpus([]byte("Alice"), corpusJSON))
	require.Equal(t, "null", elementCorpus(nil, corpusJSON))
}

// Iterate-all extractors over different parts cannot be grouped by element
// index, so the combination is a compile error; the same part twice is
// fine.
func TestCompileIterateAllExtractorsMustSharePart(t *testing.T) {
	jsonExtractor := func(part, query string) *extractors.Extractor {
		return &extractors.Extractor{
			Type:       extractors.ExtractorTypeHolder{ExtractorType: extractors.JSONExtractor},
			Part:       part,
			IterateAll: true,
			JSON:       []string{query},
		}
	}

	ops := &Operators{Extractors: []*extractors.Extractor{
		jsonExtractor("users", ".name"),
		jsonExtractor("groups", ".name"),
	}}
	require.ErrorContains(t, ops.Compile(), "iterate-all extractors must all read the same part")

	ops = &Operators{Extractors: []*extractors.Extractor{
		jsonExtractor("users", ".name"),
		jsonExtractor("users", ".sam"),
	}}
	require.NoError(t, ops.Compile())
}

// A value from a non-iterated extractor is tracked as shared by origin,
// even when it equals a value an iterated group produced, so event
// building can carry it into every per-element event.
func TestExecuteSharedExtractsTrackedByOrigin(t *testing.T) {
	ops := &Operators{
		Extractors: []*extractors.Extractor{
			{
				Name:       "names",
				Type:       extractors.ExtractorTypeHolder{ExtractorType: extractors.JSONExtractor},
				Part:       "users",
				IterateAll: true,
				JSON:       []string{".name"},
			},
			{
				Name:       "domain",
				Type:       extractors.ExtractorTypeHolder{ExtractorType: extractors.RegexExtractor},
				Part:       "banner",
				Regex:      []string{`domain=([A-Za-z]+)`},
				RegexGroup: 1,
			},
		},
	}
	require.NoError(t, ops.Compile())

	// The shared extract "Alice" equals the first group's value.
	data := map[string]interface{}{
		"users":  []adUser{{Name: "Alice", SAM: "alice"}, {Name: "Bob", SAM: "bob"}},
		"banner": "domain=Alice",
	}
	result, ok := ops.Execute(data, matchFromPart, extractFromPart, false)
	require.True(t, ok)
	require.Equal(t, [][]string{{"Alice"}, {"Bob"}}, result.IteratedExtracts)
	require.Equal(t, []string{"Alice"}, result.SharedExtracts)
}

// Merging results derives each side's shared values from that side alone,
// before the output lists combine: the incoming result's group values must
// not become shared values of the merged result.
func TestMergeSharedExtractsDerivedBeforeMergingOutputs(t *testing.T) {
	first := &Result{
		OutputExtracts:   []string{"Alice", "Bob"},
		IteratedExtracts: [][]string{{"Alice"}, {"Bob"}},
		Matches:          map[string][]string{},
		Extracts:         map[string][]string{},
		DynamicValues:    map[string][]string{},
		PayloadValues:    map[string]interface{}{},
	}
	second := &Result{
		OutputExtracts:   []string{"Carol", "Dave", "example"},
		IteratedExtracts: [][]string{{"Carol"}, {"Dave"}},
		SharedExtracts:   []string{"example"},
		Matches:          map[string][]string{},
		Extracts:         map[string][]string{},
		DynamicValues:    map[string][]string{},
		PayloadValues:    map[string]interface{}{},
	}
	first.Merge(second)
	require.Equal(t, []string{"example"}, first.SharedExtracts)
	require.Equal(t, [][]string{{"Alice"}, {"Bob"}, {"Carol"}, {"Dave"}}, first.IteratedExtracts)
}

// A named extractor writes its values back under its name. When that name
// is also the part a later iterate-all extractor reads, the later extractor
// still iterates the original source list, while the named values remain in
// data for whoever reads them next.
func TestExecuteIterateAllExtractorNamedAfterItsPart(t *testing.T) {
	ops := &Operators{
		Extractors: []*extractors.Extractor{
			{
				Name:       "users",
				Type:       extractors.ExtractorTypeHolder{ExtractorType: extractors.JSONExtractor},
				Part:       "users",
				IterateAll: true,
				JSON:       []string{".name"},
			},
			{
				Name:       "sams",
				Type:       extractors.ExtractorTypeHolder{ExtractorType: extractors.JSONExtractor},
				Part:       "users",
				IterateAll: true,
				JSON:       []string{".sam"},
			},
		},
	}
	require.NoError(t, ops.Compile())

	data := map[string]interface{}{
		"users": `[{"name":"Alice","sam":"alice"},{"name":"Bob","sam":"bob"}]`,
	}
	result, ok := ops.Execute(data, matchFromPart, extractFromPart, false)
	require.True(t, ok)
	require.Equal(t, [][]string{{"Alice", "alice"}, {"Bob", "bob"}}, result.IteratedExtracts)
	require.Equal(t, []string{"Alice", "Bob"}, data["users"],
		"the named extraction stays in data for later consumers")
}

// Numbers decoded from a JSON array part reach a DSL operator as plain
// numbers, so numeric comparisons work per element, including numbers
// nested inside a structured element. JSON rendering keeps the original
// number.
func TestExecuteIterateAllDSLMatcherOverJSONNumbers(t *testing.T) {
	ops := &Operators{
		Matchers: []*matchers.Matcher{
			{
				Name:       "big",
				Type:       matchers.MatcherTypeHolder{MatcherType: matchers.DSLMatcher},
				Part:       "nums",
				IterateAll: true,
				DSL:        []string{"nums > 2"},
			},
		},
	}
	require.NoError(t, ops.Compile())

	matchDSL := func(data map[string]interface{}, matcher *matchers.Matcher) (bool, []string) {
		return matcher.MatchDSL(data), nil
	}
	data := map[string]interface{}{"nums": "[1,2,3]"}
	result, ok := ops.Execute(data, matchDSL, extractFromPart, false)
	require.True(t, ok)
	require.True(t, result.Matched)

	data = map[string]interface{}{"nums": "[1,2]"}
	result, ok = ops.Execute(data, matchDSL, extractFromPart, false)
	require.False(t, ok)
	require.Nil(t, result)

	require.Equal(t,
		map[string]interface{}{"score": int64(7), "tags": []interface{}{int64(1), 2.5}},
		elementCorpus(map[string]interface{}{
			"score": json.Number("7"),
			"tags":  []interface{}{json.Number("1"), json.Number("2.5")},
		}, corpusRaw))
	require.Equal(t, map[string]interface{}(nil),
		elementCorpus(map[string]interface{}(nil), corpusRaw),
		"nil map element stays nil so it renders as null, not {}")
	require.Equal(t, []interface{}(nil),
		elementCorpus([]interface{}(nil), corpusRaw),
		"nil slice element stays nil so it renders as null, not []")
	require.Equal(t, "7", elementCorpus(json.Number("7"), corpusJSON),
		"JSON rendering keeps the decoded number as written")
}
