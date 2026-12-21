package matchers

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// A matcher reads the full response only through its part, through a template
// marker in a word or regex, or through a DSL variable. The literal text of a
// pattern is matched against whatever part the matcher selects, so a word or a
// regex that merely contains the substring "response" says nothing about needing
// the response itself, and neither does a DSL string literal. Treating those as
// reads made the http protocol build the full raw response for matchers that
// never look at it.
func TestNeedsResponseOnlyForRealResponseReads(t *testing.T) {
	tests := []struct {
		name    string
		matcher *Matcher
		want    bool
	}{
		{"word that merely contains the word", &Matcher{
			Type:  MatcherTypeHolder{MatcherType: WordsMatcher},
			Words: []string{"x-response-format"},
		}, false},
		{"regex that merely contains the word", &Matcher{
			Type:  MatcherTypeHolder{MatcherType: RegexMatcher},
			Regex: []string{`(?i)^response code: \d+$`},
		}, false},
		{"dsl string literal that merely contains the word", &Matcher{
			Type: MatcherTypeHolder{MatcherType: DSLMatcher},
			DSL:  []string{`contains(body, 'response')`},
		}, false},
		{"dsl quoted marker reading the response", &Matcher{
			Type: MatcherTypeHolder{MatcherType: DSLMatcher},
			DSL:  []string{`'{{response}}' != ''`},
		}, true},
		{"dsl quoted marker that is not the response", &Matcher{
			Type: MatcherTypeHolder{MatcherType: DSLMatcher},
			DSL:  []string{`'{{host}}' != ''`},
		}, false},
		{"dsl quoted marker that mentions the response only as data", &Matcher{
			Type: MatcherTypeHolder{MatcherType: DSLMatcher},
			DSL:  []string{`'{{contains(body, "response")}}' == 'true'`},
		}, false},
		{"dsl quoted marker with nested response placeholder", &Matcher{
			Type: MatcherTypeHolder{MatcherType: DSLMatcher},
			DSL:  []string{`'{{contains("{{response}}", "HTTP")}}' == 'true'`},
		}, true},
		{"dsl variable that is not the response", &Matcher{
			Type: MatcherTypeHolder{MatcherType: DSLMatcher},
			DSL:  []string{`contains(all_headers, 'server')`},
		}, false},
		{"word marker reading the response", &Matcher{
			Type:  MatcherTypeHolder{MatcherType: WordsMatcher},
			Words: []string{"{{response}}"},
		}, true},
		// A numbered read is covered end to end on dev already, because the _2
		// turns on the request condition that builds the full response. The case
		// this change is about is the unnumbered one above.
		{"word marker reading a numbered response", &Matcher{
			Type:  MatcherTypeHolder{MatcherType: WordsMatcher},
			Words: []string{"prefix {{response_2}} suffix"},
		}, true},
		{"general marker reading the response", &Matcher{
			Type:  MatcherTypeHolder{MatcherType: WordsMatcher},
			Words: []string{"§response§"},
		}, true},
		{"marker that is not the response", &Matcher{
			Type:  MatcherTypeHolder{MatcherType: WordsMatcher},
			Words: []string{"{{host}}/responses"},
		}, false},
		{"word marker that mentions the response only as data", &Matcher{
			Type:  MatcherTypeHolder{MatcherType: WordsMatcher},
			Words: []string{"{{base64('response')}}"},
		}, false},
		{"word marker with nested response placeholder", &Matcher{
			Type:  MatcherTypeHolder{MatcherType: WordsMatcher},
			Words: []string{"{{base64('{{response}}')}}"},
		}, true},
		{"word marker with closing braces inside quoted argument", &Matcher{
			Type:  MatcherTypeHolder{MatcherType: WordsMatcher},
			Words: []string{"{{len('}}') < len(response)}}"},
		}, true},
		{"dsl variable", &Matcher{
			Type: MatcherTypeHolder{MatcherType: DSLMatcher},
			DSL:  []string{`len(response) > 0`},
		}, true},
		{"dsl numbered variable", &Matcher{
			Type: MatcherTypeHolder{MatcherType: DSLMatcher},
			DSL:  []string{`contains(response_1, 'admin')`},
		}, true},
		{"llm inputs reading numbered responses", &Matcher{
			Type:   MatcherTypeHolder{MatcherType: LLMMatcher},
			Prompt: "do these two responses differ",
			Inputs: []string{"{{response_1}}", "{{response_2}}"},
		}, true},
		{"llm inputs reading bodies", &Matcher{
			Type:   MatcherTypeHolder{MatcherType: LLMMatcher},
			Prompt: "do these two responses differ",
			Inputs: []string{"{{body_1}}", "{{body_2}}"},
		}, false},
		{"part response", &Matcher{
			Type:  MatcherTypeHolder{MatcherType: WordsMatcher},
			Part:  "response",
			Words: []string{"admin"},
		}, true},
		{"part body", &Matcher{
			Type:  MatcherTypeHolder{MatcherType: WordsMatcher},
			Part:  "body",
			Words: []string{"admin"},
		}, false},
		// A general marker after a curly one is still a read: the brace inside the
		// curly expression is an argument, and pairing the general markers across
		// it puts this one at the wrong end of the pair.
		{"general marker after a curly expression holding a brace", &Matcher{
			Type:  MatcherTypeHolder{MatcherType: WordsMatcher},
			Words: []string{"{{base64('§')}} §response§"},
		}, true},
		// The general marker is substituted inside the quoted part before the
		// expression runs, so it reads the response even though it sits in a
		// literal.
		{"general marker inside a nested dsl literal", &Matcher{
			Type: MatcherTypeHolder{MatcherType: DSLMatcher},
			DSL:  []string{`'{{contains(body, "§response§")}}' == 'false'`},
		}, true},
		// The general marker sits before a curly marker in the same quoted part,
		// so a scan of the tail after the last curly marker misses it.
		{"general marker before a curly marker in the same literal", &Matcher{
			Type: MatcherTypeHolder{MatcherType: DSLMatcher},
			DSL:  []string{`'{{len("§response§ {{host}}")}}' == '{{len(" {{host}}")}}'`},
		}, true},
		// A name that resolves nothing is skipped at run time and the next pair is
		// tried, so the read after an unknown marker is still a read.
		{"general marker after an unknown general marker", &Matcher{
			Type: MatcherTypeHolder{MatcherType: DSLMatcher},
			DSL:  []string{`'{{contains("§a {{host}} §response§", "HTTP/")}}' == 'true'`},
		}, true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			require.NoError(t, test.matcher.CompileMatchers())
			require.Equal(t, test.want, test.matcher.NeedsResponse())
		})
	}
}

// A word with no marker is skipped before the marker scan, which allocates a
// mask the length of the value. This runs for every word of every matcher on
// every response.
func TestMentionsResponseDoesNotAllocateForWordsWithoutMarkers(t *testing.T) {
	words := []string{"x-response-format", "content-type", "application/json", "response-code"}

	allocs := testing.AllocsPerRun(100, func() {
		if MentionsResponse(words) {
			t.Fatalf("a word with no marker is not a read of the response")
		}
	})
	require.Zero(t, allocs, "scanning words that carry no marker allocates nothing")
}

// The replacer looks a general marker up as a whole placeholder key, so the text
// between two markers is a candidate key too, and it is a response read only when
// the whole of it is a response variable. A word of `§body§ response §body§`
// renders "B response B" with body in the values: the word between the markers is
// never substituted, so the matcher does not need the full response for it.
func TestGeneralMarkerCandidateIsAKeyNotAnExpression(t *testing.T) {
	require.False(t, MentionsResponse([]string{"§body§ response §body§"}),
		`" response " is not a placeholder key, so the word inside it is text`)
	require.True(t, MentionsResponse([]string{"§a§ §response§"}),
		"a marker that resolves nothing is skipped at run time and the next pair is the read")
}

// A marker inside a DSL string literal carries its own quotes escaped, so the
// quoted part is decoded before its markers are read. The two spellings below are
// one expression, and reading the source text as written is what made them
// disagree.
func TestQuotedMarkerInDSLIsDecodedBeforeItsClosingMarkerIsFound(t *testing.T) {
	require.False(t, DSLMentionsResponse([]string{`'{{contains(body, \'response\')}}' == 'true'`}),
		"the escaped spelling reads body and holds response as data")
	require.False(t, DSLMentionsResponse([]string{`'{{contains(body, "response")}}' == 'true'`}),
		"the plain spelling is the same expression, so it reads the same")
	require.True(t, DSLMentionsResponse([]string{`'{{response}}' != ''`}),
		"a quoted marker naming the response is a read")
}

// The quotes around a marker in a word are output text rather than a quoting
// layer: the doubled backslash inside the marker's own literal stays doubled, so
// the response it reads is still a read.
func TestWordQuotesAreNotAQuotingLayer(t *testing.T) {
	require.True(t, MentionsResponse([]string{`"{{contains('\\', response)}}"`}),
		"the literal holds a backslash and the marker reads the response")
}
