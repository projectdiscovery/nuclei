package matchers

import (
	"testing"

	"github.com/projectdiscovery/govaluate"
	"github.com/stretchr/testify/require"
)

// TestMatchDSLBindsResolvedDateLiteral covers a marker that resolves to a
// date-shaped string inside a comparison. The resolved text is a string, so it
// compares equal to the string it names instead of being read as a TIME
// constant's Unix seconds.
func TestMatchDSLBindsResolvedDateLiteral(t *testing.T) {
	matcher := &Matcher{
		Type:      MatcherTypeHolder{MatcherType: DSLMatcher},
		Condition: "and",
		DSL:       []string{`name == '{{concat("2026-", "12-17")}}'`},
	}
	require.NoError(t, matcher.CompileMatchers())

	require.True(t, matcher.MatchDSL(map[string]interface{}{"name": "2026-12-17"}),
		"the resolved date has to stay the string the template named")
}

// TestMatchDSLKeepsStaticDateLiteralAsTime covers the other side of the same
// rule: a date literal the template wrote itself is still a TIME constant, so it
// equals the value the expression language reads it as.
func TestMatchDSLKeepsStaticDateLiteralAsTime(t *testing.T) {
	literal, err := govaluate.NewEvaluableExpression(`'2026-12-17'`)
	require.NoError(t, err)
	asTime, err := literal.Evaluate(nil)
	require.NoError(t, err)

	matcher := &Matcher{
		Type:      MatcherTypeHolder{MatcherType: DSLMatcher},
		Condition: "and",
		DSL:       []string{`name == '2026-12-17'`},
	}
	require.NoError(t, matcher.CompileMatchers())

	require.True(t, matcher.MatchDSL(map[string]interface{}{"name": asTime}),
		"a literal from the template keeps the TIME type the expression language gives it")
	require.False(t, matcher.MatchDSL(map[string]interface{}{"name": "2026-12-17"}),
		"a static date literal is not bound as a string")
}
