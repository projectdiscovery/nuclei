package matchers

import (
	"testing"

	"github.com/projectdiscovery/govaluate"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/common/dsl"
	"github.com/stretchr/testify/require"
)

// TestCompileRecordsExpressionMarkers covers the marker answer recorded when a
// matcher is compiled: it is what the match loop reads instead of scanning the
// expression for every response.
func TestCompileRecordsExpressionMarkers(t *testing.T) {
	withMarkers := mustCompileDSLMatcher(t, `contains(body, "{{VARIABLE}}")`)
	require.Equal(t, []bool{true}, withMarkers.dslMarkers)

	plain := mustCompileDSLMatcher(t, `status_code == 200`)
	require.Equal(t, []bool{false}, plain.dslMarkers)

	several := &Matcher{Type: MatcherTypeHolder{MatcherType: DSLMatcher}, DSL: []string{`status_code == 200`, `contains(body, "{{VARIABLE}}")`}}
	require.NoError(t, several.CompileMatchers())
	require.Equal(t, []bool{false, true}, several.dslMarkers)
}

// TestCompileResetsExpressionMarkersOnRecompile covers a matcher compiled after
// a failed compile: the marker answer recorded for the new expression must not
// be read from the flag left behind by the failed one.
func TestCompileResetsExpressionMarkersOnRecompile(t *testing.T) {
	matcher := &Matcher{
		Type: MatcherTypeHolder{MatcherType: DSLMatcher},
		DSL:  []string{`(`},
	}
	require.Error(t, matcher.CompileMatchers())

	matcher.DSL = []string{`contains(body, "{{needle}}")`}
	require.NoError(t, matcher.CompileMatchers())
	require.Equal(t, []bool{true}, matcher.dslMarkers)
	require.True(t, matcher.MatchDSL(map[string]interface{}{
		"body":   "a needle in the body",
		"needle": "needle",
	}))
}

// TestHasExpressionMarkersWithoutCompile covers a matcher that was not built by
// CompileMatchers: the answer comes from the expression itself.
func TestHasExpressionMarkersWithoutCompile(t *testing.T) {
	compiled, err := govaluate.NewEvaluableExpressionWithFunctions(`contains(body, "{{VARIABLE}}")`, dsl.HelperFunctions)
	require.NoError(t, err)

	matcher := &Matcher{dslCompiled: []*govaluate.EvaluableExpression{compiled}}
	require.True(t, matcher.hasExpressionMarkers(0))
	require.False(t, matcher.hasExpressionMarkers(1), "an index past the compiled expressions has no markers")

	plain, err := govaluate.NewEvaluableExpressionWithFunctions(`status_code == 200`, dsl.HelperFunctions)
	require.NoError(t, err)

	require.False(t, (&Matcher{dslCompiled: []*govaluate.EvaluableExpression{plain}}).hasExpressionMarkers(0))
}

// TestMatchDSLWithMarkersStillResolves covers the path the recorded answer
// guards: an expression with markers is resolved from the response before it is
// evaluated.
func TestMatchDSLWithMarkersStillResolves(t *testing.T) {
	matcher := mustCompileDSLMatcher(t, `contains(body, "{{needle}}")`)

	require.True(t, matcher.MatchDSL(map[string]interface{}{
		"body":   "a needle in the body",
		"needle": "needle",
	}))
	require.False(t, matcher.MatchDSL(map[string]interface{}{
		"body":   "a needle in the body",
		"needle": "absent",
	}))
}
