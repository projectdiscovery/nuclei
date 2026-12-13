package extractors

import (
	"testing"

	"github.com/projectdiscovery/govaluate"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/common/dsl"
	"github.com/stretchr/testify/require"
)

func compileDSLExtractor(t *testing.T, expression string) *Extractor {
	t.Helper()

	extractor := &Extractor{
		Type: ExtractorTypeHolder{ExtractorType: DSLExtractor},
		DSL:  []string{expression},
	}
	require.NoError(t, extractor.CompileExtractors())

	return extractor
}

// TestExtractDSLResolvesMarkers covers a template marker inside an extractor's
// DSL string literal: it is resolved from the response before the expression is
// evaluated, as a matcher's expression is.
func TestExtractDSLResolvesMarkers(t *testing.T) {
	data := map[string]interface{}{"name": "alice", "body": "hello alice"}

	for _, tc := range []struct {
		expression string
		want       string
	}{
		{expression: `to_upper('{{name}}')`, want: "ALICE"},
		{expression: `concat('{{name}}', '-suffix')`, want: "alice-suffix"},
		{expression: `contains(body, '{{name}}')`, want: "true"},
		// A marker that reads no variable is still a marker: it holds a helper
		// call, and resolving it is what puts the helper's value in the literal.
		{expression: `to_upper('{{to_lower("alice")}}')`, want: "ALICE"},
	} {
		t.Run(tc.expression, func(t *testing.T) {
			extractor := compileDSLExtractor(t, tc.expression)

			got := extractor.ExtractDSL(data)
			require.Equal(t, map[string]struct{}{tc.want: {}}, got)
		})
	}
}

// TestExtractDSLRecordsMarkers covers the answer recorded when the extractor is
// compiled, and the fallback for an extractor built without compiling.
func TestExtractDSLRecordsMarkers(t *testing.T) {
	withMarkers := compileDSLExtractor(t, `to_upper('{{name}}')`)
	require.Equal(t, []bool{true}, withMarkers.dslMarkers)

	plain := compileDSLExtractor(t, `to_upper(name)`)
	require.Equal(t, []bool{false}, plain.dslMarkers)

	compiled, err := govaluate.NewEvaluableExpressionWithFunctions(`to_upper('{{name}}')`, dsl.HelperFunctions)
	require.NoError(t, err)

	raw := &Extractor{dslCompiled: []*govaluate.EvaluableExpression{compiled}}
	require.True(t, raw.hasExpressionMarkers(0))
	require.False(t, raw.hasExpressionMarkers(1))
}

// TestExtractDSLMarkerOutsideLiteralIsRefused covers a marker that is not in a
// string literal: the expression language has no such token, so the extractor
// does not compile rather than extracting something the template did not ask for.
func TestExtractDSLMarkerOutsideLiteralIsRefused(t *testing.T) {
	extractor := &Extractor{
		Type: ExtractorTypeHolder{ExtractorType: DSLExtractor},
		DSL:  []string{`{{name}} == 'alice'`},
	}

	err := extractor.CompileExtractors()
	require.ErrorContains(t, err, "Invalid token")
}
