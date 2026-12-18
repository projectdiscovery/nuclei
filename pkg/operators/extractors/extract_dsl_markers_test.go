package extractors

import (
	"testing"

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
		{expression: `to_upper("{{to_lower(\'alice\')}}")`, want: "ALICE"},
		// A brace pair in the helper argument belongs to the argument, not to
		// the marker's closing braces.
		{expression: `to_upper("{{concat(\"}}\", name)}}")`, want: "}}ALICE"},
		{expression: `to_upper("{{concat(\"{{\", name)}}")`, want: "{{ALICE"},
	} {
		t.Run(tc.expression, func(t *testing.T) {
			extractor := compileDSLExtractor(t, tc.expression)

			got := extractor.ExtractDSL(data)
			require.Equal(t, map[string]struct{}{tc.want: {}}, got)
		})
	}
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

// TestExtractDSLKeepsAResolvedLiteralAsWritten covers a marker whose value reads
// as another type: a quoted date is a TIME constant to the expression language,
// so compiling the resolved literal again would record Unix seconds instead of
// the date the template named.
func TestExtractDSLKeepsAResolvedLiteralAsWritten(t *testing.T) {
	for _, tc := range []struct {
		value string
	}{
		{value: "2026-12-17"},
		{value: "2026-12-17T10:00:00Z"},
		{value: "12"},
	} {
		t.Run(tc.value, func(t *testing.T) {
			extractor := compileDSLExtractor(t, `'{{name}}'`)

			got := extractor.ExtractDSL(map[string]interface{}{"name": tc.value})
			require.Equal(t, map[string]struct{}{tc.value: {}}, got)
		})
	}
}

// TestExtractDSLKeepsAResolvedDateAsAStringInExpressions covers a date-shaped
// marker value inside a compound expression, where the literal is compiled
// again and must keep its string type instead of becoming a TIME constant.
func TestExtractDSLKeepsAResolvedDateAsAStringInExpressions(t *testing.T) {
	data := map[string]interface{}{"name": "2026-12-17", "body": "on 2026-12-17"}

	for _, tc := range []struct {
		expression string
		want       string
	}{
		{expression: `to_upper('{{name}}')`, want: "2026-12-17"},
		{expression: `concat('{{name}}', '-suffix')`, want: "2026-12-17-suffix"},
		{expression: `contains(body, '{{name}}')`, want: "true"},
	} {
		t.Run(tc.expression, func(t *testing.T) {
			extractor := compileDSLExtractor(t, tc.expression)

			got := extractor.ExtractDSL(data)
			require.Equal(t, map[string]struct{}{tc.want: {}}, got)
		})
	}
}
