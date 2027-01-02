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
		{expression: `to_upper('{{concat("a\"b", name)}}')`, want: `A"BALICE`},
		{expression: `to_upper("{{concat('a\'b', name)}}")`, want: `A'BALICE`},
		{expression: `to_upper("{{concat(\"it's\", 'it\'s')}}")`, want: `IT'SIT'S`},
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

// TestExtractDSLKeepsStaticDateLiteralsAsTimes covers a compound expression
// that mixes a static date literal with a marker elsewhere. The static literal
// held no marker and must stay a TIME constant so comparisons and date helpers
// keep working.
func TestExtractDSLKeepsStaticDateLiteralsAsTimes(t *testing.T) {
	data := map[string]interface{}{"name": "alice", "body": "hello alice"}

	for _, tc := range []struct {
		expression string
		want       string
	}{
		{expression: `unix_time() > '2025-01-01' && contains(body, '{{name}}')`, want: "true"},
		{expression: `(unix_time() > '2025-01-01') ? '{{name}}' : 'old'`, want: "alice"},
		{expression: `concat('{{name}}-', date_time('%Y-%M-%D', '2026-01-01'))`, want: "alice-2026-01-01"},
	} {
		t.Run(tc.expression, func(t *testing.T) {
			extractor := compileDSLExtractor(t, tc.expression)

			got := extractor.ExtractDSL(data)
			require.Equal(t, map[string]struct{}{tc.want: {}}, got)
		})
	}
}

// TestExtractDSLBindsAnEscapedTimeLiteral covers a literal whose escapes make it
// longer than a TIME constant can hold while the text it decodes to is short
// enough: the limit is read from the decoded text, so the date still becomes a
// TIME constant instead of reaching the helper as Unix seconds.
func TestExtractDSLBindsAnEscapedTimeLiteral(t *testing.T) {
	extractor := compileDSLExtractor(t, `to_upper('\2\0\2\6\-\1\2\-\1\7\ \1\0\:\0\0\:\0{{last}}')`)

	got := extractor.ExtractDSL(map[string]interface{}{"last": "0"})
	require.Equal(t, map[string]struct{}{"2026-12-17 10:00:00": {}}, got)
}

// TestExtractDSLKeepsEscapedParameterNames covers a parameter that only appears
// escaped in the source: the expression language decodes it to a real parameter,
// so the binding for a marker's literal cannot take that name and supply the
// missing operand.
func TestExtractDSLKeepsEscapedParameterNames(t *testing.T) {
	// The escape is put in at run time so the source holds no misspelling of the
	// name for the spell checker to read.
	name := "nucleiResolvedString" + "0"
	escaped := "[" + name[:len(name)-2] + `\` + name[len(name)-2:] + "]"
	extractor := compileDSLExtractor(t, escaped+` == '{{name}}'`)

	got := extractor.ExtractDSL(map[string]interface{}{"name": "2026-12-17"})
	require.Empty(t, got, "the missing parameter has to stay missing")
}

// TestExtractDSLReadsAMarkerAfterACrossLiteralCandidate covers braces that pair
// across two separate arguments: concat('{{', to_upper(name), '}}', '{{name}}')
// holds one candidate that spans two literals, which is not a marker, and one
// real marker after it. The candidate is skipped and the marker still resolves.
func TestExtractDSLReadsAMarkerAfterACrossLiteralCandidate(t *testing.T) {
	extractor := compileDSLExtractor(t, `concat('{{', to_upper(name), '}}', '{{name}}')`)

	got := extractor.ExtractDSL(map[string]interface{}{"name": "alice"})
	require.Equal(t, map[string]struct{}{"{{ALICE}}alice": {}}, got)
}

// TestExtractDSLDateTimeKeepsTemplateDateAsTime covers a marker that resolves
// to a date inside the optional time argument of date_time: the argument has to
// keep the time value the expression language gives the literal.
func TestExtractDSLDateTimeKeepsTemplateDateAsTime(t *testing.T) {
	extractor := compileDSLExtractor(t, `date_time('%Y', '{{date}}') == '2026'`)

	got := extractor.ExtractDSL(map[string]interface{}{"date": "2026-01-01"})
	require.Equal(t, map[string]struct{}{"true": {}}, got)
}

// TestExtractDSLReadsMarkerAfterLiteralPrefix covers a marker that follows a
// literal holding a quote and a parenthesis: state from the literal before the
// marker must not leave the marker's helper call open.
func TestExtractDSLReadsMarkerAfterLiteralPrefix(t *testing.T) {
	extractor := compileDSLExtractor(t, `contains(body, "('{{concat(\"{\", name)}}")`)

	got := extractor.ExtractDSL(map[string]interface{}{"name": "alice", "body": "('{alice"})
	require.Equal(t, map[string]struct{}{"true": {}}, got)
}

// TestExtractDSLReadsMarkerAfterEscapedOpener covers an escaped opening brace
// pair followed by a marker whose opener overlaps it: the escaped pair is
// skipped one byte at a time so the real opener is still found.
func TestExtractDSLReadsMarkerAfterEscapedOpener(t *testing.T) {
	extractor := compileDSLExtractor(t, `contains(body, "\{{{concat(\"{\", name)}}")`)

	got := extractor.ExtractDSL(map[string]interface{}{"name": "alice", "body": "{{alice"})
	require.Equal(t, map[string]struct{}{"true": {}}, got)
}

// TestExtractDSLDecodesOtherQuoteEscapes covers escaped quotes of the other kind
// inside a marker literal and inside a helper argument, so the marker's closing
// pair is still recorded.
func TestExtractDSLDecodesOtherQuoteEscapes(t *testing.T) {
	data := map[string]interface{}{"name": "alice", "body": "{alice"}
	for _, tc := range []struct {
		expression string
		want       string
	}{
		{expression: `to_upper("{{concat(\'{{\', name)}}")`, want: "{{ALICE"},
		{expression: `contains(body, '{{concat(\"{\", name)}}')`, want: "true"},
	} {
		t.Run(tc.expression, func(t *testing.T) {
			extractor := compileDSLExtractor(t, tc.expression)

			got := extractor.ExtractDSL(data)
			require.Equal(t, map[string]struct{}{tc.want: {}}, got)
		})
	}
}

// TestExtractDSLResolvesEscapedApostropheInHelperArgument covers an escaped
// quote of the same kind as the helper argument: it is an escape inside that
// argument, not a closing quote, so the marker's closing pair is still found.
func TestExtractDSLResolvesEscapedApostropheInHelperArgument(t *testing.T) {
	data := map[string]interface{}{"name": "alice", "body": "{it'salice"}
	extractor := compileDSLExtractor(t, `contains(body, "{{concat(\"{\", 'it\'s', name)}}")`)

	got := extractor.ExtractDSL(data)
	require.Equal(t, map[string]struct{}{"true": {}}, got)
}
