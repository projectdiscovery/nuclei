package extractors

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/govaluate"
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

// TestBindTimeLiteralsSkipsLongLiterals covers a marker that resolves to a
// long literal containing a hyphen. Only a short literal can parse as a TIME
// constant, so the long one is not copied and compiled again.
func TestBindTimeLiteralsSkipsLongLiterals(t *testing.T) {
	source := `concat('{{body}}', '-suffix')`
	body := strings.Repeat("a-b", 1<<16)
	resolved := `concat('` + body + `', '-suffix')`
	data := map[string]interface{}{"body": body}

	result := testing.Benchmark(func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			expression, values := bindTimeLiterals(source, resolved, data, nil)
			if expression != resolved || len(values) != len(data) {
				b.Fatal("long literal was rewritten")
			}
		}
	})

	require.Less(t, result.AllocedBytesPerOp(), int64(len(body)))
}

// TestBindTimeLiteralsFindsFreeNameInOnePass covers a large body that already
// holds every sequential temporary parameter name. Picking the free name must
// not rescan the body once per candidate.
func TestBindTimeLiteralsFindsFreeNameInOnePass(t *testing.T) {
	source := `concat('{{date}}', '{{body}}')`
	data := map[string]interface{}{"date": "2026-12-17"}

	var body strings.Builder
	for i := 0; i < 100000; i++ {
		body.WriteString(resolvedStringParameterPrefix)
		body.WriteString(strconv.Itoa(i))
	}
	resolved := `concat('2026-12-17', '` + body.String() + `')`

	start := time.Now()
	expression, values := bindTimeLiterals(source, resolved, data, nil)
	elapsed := time.Since(start)

	require.Less(t, elapsed, 2*time.Second)
	require.Contains(t, expression, "nucleiResolvedString100000")
	require.Equal(t, "2026-12-17", values["nucleiResolvedString100000"])
}

// TestResolvedStringParameterNamesKeepsLongDigitRun covers a body holding one
// prefix followed by a long run of digits. Only the full run is a parameter
// name, so collecting it does not create one map entry per prefix length.
func TestResolvedStringParameterNamesKeepsLongDigitRun(t *testing.T) {
	expression := resolvedStringParameterPrefix + strings.Repeat("9", 4096)

	names := resolvedStringParameterNames(expression)

	require.Len(t, names, 1)
	require.Contains(t, names, expression)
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
	name := resolvedStringParameterPrefix + "0"
	escaped := "[" + name[:len(name)-2] + `\` + name[len(name)-2:] + "]"
	extractor := compileDSLExtractor(t, escaped+` == '{{name}}'`)

	got := extractor.ExtractDSL(map[string]interface{}{"name": "2026-12-17"})
	require.Empty(t, got, "the missing parameter has to stay missing")
}

// TestBindTimeLiteralsKeepsTheBindingApartFromTheNextToken covers a date-shaped
// marker that ends a literal and is followed by a keyword with no space:
// '{{name}}'in (name, 'other') is valid DSL, and the binding must not join the
// name to "in".
func TestBindTimeLiteralsKeepsTheBindingApartFromTheNextToken(t *testing.T) {
	source := `'{{name}}'in (name, 'other')`
	resolved := `'2026-12-17'in (name, 'other')`
	data := map[string]interface{}{"name": "2026-12-17"}

	expression, values := bindTimeLiterals(source, resolved, data, nil)
	require.Equal(t, "2026-12-17", values["nucleiResolvedString0"])
	require.NotContains(t, expression, "nucleiResolvedString0in",
		"the binding must not be read as part of the keyword")

	_, err := govaluate.NewEvaluableExpression(expression)
	require.NoError(t, err, "the rewritten expression still parses")
}
