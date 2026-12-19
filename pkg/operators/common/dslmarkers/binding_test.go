package dslmarkers

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/govaluate"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/common/dsl"
	"github.com/stretchr/testify/require"
)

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
			expression, values := BindTimeLiterals(source, resolved, data, nil)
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
	expression, values := BindTimeLiterals(source, resolved, data, nil)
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

// TestBindTimeLiteralsKeepsTheBindingApartFromTheNextToken covers a date-shaped
// marker that ends a literal and is followed by a keyword with no space:
// '{{name}}'in (name, 'other') is valid DSL, and the binding must not join the
// name to "in".
func TestBindTimeLiteralsKeepsTheBindingApartFromTheNextToken(t *testing.T) {
	source := `'{{name}}'in (name, 'other')`
	resolved := `'2026-12-17'in (name, 'other')`
	data := map[string]interface{}{"name": "2026-12-17"}

	expression, values := BindTimeLiterals(source, resolved, data, nil)
	require.Equal(t, "2026-12-17", values["nucleiResolvedString0"])
	require.NotContains(t, expression, "nucleiResolvedString0in",
		"the binding must not be read as part of the keyword")

	_, err := govaluate.NewEvaluableExpression(expression)
	require.NoError(t, err, "the rewritten expression still parses")
}

// TestBindTimeLiteralsBracketsTheBinding covers a helper function that shares the
// generated parameter name. A bare identifier is read as that function when the
// expression is compiled again, so the binding has to be written as a bracketed
// parameter.
func TestBindTimeLiteralsBracketsTheBinding(t *testing.T) {
	name := resolvedStringParameterPrefix + "0"
	dsl.HelperFunctions[name] = func(args ...interface{}) (interface{}, error) {
		return "from-the-function", nil
	}
	defer delete(dsl.HelperFunctions, name)

	source := `concat('{{date}}', '-suffix')`
	resolved := `concat('2026-12-17', '-suffix')`
	expression, values := BindTimeLiterals(source, resolved, map[string]interface{}{"date": "2026-12-17"}, nil)

	require.Equal(t, "2026-12-17", values[name], "the resolved value is bound under the generated name")
	compiled, err := govaluate.NewEvaluableExpressionWithFunctions(expression, dsl.HelperFunctions)
	require.NoError(t, err, "the rewritten expression still compiles")

	got, err := compiled.Evaluate(values)
	require.NoError(t, err)
	require.Equal(t, "2026-12-17-suffix", got, "the binding has to be read as the variable, not the function")
}
