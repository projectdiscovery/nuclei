package dsl

import (
	"fmt"
	"testing"

	"github.com/projectdiscovery/govaluate"
	"github.com/stretchr/testify/require"
)

// evaluateExpression compiles and evaluates one expression against the helper
// set the templates use.
func evaluateExpression(t *testing.T, expression string) (interface{}, error) {
	t.Helper()

	compiled, err := govaluate.NewEvaluableExpressionWithFunctions(expression, HelperFunctions)
	require.NoError(t, err)

	return compiled.Evaluate(map[string]interface{}{})
}

// TestCompareVersionsAcceptsDoubleEquals covers the equality operator a template
// author writes first. The version library spells equality "=" and rejects "==",
// so the helper rewrites it instead of failing the expression.
func TestCompareVersionsAcceptsDoubleEquals(t *testing.T) {
	for _, tc := range []struct {
		expression string
		want       bool
	}{
		{expression: `compare_versions('1.2.3', '==1.2.3')`, want: true},
		{expression: `compare_versions('1.2.3', '==1.2.4')`, want: false},
		{expression: `compare_versions('v1.2.3', '==1.2.3')`, want: true},
		{expression: `compare_versions('1.2.3', '=1.2.3')`, want: true},
		{expression: `compare_versions('1.2.3', '!=1.2.4')`, want: true},
		{expression: `compare_versions('1.2.3', '!=1.2.3')`, want: false},
		{expression: `compare_versions('1.2.3', '>1.0.0', '==1.2.3')`, want: true},
		{expression: `compare_versions('1.0.0', '>v0.0.1', '<v1.0.1')`, want: true},
		// The compatibility alias is the same helper under another name.
		{expression: `compareversions('1.2.3', '==1.2.3')`, want: true},
		{expression: `compareversions('1.2.3', '==1.2.4')`, want: false},
		{expression: `compareversions('1.2.3', '=1.2.3')`, want: true},
	} {
		t.Run(tc.expression, func(t *testing.T) {
			got, err := evaluateExpression(t, tc.expression)
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}

// TestCompareVersionsStillRejectsMalformedConstraints covers the error path: a
// constraint the library cannot read is reported rather than swallowed.
func TestCompareVersionsStillRejectsMalformedConstraints(t *testing.T) {
	for _, expression := range []string{
		`compare_versions('1.2.3', '=>1.2.3')`,
		`compare_versions('1.2.3', '===')`,
		`compare_versions('not-a-version', '==1.2.3')`,
		// A malformed sequence is not repaired into a valid one: only a
		// standalone == is the equality operator.
		`compare_versions('1.2.3', '!==1.2.4')`,
		`compare_versions('1.2.3', '>==1.2.0')`,
		`compare_versions('1.2.3', '<==1.2.0')`,
		`compareversions('1.2.3', '!==1.2.4')`,
	} {
		t.Run(expression, func(t *testing.T) {
			got, err := evaluateExpression(t, expression)
			require.Error(t, err, fmt.Sprintf("expected an error, got %v", got))
		})
	}
}
