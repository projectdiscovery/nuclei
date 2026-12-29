package expressions

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// nested builds an expression whose parentheses nest depth deep.
func nested(depth int) string {
	return strings.Repeat("(", depth) + "1" + strings.Repeat(")", depth)
}

func TestNestingDepthReadsOnlyParenthesesOutsideStrings(t *testing.T) {
	tests := []struct {
		name   string
		source string
		want   int
	}{
		{"flat", `1 + 2`, 0},
		{"one call", `contains(body, 'a')`, 1},
		{"nested calls", `to_upper(trim_right(to_lower(body), 'x'))`, 3},
		{"parenthesis in a single-quoted string", `contains(body, '(')`, 1},
		{"parentheses in a double-quoted string", `contains(body, "((((")`, 1},
		{"escaped quote inside a string", `contains(body, 'it\'s (')`, 1},
		{"closing parenthesis without an opening one", `1) + (2`, 1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, nestingDepth(tt.source, MaxNestingDepth))
		})
	}
}

func TestCheckExpressionLimitsAcceptsAnExpressionAtTheLimit(t *testing.T) {
	require.NoError(t, CheckExpressionLimits(nested(MaxNestingDepth)))
	require.NoError(t, CheckExpressionLimits(strings.Repeat("1", MaxExpressionLen)))
}

func TestCheckExpressionLimitsRejectsDeeperNestingThanTheLimit(t *testing.T) {
	err := CheckExpressionLimits(nested(MaxNestingDepth + 1))
	require.ErrorContains(t, err, fmt.Sprintf("deeper than the limit of %d", MaxNestingDepth))
}

func TestCheckExpressionLimitsRejectsALongerExpressionThanTheLimit(t *testing.T) {
	err := CheckExpressionLimits(strings.Repeat("1", MaxExpressionLen+1))
	require.ErrorContains(t, err, fmt.Sprintf("over the limit of %d", MaxExpressionLen))
}

// TestEvalRefusesNestingThatWouldOverflowThePlanner is the regression test for
// the fatal crash: before the limits, Eval on this expression killed the process
// with "fatal error: stack overflow" inside the planner, so the test can only
// fail by taking the whole run down with it.
func TestEvalRefusesNestingThatWouldOverflowThePlanner(t *testing.T) {
	_, err := Eval(nested(200000), nil)
	require.ErrorContains(t, err, fmt.Sprintf("deeper than the limit of %d", MaxNestingDepth))
}

func TestCompileExpressionRefusesNestingThatWouldOverflowThePlanner(t *testing.T) {
	_, err := compileExpression(nested(200000))
	require.ErrorContains(t, err, fmt.Sprintf("deeper than the limit of %d", MaxNestingDepth))
}

func TestParsesWithoutFunctionsRefusesNestingThatWouldOverflowThePlanner(t *testing.T) {
	require.False(t, parsesWithoutFunctions(nested(200000)))
}

// A marker whose expression is past the limits is not treated as an expression
// at all, so nothing hands it to the planner and the template's text is left as
// it was rather than taken down with the scan.
func TestEvaluateLeavesAMarkerPastTheLimitsAsText(t *testing.T) {
	marker := "{{" + nested(200000) + "}}"

	out, err := Evaluate(marker, nil)
	require.NoError(t, err)
	require.Equal(t, marker, out)
}

func TestEvaluateKeepsAParenthesisAValueSuppliedInsideAString(t *testing.T) {
	// A value that sits inside a string literal is text, not nesting, and a
	// template that compares against it still evaluates.
	needle := strings.Repeat("(", 1000)
	out, err := Evaluate("{{ contains(body, '{{needle}}') }}", map[string]interface{}{
		"body":   "a" + needle + "b",
		"needle": needle,
	})
	require.NoError(t, err)
	require.Equal(t, "true", out)
}
