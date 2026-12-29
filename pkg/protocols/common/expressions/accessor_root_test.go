package expressions

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// A marker holding an accessor is an expression when the base holds the root
// it reads from, so the value it names is rendered instead of left literal.
func TestEvaluateRendersAnAccessorFromItsRoot(t *testing.T) {
	base := map[string]interface{}{"obj": struct{ Field string }{Field: "value"}}

	got, err := Evaluate("{{obj.Field}}", base)
	require.NoError(t, err)
	require.Equal(t, "value", got)
}

// A marker holding only a helper name is a bad expression, not a literal, so
// evaluation reports it instead of passing it through.
func TestEvaluateReportsABareHelperName(t *testing.T) {
	_, err := Evaluate("{{len}}", nil)
	require.ErrorContains(t, err, "failed to compile expression")
}

// An exact base key still wins over the helper name it spells.
func TestEvaluateReplacesABaseKeyNamedLikeAHelper(t *testing.T) {
	got, err := Evaluate("{{len}}", map[string]interface{}{"len": "value"})
	require.NoError(t, err)
	require.Equal(t, "value", got)
}
