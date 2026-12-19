package variables

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestEvaluateResolvesArrayReferences covers a variable that renders an array
// whose elements name variables written after it.
func TestEvaluateResolvesArrayReferences(t *testing.T) {
	variables := decodeVariables(t, `
variables:
  items:
    - "{{name}}"
  alias: "{{items}}"
  name: "alice"
`)

	require.Equal(t, []string{"name", "items", "alias"}, variables.evalOrder)

	got := variables.Evaluate(map[string]interface{}{})
	require.Equal(t, []interface{}{"alice"}, got["items"])
	require.Equal(t, "[alice]", got["alias"])
	require.Equal(t, "alice", got["name"])
}

// TestEvaluateArrayKeepsLenOffDependencyCycle covers an array that names a
// variable and a value that asks for the array length: the length reads the
// array, not the other way around.
func TestEvaluateArrayKeepsLenOffDependencyCycle(t *testing.T) {
	variables := decodeVariables(t, `
variables:
  items:
    - "{{name}}"
  count: "{{len(items)}}"
  alias: "{{items}}"
  name: "alice"
`)

	require.Equal(t, []string{"name", "items", "count", "alias"}, variables.evalOrder)

	got := variables.Evaluate(map[string]interface{}{})
	require.Equal(t, []interface{}{"alice"}, got["items"])
	require.Equal(t, "1", got["count"])
	require.Equal(t, "[alice]", got["alias"])
}

// TestEvaluateArrayElementsReadRuntimeValues covers an array that names a value
// supplied by the scan: the array is evaluated for each request.
func TestEvaluateArrayElementsReadRuntimeValues(t *testing.T) {
	variables := decodeVariables(t, `
variables:
  items:
    - "{{Host}}"
    - "plain"
  label: "{{items}}"
`)

	got := variables.Evaluate(map[string]interface{}{"Host": "example.com"})
	require.Equal(t, []interface{}{"example.com", "plain"}, got["items"])
	require.Equal(t, "[example.com plain]", got["label"])
}

// TestEvaluateNestedArrayElements covers arrays inside arrays.
func TestEvaluateNestedArrayElements(t *testing.T) {
	variables := decodeVariables(t, `
variables:
  nested:
    - - "{{name}}"
      - "x"
  name: "alice"
`)

	got := variables.Evaluate(map[string]interface{}{})
	require.Equal(t, []interface{}{[]interface{}{"alice", "x"}}, got["nested"])
}

// TestEvaluateWithInteractshScopeArray covers an array whose string element
// asks for an interactsh URL.
func TestEvaluateWithInteractshScopeArray(t *testing.T) {
	variables := decodeVariables(t, `
variables:
  items:
    - "https://{{interactsh-url}}/a"
  label: "{{items}}"
`)

	source := &variableTestURLSource{}
	evaluation := variables.EvaluateWithInteractshScope(NewScope(), source)

	require.Len(t, evaluation.InteractURLs, 1)
	items, ok := evaluation.Values["items"].([]interface{})
	require.True(t, ok)
	require.Len(t, items, 1)
	require.Contains(t, items[0], "https://example.oast.fun")
	require.NotContains(t, items[0], "{{interactsh-url}}")
}
