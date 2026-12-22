package variables

import (
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/utils/json"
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

// TestEvaluateArrayOfObjects covers object elements inside an array, including
// objects nested in objects and arrays nested in objects.
func TestEvaluateArrayOfObjects(t *testing.T) {
	variables := decodeVariables(t, `
variables:
  items:
    - key: "{{name}}"
      nested:
        list:
          - "{{name}}"
        value: "{{name}}"
      plain: 7
  alias: "{{items}}"
  name: "alice"
`)

	require.Equal(t, []string{"name", "items", "alias"}, variables.evalOrder)

	got := variables.Evaluate(map[string]interface{}{})
	require.Equal(t, []interface{}{map[interface{}]interface{}{
		"key": "alice",
		"nested": map[interface{}]interface{}{
			"list":  []interface{}{"alice"},
			"value": "alice",
		},
		"plain": 7,
	}}, got["items"])
	require.NotContains(t, got["alias"], "{{")
}

// TestEvaluateJSONArrayOfObjects covers object elements decoded from JSON,
// which use string-keyed maps.
func TestEvaluateJSONArrayOfObjects(t *testing.T) {
	var variables Variable
	require.NoError(t, json.Unmarshal([]byte(`{
  "items": [{"key": "{{name}}"}],
  "alias": "{{items}}",
  "name": "alice"
}`), &variables))

	require.Equal(t, []string{"name", "items", "alias"}, variables.evalOrder)

	got := variables.Evaluate(map[string]interface{}{})
	require.Equal(t, []interface{}{map[string]interface{}{"key": "alice"}}, got["items"])
	require.NotContains(t, got["alias"], "{{")
}

// TestEvaluateArrayObjectsReadRuntimeValues covers object elements that name a
// value supplied by the scan: the objects are evaluated for each request without
// changing the stored template value.
func TestEvaluateArrayObjectsReadRuntimeValues(t *testing.T) {
	variables := decodeVariables(t, `
variables:
  items:
    - key: "{{Host}}"
      nested:
        - "{{Host}}"
  label: "{{items}}"
`)

	got := variables.Evaluate(map[string]interface{}{"Host": "example.com"})
	require.Equal(t, []interface{}{map[interface{}]interface{}{
		"key":    "example.com",
		"nested": []interface{}{"example.com"},
	}}, got["items"])
	require.NotContains(t, got["label"], "{{")

	again := variables.Evaluate(map[string]interface{}{"Host": "other.example"})
	require.Equal(t, []interface{}{map[interface{}]interface{}{
		"key":    "other.example",
		"nested": []interface{}{"other.example"},
	}}, again["items"])
	stored, ok := variables.Get("items")
	require.True(t, ok)
	require.Equal(t, []interface{}{map[interface{}]interface{}{
		"key":    "{{Host}}",
		"nested": []interface{}{"{{Host}}"},
	}}, stored)
}

// TestEvaluateWithInteractshScopeArrayOfObjects covers object elements and
// nested arrays whose values ask for interactsh URLs.
func TestEvaluateWithInteractshScopeArrayOfObjects(t *testing.T) {
	variables := decodeVariables(t, `
variables:
  items:
    - url: "{{interactsh-url}}/a"
      nested:
        - "{{interactsh-url}}/b"
  label: "{{items}}"
`)

	source := &variableTestURLSource{}
	evaluation := variables.EvaluateWithInteractshScope(NewScope(), source)

	require.Equal(t, 2, source.calls)
	require.Len(t, evaluation.InteractURLs, 2)
	items, ok := evaluation.Values["items"].([]interface{})
	require.True(t, ok)
	require.Len(t, items, 1)
	item, ok := items[0].(map[interface{}]interface{})
	require.True(t, ok)
	require.Equal(t, "https://example.oast.fun/a", item["url"])
	require.Equal(t, []interface{}{"https://example.oast.fun/b"}, item["nested"])
	require.NotContains(t, evaluation.Values["label"], "{{")
}
