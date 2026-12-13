package variables

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestStaticVariableIsEvaluatedOnce covers a value that reads only other
// variables: it is evaluated when the template is decoded, and the request path
// reuses it.
func TestStaticVariableIsEvaluatedOnce(t *testing.T) {
	variables := decodeVariables(t, `
variables:
  scheme: "https"
  base: "{{scheme}}://api.example.com"
  target: "{{Host}}/{{base}}"
`)

	require.Equal(t, map[string]bool{"scheme": false, "base": false, "target": true}, variables.runtimeDependent())
	require.Equal(t, map[string]interface{}{"scheme": "https", "base": "https://api.example.com"}, variables.staticValues)

	got := variables.Evaluate(map[string]interface{}{"Host": "one.example"})
	require.Equal(t, "https://api.example.com", got["base"])
	require.Equal(t, "one.example/https://api.example.com", got["target"])

	again := variables.Evaluate(map[string]interface{}{"Host": "two.example"})
	require.Equal(t, "two.example/https://api.example.com", again["target"])
}

// TestHelperCallIsNotStatic covers a value that calls a helper: a helper can
// read state that only exists while a scan runs, so the value is evaluated for
// every request and never kept.
func TestHelperCallIsNotStatic(t *testing.T) {
	variables := decodeVariables(t, `
variables:
  digest: "{{md5(secret)}}"
  secret: "value"
  target: "{{Host}}/api"
`)

	runtime := variables.runtimeDependent()
	require.True(t, runtime["digest"], "a helper call is not a fixed value")
	require.False(t, runtime["secret"])
	require.NotContains(t, variables.staticValues, "digest")

	got := variables.Evaluate(map[string]interface{}{"Host": "example.com"})
	require.Equal(t, "2063c1608d6e0baf80249c42e2be5804", got["digest"])
}

// TestStaticVariableFeedsRuntimeVariable covers a value that reads the scan and
// another value that does not: the static one is already resolved when the
// runtime one is evaluated.
func TestStaticVariableFeedsRuntimeVariable(t *testing.T) {
	variables := decodeVariables(t, `
variables:
  scheme: "https"
  target: "{{scheme}}://{{Host}}"
`)

	got := variables.Evaluate(map[string]interface{}{"Host": "example.com"})
	require.Equal(t, "https", got["scheme"])
	require.Equal(t, "https://example.com", got["target"])
}

// TestRuntimeDependentCoversTransitiveReads covers the classification: a value
// that reads a value that reads the scan depends on the scan too.
func TestRuntimeDependentCoversTransitiveReads(t *testing.T) {
	variables := decodeVariables(t, `
variables:
  host: "{{Host}}"
  url: "{{host}}/api"
  name: "constant"
  label: "{{name}}-label"
`)

	runtime := variables.runtimeDependent()
	require.True(t, runtime["host"])
	require.True(t, runtime["url"], "a value that reads a runtime value depends on the scan")
	require.False(t, runtime["name"])
	require.False(t, runtime["label"])
}

func BenchmarkEvaluateLazyTemplate(b *testing.B) {
	variables := decodeVariables(&testing.T{}, `
variables:
  scheme: "https"
  base: "{{scheme}}://api.example.com"
  version: "v1"
  path: "{{base}}/{{version}}"
  target: "{{Host}}/{{path}}"
  query: "?q={{Host}}"
`)

	values := map[string]interface{}{"Host": "example.com"}

	b.ReportAllocs()
	for b.Loop() {
		_ = variables.Evaluate(values)
	}
}

// TestCloneKeepsStaticValues covers a cloned Variable: the cache hands out
// clones, and a clone that forgot which values are static would evaluate them
// again on every use.
func TestCloneKeepsStaticValues(t *testing.T) {
	variables := decodeVariables(t, `
variables:
  base: "value"
  label: "{{base}}-label"
`)

	clone := variables.CloneWith(func(_ string, value interface{}) interface{} { return value })
	require.Equal(t, variables.staticValues, clone.staticValues)
	require.Contains(t, clone.staticValues, "label")
}
