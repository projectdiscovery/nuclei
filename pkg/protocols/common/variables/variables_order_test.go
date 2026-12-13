package variables

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/utils/yaml"
)

type orderedTemplate struct {
	Variables Variable `yaml:"variables"`
}

func decodeVariables(t *testing.T, source string) *Variable {
	t.Helper()

	var template orderedTemplate
	require.NoError(t, yaml.Unmarshal([]byte(source), &template))

	return &template.Variables
}

// TestEvaluateResolvesForwardReference covers a value that names a variable
// written after it: the variable is evaluated first, so the value resolves.
func TestEvaluateResolvesForwardReference(t *testing.T) {
	variables := decodeVariables(t, `
variables:
  first: "{{second}}-tail"
  second: "value"
`)

	got := variables.Evaluate(map[string]interface{}{})
	require.Equal(t, "value-tail", got["first"])
	require.Equal(t, "value", got["second"])
}

// TestEvaluateResolvesReferenceChain covers a chain written in reverse: every
// value resolves, however the three were ordered.
func TestEvaluateResolvesReferenceChain(t *testing.T) {
	variables := decodeVariables(t, `
variables:
  third: "{{second}}-c"
  second: "{{first}}-b"
  first: "a"
`)

	got := variables.Evaluate(map[string]interface{}{})
	require.Equal(t, "a", got["first"])
	require.Equal(t, "a-b", got["second"])
	require.Equal(t, "a-b-c", got["third"])
}

// TestEvaluateResolvesExpressionReference covers a value that reads another
// variable inside an expression.
func TestEvaluateResolvesExpressionReference(t *testing.T) {
	variables := decodeVariables(t, `
variables:
  digest: "{{md5(secret)}}"
  secret: "value"
`)

	got := variables.Evaluate(map[string]interface{}{})
	require.Equal(t, "2063c1608d6e0baf80249c42e2be5804", got["digest"])
}

// TestEvaluateResolvesSectionMarkerReference covers a value that names another
// variable with a section marker.
func TestEvaluateResolvesSectionMarkerReference(t *testing.T) {
	variables := decodeVariables(t, `
variables:
  first: "§second§-tail"
  second: "value"
`)

	got := variables.Evaluate(map[string]interface{}{})
	require.Equal(t, "value-tail", got["first"])
}

// TestEvaluateKeepsCycle covers values that read each other: the evaluation
// ends, and every value stays as written.
func TestEvaluateKeepsCycle(t *testing.T) {
	variables := decodeVariables(t, `
variables:
  first: "{{second}}"
  second: "{{first}}"
`)

	got := variables.Evaluate(map[string]interface{}{})
	require.Equal(t, "{{second}}", got["first"])
	require.Equal(t, "{{second}}", got["second"])
}

// TestEvaluateReadsRuntimeValues covers a value that reads a payload or a CLI
// variable: it is not a template variable, so the order leaves it alone.
func TestEvaluateReadsRuntimeValues(t *testing.T) {
	variables := decodeVariables(t, `
variables:
  target: "https://{{Host}}/{{Path}}"
`)

	got := variables.Evaluate(map[string]interface{}{"Host": "example.com", "Path": "api"})
	require.Equal(t, "https://example.com/api", got["target"])
}

// TestEvaluateOrderKeepsWrittenOrderWhenIndependent covers variables that do
// not read each other: they are evaluated in the order they were written, as
// before.
func TestEvaluateOrderKeepsWrittenOrderWhenIndependent(t *testing.T) {
	variables := decodeVariables(t, `
variables:
  first: "one"
  second: "two"
  third: "three"
`)

	require.Equal(t, []string{"first", "second", "third"}, variables.evalOrder)
}

// TestEvaluateOrderWithLazyVariables covers the lazy path: the order is
// recorded there too, so a lazy template resolves a forward reference on every
// request.
func TestEvaluateOrderWithLazyVariables(t *testing.T) {
	variables := decodeVariables(t, `
variables:
  first: "{{second}}-tail"
  second: "{{Host}}"
`)
	require.True(t, variables.LazyEval, "a value that reads a runtime variable is lazy")

	got := variables.Evaluate(map[string]interface{}{"Host": "example.com"})
	require.Equal(t, "example.com-tail", got["first"])
	require.Equal(t, "example.com", got["second"])
}

func BenchmarkEvaluateParsedTemplate(b *testing.B) {
	variables := decodeVariables(&testing.T{}, `
variables:
  first: "{{second}}-tail"
  second: "value"
`)

	values := map[string]interface{}{"Host": "example.com", "Path": "/api"}

	b.ReportAllocs()
	for b.Loop() {
		_ = variables.Evaluate(values)
	}
}
