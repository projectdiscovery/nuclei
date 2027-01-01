package variables

import (
	"fmt"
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

// TestFunctionlessExpressionWithBraceInStringIsRuntime covers a value whose
// expression has no helper call and holds a brace in a string literal. It reads
// a runtime value, so it is evaluated per request instead of kept as written.
func TestFunctionlessExpressionWithBraceInStringIsRuntime(t *testing.T) {
	variables := decodeVariables(t, `
variables:
  host: "{{Host}}"
  url: "{{host + '/?q={}'}}"
  a: "{{Host}}"
  flag: "{{a == '}'}}"
`)

	runtime := variables.runtimeDependent()
	require.True(t, runtime["url"])
	require.True(t, runtime["flag"])
	require.NotContains(t, variables.staticValues, "url")
	require.NotContains(t, variables.staticValues, "flag")

	got := variables.Evaluate(map[string]interface{}{"Host": "example.com"})
	require.Equal(t, "example.com/?q={}", got["url"])
	require.Equal(t, "false", got["flag"])
}

// TestStaticValuesOnlyDropThoseReadingOverriddenVariable covers an overridden
// variable: static values that read it, directly or through another variable,
// are evaluated again while unrelated static values keep their decoded value.
func TestStaticValuesOnlyDropThoseReadingOverriddenVariable(t *testing.T) {
	variables := decodeVariables(t, `
variables:
  scheme: "https"
  base: "{{scheme}}://api.example.com"
  label: "{{base}}/label"
  fixed: "constant"
  fixed_label: "{{fixed}}-label"
  target: "{{Host}}/api"
`)

	require.Equal(t, map[string]interface{}{
		"scheme":      "https",
		"base":        "https://api.example.com",
		"label":       "https://api.example.com/label",
		"fixed":       "constant",
		"fixed_label": "constant-label",
	}, variables.staticValues)

	scope := NewScope().AddData(map[string]interface{}{
		"scheme": "http",
		"Host":   "one.example",
	})
	require.Equal(t, map[string]interface{}{
		"scheme":      "https",
		"fixed":       "constant",
		"fixed_label": "constant-label",
	}, variables.keptStaticValues(scope.overriddenVariableKeys(variables)), "only static values reading the override are dropped")

	got := variables.EvaluateScope(scope).Values

	require.Equal(t, "http", got["scheme"])
	require.Equal(t, "http://api.example.com", got["base"], "a value reading the overridden variable must change")
	require.Equal(t, "http://api.example.com/label", got["label"], "a value reading it through another variable must change")
	require.Equal(t, "constant", got["fixed"], "an unrelated static value must stay")
	require.Equal(t, "constant-label", got["fixed_label"], "an unrelated static value read through another variable must stay")
	require.Equal(t, "one.example/api", got["target"])
}

// TestScopeTemplateValueReuseRule covers a scope-held template value: a value
// that reads only declared variables and helpers is reused, while a callback,
// a value that reads a target name, and a value whose input is overridden are
// evaluated again.
func TestScopeTemplateValueReuseRule(t *testing.T) {
	var helperCalls int
	withVariableTestHelperFunction(t, "reuse_sequence", func(args ...interface{}) (interface{}, error) {
		helperCalls++
		return fmt.Sprintf("name-%d", helperCalls), nil
	})

	variables := decodeVariables(t, `
variables:
  fname: "{{reuse_sequence()}}"
  label: "{{fname}}-label"
  callback: "{{interactsh-url}}"
  target: "{{Host}}/{{fname}}"
  scheme: "https"
  endpoint: "{{scheme}}://api.example.com"
`)

	source := &variableTestURLSource{}
	initial := variables.EvaluateWithInteractshScope(NewScope().AddData(map[string]interface{}{
		"Host": "one.example",
	}), source)
	require.Equal(t, "name-1", initial.Values["fname"])
	require.Equal(t, "name-1-label", initial.Values["label"])
	require.Equal(t, "one.example/name-1", initial.Values["target"])
	require.Equal(t, "https://api.example.com", initial.Values["endpoint"])
	require.Equal(t, 1, helperCalls)
	require.Equal(t, 1, source.calls)

	scope := NewScope().
		AddTemplate(initial.TemplateValues).
		AddData(map[string]interface{}{
			"Host":   "two.example",
			"scheme": "http",
		})

	next := variables.EvaluateWithInteractshScope(scope, source)
	require.Equal(t, "name-1", next.Values["fname"], "a helper-only template value is reused")
	require.Equal(t, "name-1-label", next.Values["label"], "a value reading a reused value is reused")
	require.Equal(t, 1, helperCalls, "a reused template value must not evaluate its helper again")
	require.Equal(t, "two.example/name-1", next.Values["target"], "a value reading a target name is evaluated again")
	require.Equal(t, "http://api.example.com", next.Values["endpoint"], "a value whose input is overridden is evaluated again")
	require.Equal(t, 2, source.calls, "a callback variable allocates on every evaluation")
}

// TestScopeTemplateValueWithMarkerIsNotReused covers a stored template value
// that still has a marker: it cannot be reused even when the variable reads
// only helpers, so the helper runs again to finish the value.
func TestScopeTemplateValueWithMarkerIsNotReused(t *testing.T) {
	var helperCalls int
	withVariableTestHelperFunction(t, "reuse_marker_sequence", func(args ...interface{}) (interface{}, error) {
		helperCalls++
		return fmt.Sprintf("name-%d", helperCalls), nil
	})

	variables := decodeVariables(t, `
variables:
  fname: "{{reuse_marker_sequence()}}"
  callback: "{{interactsh-url}}"
`)

	got := variables.EvaluateScope(NewScope().AddTemplate(map[string]interface{}{
		"fname": "{{reuse_marker_sequence()}}",
	}).AddData(map[string]interface{}{
		"callback": "callback-value",
	})).Values

	require.Equal(t, "name-1", got["fname"])
	require.Equal(t, 1, helperCalls, "a stored value with a marker is evaluated again")
}

func BenchmarkEvaluateLazyTemplate(b *testing.B) {
	variables := decodeVariables(b, `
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

// TestUnreadableMarkerIsNotStatic covers a value that holds a marker the marker
// scan stops short of. The renderer still evaluates the whole marker, so the
// value is not proof of a fixed value: keeping it would freeze the helper call
// in it at decode time and every request would reuse that one answer.
func TestUnreadableMarkerIsNotStatic(t *testing.T) {
	const value = `{{concat('}a}}b}}c}}d}}e}}f}}g}}h}}i}}', unix_time())}}`

	variables := decodeVariables(t, `
variables:
  stamp: "{{concat('}a}}b}}c}}d}}e}}f}}g}}h}}i}}', unix_time())}}"
  target: "{{Host}}/api"
`)

	require.True(t, variables.LazyEval, "a value that reads the scan is evaluated for every request")

	runtime := variables.runtimeDependent()
	require.True(t, runtime["stamp"], "a marker the scan cannot read is not a fixed value")
	require.NotContains(t, variables.staticValues, "stamp")

	got := variables.Evaluate(map[string]interface{}{"Host": "example.com"})
	require.NotEqual(t, value, got["stamp"], "the renderer evaluates the whole marker")
	require.Equal(t, "example.com/api", got["target"])
}

// TestLoneBraceAndSpaceKeysAreNotStatic covers two keys the renderer resolves
// although they do not look like identifiers: one holding a lone closing brace,
// and a standalone space. A value that reads either is not a fixed value, so
// keeping the decode-time result would freeze what the renderer still resolves.
func TestLoneBraceAndSpaceKeysAreNotStatic(t *testing.T) {
	variables := decodeVariables(t, `
variables:
  "foo}bar": "{{Host}}"
  alias: "{{foo}bar}}"
  " ": "{{Host}}"
  spaced: "§ §"
`)

	runtime := variables.runtimeDependent()
	require.True(t, runtime["alias"], "a key holding a lone } is still read by the renderer")
	require.True(t, runtime["spaced"], "a standalone space key is still read by the renderer")
	require.NotContains(t, variables.staticValues, "alias")
	require.NotContains(t, variables.staticValues, "spaced")

	got := variables.Evaluate(map[string]interface{}{"Host": "example.com"})
	require.Equal(t, "example.com", got["alias"])
	require.Equal(t, "example.com", got["spaced"])
}

// TestRuntimeDependentUsesSelfAwareReferences covers a hyphenated value that
// names itself with one operand from the scan: its operands are runtime edges,
// so the value is not kept as a static marker.
func TestRuntimeDependentUsesSelfAwareReferences(t *testing.T) {
	variables := decodeVariables(t, `
variables:
  a: "{{Port}}"
  b: "2"
  a-b: "{{a-b}}"
`)

	require.Equal(t, []string{"a", "b", "a-b"}, variables.evalOrder)

	runtime := variables.runtimeDependent()
	require.True(t, runtime["a"])
	require.False(t, runtime["b"])
	require.True(t, runtime["a-b"])
	require.NotContains(t, variables.staticValues, "a-b")
	require.Contains(t, variables.staticValues, "b")

	got := variables.Evaluate(map[string]interface{}{"Port": "80"})
	require.Equal(t, "80", got["a"])
	require.Equal(t, "2", got["b"])
}
