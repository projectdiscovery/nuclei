package variables

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/utils/yaml"
)

type orderedTemplate struct {
	Variables Variable `yaml:"variables"`
}

func decodeVariables(t testing.TB, source string) *Variable {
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

// TestEvaluateResolvesHyphenatedReferenceWithTokenNames covers a declared
// hyphenated key whose pieces are also declared keys: the full key is the
// dependency, not a false cycle through the piece names.
func TestEvaluateResolvesHyphenatedReferenceWithTokenNames(t *testing.T) {
	variables := decodeVariables(t, `
variables:
  token: "{{header}}"
  header: "{{x-csrf-token}}"
  "x-csrf-token": "value"
`)

	got := variables.Evaluate(map[string]interface{}{})
	require.Equal(t, "value", got["token"])
	require.Equal(t, "value", got["header"])
	require.Equal(t, "value", got["x-csrf-token"])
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
	variables := decodeVariables(b, `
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

// TestEvaluateKeepsHelperOverForwardReference covers a value that reads another
// variable through a helper: the order is worked out from the values as
// written, before the eager evaluation replaces them, so the helper is not lost.
func TestEvaluateKeepsHelperOverForwardReference(t *testing.T) {
	variables := decodeVariables(t, `
variables:
  digest: "{{md5(alias)}}"
  alias: "{{secret}}"
  secret: "value"
`)

	got := variables.Evaluate(map[string]interface{}{})
	require.Equal(t, "value", got["alias"])
	require.Equal(t, "2063c1608d6e0baf80249c42e2be5804", got["digest"], "md5 of the resolved alias")
}

// TestEvaluateKeepsComparisonOverForwardReference covers a value that compares
// another variable: the comparison is not replaced by its unrendered result.
func TestEvaluateKeepsComparisonOverForwardReference(t *testing.T) {
	variables := decodeVariables(t, `
variables:
  pending: "{{last}}"
  check: "{{pending == 'value'}}"
  last: "value"
`)

	got := variables.Evaluate(map[string]interface{}{})
	require.Equal(t, "value", got["pending"])
	require.Equal(t, "true", got["check"])
}

// TestEvaluateResolvesNestedMarkerForwardReferences covers variables read
// through a marker nested in a helper argument: the variable written later runs
// first so the nested marker has its value.
func TestEvaluateResolvesNestedMarkerForwardReferences(t *testing.T) {
	variables := decodeVariables(t, `
variables:
  digest: "{{md5('{{alias}}')}}"
  check: "{{contains(body, '{{needle}}')}}"
  alias: "value"
  body: "foo bar"
  needle: "foo"
`)

	got := variables.Evaluate(map[string]interface{}{})
	require.Equal(t, "2063c1608d6e0baf80249c42e2be5804", got["digest"], "md5 of the nested alias")
	require.Equal(t, "true", got["check"], "body contains the nested needle")
}

// TestEvaluateResolvesQuotedNumericKey covers a key that is not an identifier:
// the marker names it exactly, so the value it reads is evaluated first.
func TestEvaluateResolvesQuotedNumericKey(t *testing.T) {
	variables := decodeVariables(t, `
variables:
  first: "{{123}}-tail"
  "123": "value"
`)

	got := variables.Evaluate(map[string]interface{}{})
	require.Equal(t, "value-tail", got["first"])
}

// TestEvaluateResolvesHyphenatedKey covers a declared key that holds a hyphen:
// the marker names the key exactly, even though the expression parser reads the
// hyphen as a subtraction.
func TestEvaluateResolvesHyphenatedKey(t *testing.T) {
	variables := decodeVariables(t, `
variables:
  first: "{{user-token}}-tail"
  "user-token": "{{Host}}"
`)

	got := variables.Evaluate(map[string]interface{}{"Host": "example.com"})
	require.Equal(t, "example.com-tail", got["first"])
}

// TestEvaluateResolvesRuntimeHyphenatedKey covers a key that is not declared in
// the template but arrives with the runtime data, such as an extracted
// x-csrf-token. The marker names that key, so the expression parser reading the
// hyphens as subtraction must not make a declared key of the same spelling a
// dependency: that closes a cycle and leaves the value unresolved.
func TestEvaluateResolvesRuntimeHyphenatedKey(t *testing.T) {
	variables := decodeVariables(t, `
variables:
  alias: "{{header}}"
  header: "{{x-csrf-token}}-{{Host}}"
  token: "{{alias}}"
`)

	got := variables.Evaluate(map[string]interface{}{"Host": "example.com", "x-csrf-token": "value"})
	require.Equal(t, "value-example.com", got["alias"])
}

// TestCloneKeepsEvaluationOrder covers a cloned Variable, which the template
// cache hands out: the clone evaluates in the same order as the original.
func TestCloneKeepsEvaluationOrder(t *testing.T) {
	variables := decodeVariables(t, `
variables:
  first: "{{second}}-tail"
  second: "{{Host}}"
`)

	clone := variables.CloneWith(func(_ string, value interface{}) interface{} { return value })
	require.Equal(t, variables.evalOrder, clone.evalOrder)

	got := clone.Evaluate(map[string]interface{}{"Host": "example.com"})
	require.Equal(t, "example.com-tail", got["first"])
}

// TestEvaluateNestedMarkerReadsLaterVariable covers a value that reads another
// variable through a marker inside a helper's string argument. The dependency is
// inside the outer marker's own text, so missing it evaluates the value first and
// leaves the unresolved marker where the value belongs.
func TestEvaluateNestedMarkerReadsLaterVariable(t *testing.T) {
	variables := decodeVariables(t, `
variables:
  outer: "{{to_upper('{{second}}')}}"
  second: "value"
`)

	got := variables.Evaluate(map[string]interface{}{})
	require.Equal(t, "VALUE", got["outer"], "the helper reads the value of second")
}

// TestEvaluateResolvesSectionMarkerAfterText covers a section marker that follows
// text: the delimiter that opens the second marker is the one that closed the
// first, so the text between them must not make the scan skip it.
func TestEvaluateResolvesSectionMarkerAfterText(t *testing.T) {
	variables := decodeVariables(t, `
variables:
  first: "§known§ §second§-tail"
  known: prefix
  second: "{{Host}}"
`)

	got := variables.Evaluate(map[string]interface{}{"Host": "example.com"})
	require.Equal(t, "prefix example.com-tail", got["first"])
}

// TestEvaluateResolvesSectionKeyWithSpace covers a declared key that holds a
// space: the renderer looks it up like any other key.
func TestEvaluateResolvesSectionKeyWithSpace(t *testing.T) {
	variables := decodeVariables(t, `
variables:
  first: "§a b§-tail"
  "a b": "{{Host}}"
`)

	got := variables.Evaluate(map[string]interface{}{"Host": "example.com"})
	require.Equal(t, "example.com-tail", got["first"])
}

// TestEvaluateSectionMarkersSeparatedBySpace covers two markers separated by a
// space with a declared " " key. The space is text between the markers, not a
// name, so reading it as one would close a cycle that does not exist.
func TestEvaluateSectionMarkersSeparatedBySpace(t *testing.T) {
	variables := decodeVariables(t, `
variables:
  alias: "{{first}}"
  first: "§known§ §known§"
  known: "{{Host}}"
  " ": "{{alias}}"
`)

	got := variables.Evaluate(map[string]interface{}{"Host": "example.com"})
	require.Equal(t, "example.com example.com", got["first"])
	require.Equal(t, "example.com example.com", got["alias"])
}

func TestEvaluateOrdersQuotedPlaceholderRead(t *testing.T) {
	variables := decodeVariables(t, `
variables:
  result: "{{concat('{{sample-key}}', '')}}"
  "sample-key": "value"
`)
	require.Equal(t, "value", variables.Evaluate(nil)["result"])
}

// TestEvaluateDoesNotOrderOnArrayContents covers a variable that reads the length
// of an array whose own contents read that variable. The array's contents are
// data rather than a value rendered at its own turn, so they are not a dependency
// and the length still evaluates.
func TestEvaluateDoesNotOrderOnArrayContents(t *testing.T) {
	variables := decodeVariables(t, `
variables:
  alias: "{{len(items)}}"
  items:
    - "{{alias}}"
`)

	got := variables.Evaluate(map[string]interface{}{})
	require.Equal(t, "1", got["alias"])
}

// TestEvaluateOrdersOnAnExpressionThatNamesItsOwnVariable covers a variable whose
// key is the expression its value holds: the marker names the variable itself, so
// it is not a plain placeholder, and the names the expression reads still order it.
func TestEvaluateOrdersOnAnExpressionThatNamesItsOwnVariable(t *testing.T) {
	variables := decodeVariables(t, `
variables:
  "to_upper(name)": "{{to_upper(name)}}"
  name: alice
`)

	got := variables.Evaluate(map[string]interface{}{})
	require.Equal(t, "ALICE", got["to_upper(name)"])
}

// TestSetRebuildsOrderForAValueThatWasAlreadyThere covers a value set over one
// the template declared. The replacement can name a variable the value it
// replaces did not read, so the order has to be rebuilt for it as well: with the
// order recorded from the decoded values, b is visited before the a it now reads
// and stays as written.
func TestSetRebuildsOrderForAValueThatWasAlreadyThere(t *testing.T) {
	data := `
a: "{{b}}"
b: old
runtime: "{{Host}}"
`
	variables := Variable{LazyEval: true}
	require.NoError(t, yaml.Unmarshal([]byte(data), &variables))

	// A scan reads the values before anything sets one, which is where the order
	// is recorded.
	variables.Evaluate(map[string]interface{}{"Host": "example.com"})

	variables.Set("a", "new")
	variables.Set("b", "{{a}}-b")

	got := variables.Evaluate(map[string]interface{}{"Host": "example.com"})
	require.Equal(t, "new", got["a"])
	require.Equal(t, "new-b", got["b"], "a value set afterwards is evaluated after what it reads")
}

// TestEvaluateResolvesKeyWithABraceAndASpace covers a declared key that holds a
// lone closing brace and a space. The plain-name reading keeps such a key as a
// dependency, so the value that reads it is ordered after it rather than cached
// with the literal text.
func TestEvaluateResolvesKeyWithABraceAndASpace(t *testing.T) {
	variables := decodeVariables(t, `
variables:
  alias: "{{header}}"
  header: "{{foo} bar}}"
  "foo} bar": "{{Host}}"
`)

	got := variables.Evaluate(map[string]interface{}{"Host": "example.com"})
	require.Equal(t, "example.com", got["alias"])
}

// A map-valued variable is not carried as data: both evaluation paths keep only
// a []interface{} and render the rest through types.ToString, so a marker inside
// a map names another variable and the variable it names has to be evaluated
// first.
// TestOrderPutsAHyphenatedValueThatNamesItselfAfterItsOperands covers a key
// spelled with a hyphen whose value names that same key. The marker is not a
// plain placeholder: while the value is evaluated its exact key is missing, so
// the renderer reads it as the expression the text parses to, a - b, and a and
// b have to be there first. Ordering it on its own name puts it first and the
// operands are never seen.
func TestOrderPutsAHyphenatedValueThatNamesItselfAfterItsOperands(t *testing.T) {
	variables := decodeVariables(t, `
variables:
  "a-b": "{{a-b}}"
  a: "5"
  b: "2"
`)

	require.Equal(t, []string{"a", "b", "a-b"}, variables.orderByReference(),
		"a hyphenated value that names itself is ordered after its operands")
}

func TestOrderPutsTheVariableAMapValueNamesFirst(t *testing.T) {
	// Set directly rather than through YAML: decoding a nested mapping into a
	// variable stringifies it, and the value here has to stay a map.
	variables := decodeVariables(t, `
variables:
  first: "placeholder"
`)
	variables.Set("first", map[string]interface{}{"key": "{{second}}-tail"})
	variables.Set("second", "value")

	require.Equal(t, []string{"second", "first"}, variables.orderByReference(),
		"a map value is rendered, so the variable it names comes first")
}

// TestEvaluateOrdersOnArrayContentsUnlessItCycles covers the two ways a
// reference inside an array is read. Array contents are rendered when the
// variable is evaluated, so a marker inside one orders the variable that holds
// it. When that would close a cycle with a value that reads the array, the edge
// from the contents is the one dropped, because the contents are data while the
// value that reads the array is a plain string the template names.
func TestEvaluateOrdersOnArrayContentsUnlessItCycles(t *testing.T) {
	ordered := decodeVariables(t, `
variables:
  items:
    - "{{name}}"
  name: "alice"
`)

	require.Equal(t, []string{"name", "items"}, ordered.evalOrder)

	got := ordered.Evaluate(map[string]interface{}{})
	require.Equal(t, []interface{}{"alice"}, got["items"])

	cycled := decodeVariables(t, `
variables:
  alias: "{{len(items)}}"
  items:
    - "{{alias}}"
`)

	require.Equal(t, []string{"items", "alias"}, cycled.evalOrder)

	evaluated := cycled.Evaluate(map[string]interface{}{})
	require.Equal(t, "1", evaluated["alias"])
}

// TestScopeSuppliedSelfKeyResolvesDependents covers a hyphenated value that
// names itself when the scope supplies that exact key: the supplied key
// resolves by lookup, so its operand edges are not a cycle and dependents still
// resolve it.
func TestScopeSuppliedSelfKeyResolvesDependents(t *testing.T) {
	variables := decodeVariables(t, `
variables:
  alias: "{{first}}"
  first: "{{a-b}}"
  a-b: "{{a-b}}"
  a: "{{alias}}"
  b: "2"
`)

	require.Equal(t, []string{"b", "a-b", "first", "alias", "a"}, variables.evalOrder)

	got := variables.EvaluateScope(NewScope().AddData(map[string]interface{}{"a-b": "saved"})).Values
	require.Equal(t, "saved", got["alias"])
	require.Equal(t, "saved", got["first"])
	require.Equal(t, "saved", got["a-b"])
	require.Equal(t, "saved", got["a"])
	require.Equal(t, "2", got["b"])
}

// TestScopeSuppliedKeyResolvesNestedSelfMarker covers a value that holds its own
// key in a nested marker inside a helper call: with the scope supplying that
// key, the nested marker resolves by lookup and the dependents get the supplied
// value.
func TestScopeSuppliedKeyResolvesNestedSelfMarker(t *testing.T) {
	variables := decodeVariables(t, `
variables:
  alias: "{{first}}"
  first: "{{a-b}}"
  a-b: "{{concat('{{a-b}}', '-x')}}"
  a: "{{alias}}"
  b: "2"
`)

	require.Equal(t, []string{"a-b", "b", "first", "alias", "a"}, variables.evalOrder)

	got := variables.EvaluateScope(NewScope().AddData(map[string]interface{}{"a-b": "saved"})).Values
	require.Equal(t, "saved", got["alias"])
	require.Equal(t, "saved", got["first"])
	require.Equal(t, "saved", got["a-b"])
	require.Equal(t, "saved", got["a"])
	require.Equal(t, "2", got["b"])
}

// TestEvaluateResolvesHelperOutputMarker covers a value whose helper builds a
// marker string: eager decoding stores the marker the helper produced, not the
// helper source again, so a later evaluation resolves it from the scope.
func TestEvaluateResolvesHelperOutputMarker(t *testing.T) {
	variables := decodeVariables(t, `
variables:
  foo: "bar"
  x: "{{concat('{{', 'foo', '}}')}}"
  y: "{{x}}-z"
`)

	got := variables.Evaluate(map[string]interface{}{})
	require.Equal(t, "bar", got["x"])
	require.Equal(t, "bar-z", got["y"])

	scoped := variables.Evaluate(map[string]interface{}{"foo": "runtime"})
	require.Equal(t, "runtime", scoped["x"])
	require.Equal(t, "runtime-z", scoped["y"])
}

// TestEvaluateResolvesHelperOverRuntimeNestedMarker covers a helper whose
// string argument holds a marker supplied only at evaluation time: eager
// decoding keeps the written helper so the later evaluation sees the value
// instead of the marker the helper returned.
func TestEvaluateResolvesHelperOverRuntimeNestedMarker(t *testing.T) {
	runtime := decodeVariables(t, `
variables:
  outer: "{{to_upper('{{missing}}')}}"
`)

	got := runtime.Evaluate(map[string]interface{}{"missing": "alice"})
	require.Equal(t, "ALICE", got["outer"])

	scoped := decodeVariables(t, `
variables:
  x: "{{to_upper('{{name}}')}}"
`)

	got = scoped.EvaluateScope(NewScope().AddData(map[string]interface{}{"name": "alice"})).Values
	require.Equal(t, "ALICE", got["x"])
}

// TestOrderIncludesMapKeys covers a top-level map value whose key names another
// variable: both evaluation paths stringify the whole map, so the key is a
// dependency and the variable it names comes first.
func TestOrderIncludesMapKeys(t *testing.T) {
	for name, value := range map[string]interface{}{
		"string map":    map[string]interface{}{"{{second}}": "v"},
		"interface map": map[interface{}]interface{}{"{{second}}": "v"},
	} {
		t.Run(name, func(t *testing.T) {
			variables := decodeVariables(t, `
variables:
  first: "placeholder"
`)
			variables.Set("first", value)
			variables.Set("second", "value")

			require.Equal(t, []string{"second", "first"}, variables.orderByReference())

			got := variables.Evaluate(map[string]interface{}{})
			require.Equal(t, "map[value:v]", got["first"])
		})
	}
}

// TestArrayDependencyOutsideCycleIsKept covers an array edge that is not part of
// the cycle between another array and the length it reads: only the cyclic array
// edge is dropped, so the array that reads a later string still renders after
// it.
func TestArrayDependencyOutsideCycleIsKept(t *testing.T) {
	variables := decodeVariables(t, `
variables:
  other: ["{{after}}"]
  after: "{{alias}}-tail"
  alias: "{{len(items)}}"
  items: ["{{alias}}"]
`)

	require.Equal(t, []string{"items", "alias", "after", "other"}, variables.evalOrder)

	got := variables.Evaluate(map[string]interface{}{})
	require.Equal(t, "1", got["alias"])
	require.Equal(t, "1-tail", got["after"])
	require.Equal(t, []interface{}{"1-tail"}, got["other"])
}
