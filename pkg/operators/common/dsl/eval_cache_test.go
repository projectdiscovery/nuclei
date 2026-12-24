package dsl

import (
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/projectdiscovery/govaluate"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

func compileForTest(t *testing.T, source string) *govaluate.EvaluableExpression {
	t.Helper()

	compiled, err := govaluate.NewEvaluableExpressionWithFunctions(source, HelperFunctions)
	require.NoError(t, err)

	return compiled
}

// TestEvalWithContextKeepsOneBoundParse covers an expression that calls a
// network helper: the parse against the scan's helper set is made once and
// reused, so a matcher does not clone the registry and re-parse per request.
func TestEvalWithContextKeepsOneBoundParse(t *testing.T) {
	options := &types.Options{RestrictLocalNetworkAccess: true}
	compiled := compileForTest(t, `resolve('example.com')`)

	_, firstErr := EvalWithContext(compiled, nil, &EvalContext{Options: options})
	require.Error(t, firstErr, "the restricted scan refuses the helper")

	cached, ok := boundExpressions.load(boundExpressionKey{helperBinding: helperBinding{options: options}, source: compiled.String()})
	require.True(t, ok, "the bound parse should be kept for the scan")

	_, secondErr := EvalWithContext(compiled, nil, &EvalContext{Options: options})
	require.EqualError(t, secondErr, firstErr.Error())

	again, ok := boundExpressions.load(boundExpressionKey{helperBinding: helperBinding{options: options}, source: compiled.String()})
	require.True(t, ok)
	require.Same(t, cached, again, "the same parse should be reused")
}

// TestBoundHelperFunctionsArePerScan covers the helper set: each scan gets its
// own, bound to its authority, and asking again returns the same one.
func TestBoundHelperFunctionsArePerScan(t *testing.T) {
	first := &types.Options{RestrictLocalNetworkAccess: true}
	second := &types.Options{RestrictLocalNetworkAccess: false}

	firstSet := boundHelperFunctions(helperBinding{options: first})
	require.Equal(t, reflect.ValueOf(firstSet).Pointer(), reflect.ValueOf(boundHelperFunctions(helperBinding{options: first})).Pointer(), "one scan keeps one helper set")
	require.NotEqual(t, reflect.ValueOf(firstSet).Pointer(), reflect.ValueOf(boundHelperFunctions(helperBinding{options: second})).Pointer(), "a second scan gets its own helper set")

	for _, name := range []string{"resolve", "public_ip", "publicip", "jarm"} {
		require.Contains(t, firstSet, name)
	}

	// The bound set still carries every other helper.
	require.Contains(t, firstSet, "to_lower")
	// The alias is bound to the same helper: both answer with the same refusal.
	_, aliasedErr := firstSet["publicip"]()
	_, namedErr := firstSet["public_ip"]()
	require.EqualError(t, aliasedErr, namedErr.Error())
}

// TestHasNetworkHelperMatchesRegexp covers the cached answer: it must match the
// check it replaces, including a helper name inside a quoted string.
func TestHasNetworkHelperMatchesRegexp(t *testing.T) {
	for _, source := range []string{
		"resolve('example.com')",
		"public_ip()",
		"jarm('example.com:443')",
		"contains(resolve(host), '127.0.0.1')",
		"contains(body, 'resolve(')",
		`contains(body, "public_ip(")`,
		"status_code == 200",
		"myresolve('x')",
		"resolver('x')",
		"",
	} {
		answer := hasNetworkHelper(source)
		require.Equal(t, networkHelperCall.MatchString(stripQuotedStrings(source)), answer, "hasNetworkHelper(%q)", source)
		require.Equal(t, answer, hasNetworkHelper(source), "the cached answer must match")
	}
}

// TestEvalWithContextConcurrent covers a scan that evaluates the same network
// expression from several goroutines: they share one bound parse.
func TestEvalWithContextConcurrent(t *testing.T) {
	options := &types.Options{RestrictLocalNetworkAccess: true}
	compiled := compileForTest(t, `resolve('example.com')`)

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 50 {
				_, err := EvalWithContext(compiled, nil, &EvalContext{Options: options})
				if err == nil {
					t.Error("the restricted scan must refuse the helper")
					return
				}
			}
		}()
	}
	wg.Wait()
}

func TestEvalWithContextWithoutNetworkHelper(t *testing.T) {
	options := &types.Options{}
	compiled := compileForTest(t, `status_code == 200`)

	result, err := EvalWithContext(compiled, map[string]interface{}{"status_code": 200}, &EvalContext{Options: options})
	require.NoError(t, err)
	require.Equal(t, true, result)

	_, ok := boundExpressions.load(boundExpressionKey{helperBinding: helperBinding{options: options}, source: compiled.String()})
	require.False(t, ok, "an expression without a network helper is not bound to a scan")
}

// TestCachesSkipRequestSpecificSources covers a matcher that inlines the
// response body into its expression: such a source changes with every request,
// so neither cache keeps it.
func TestCachesSkipRequestSpecificSources(t *testing.T) {
	options := &types.Options{RestrictLocalNetworkAccess: true}
	large := "contains(body, '" + strings.Repeat("x", maxCachedSourceLen) + "') && resolve('example.com')"

	compiled := compileForTest(t, large)

	_, err := EvalWithContext(compiled, map[string]interface{}{"body": strings.Repeat("x", maxCachedSourceLen)}, &EvalContext{Options: options})
	require.Error(t, err, "the restricted scan refuses the helper")

	_, ok := boundExpressions.load(boundExpressionKey{helperBinding: helperBinding{options: options}, source: large})
	require.False(t, ok, "a request-specific source must not be kept")

	require.Equal(t, networkHelperCall.MatchString(stripQuotedStrings(large)), hasNetworkHelper(large))
	_, ok = networkHelperCallCache.load(large)
	require.False(t, ok, "a request-specific source must not be kept by the helper check")

	small := `resolve('example.com')`
	require.True(t, hasNetworkHelper(small))
	_, ok = networkHelperCallCache.load(small)
	require.True(t, ok, "a template expression is still kept")
}
