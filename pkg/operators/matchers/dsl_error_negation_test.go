package matchers

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// an expression that cannot be evaluated is not evidence for a matcher: a
// negative matcher used to invert the error into a match, which is how a code
// run stopped before it wrote a response reported a finding for
// len(response) == 0
func TestNegativeDSLDoesNotMatchAnEvaluationError(t *testing.T) {
	matcher := &Matcher{Type: MatcherTypeHolder{MatcherType: DSLMatcher}, DSL: []string{"len(response) == 0"}, Negative: true}
	require.NoError(t, matcher.CompileMatchers())

	data := map[string]interface{}{"type": "code", "input": "example.com"}
	require.False(t, matcher.MatchDSLWithOptionsResult(data, nil), "a negative matcher matched on an expression it could not evaluate")

	// the negation still holds for an expression that does evaluate
	withResponse := map[string]interface{}{"type": "code", "input": "example.com", "response": "patched"}
	require.True(t, matcher.MatchDSLWithOptionsResult(withResponse, nil), "a negative matcher did not match on data it could read")
}
