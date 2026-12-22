package matchers

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestMatchDSLEmptyNeedleReplaceRegexFollowsEvaluation covers the cases where the
// analyzer's model of replace_regex has to agree with what the evaluator does,
// because a disagreement either drops a real check or turns a failed call into a
// match.
func TestMatchDSLEmptyNeedleReplaceRegexFollowsEvaluation(t *testing.T) {
	t.Run("escaped pattern is compiled the way the evaluator passes it", func(t *testing.T) {
		// The lexer drops one backslash, so the call receives the \A anchor,
		// matches the empty input and returns the replacement "x".
		data := map[string]interface{}{"body": "x", "empty": ""}
		matcher := compileDSLMatcher(t, "or", false, `contains(body, replace_regex('{{empty}}', '\\A', 'x'))`)
		require.True(t, matcher.MatchDSL(data), "the pattern is an anchor, so the result is the replacement")
	})

	t.Run("a group reference that does not participate is empty", func(t *testing.T) {
		data := map[string]interface{}{"body": "anything", "empty": ""}
		matcher := compileDSLMatcher(t, "or", false, `contains(body, replace_regex('{{empty}}', '^(a)?$', '$1'))`)
		require.False(t, matcher.MatchDSL(data), "the replacement expands to nothing, so the needle is empty")
	})

	t.Run("an unresolved replacement keeps the call", func(t *testing.T) {
		// Every argument is resolved before the call runs, so this expression
		// fails to evaluate and cannot be treated as an empty needle.
		data := map[string]interface{}{"body": "hit", "empty": ""}
		matcher := compileDSLMatcher(t, "or", false, `contains_all(body, replace_regex('{{empty}}', 'a', missing), 'hit')`)
		require.False(t, matcher.MatchDSL(data), "an unresolved argument fails the call instead of matching")
	})

	t.Run("a negated string helper is not an empty value", func(t *testing.T) {
		// Negating a string is an evaluation error, so the guard must not drop
		// the argument and let the rest of the call match.
		data := map[string]interface{}{"body": "hit", "empty": ""}
		matcher := compileDSLMatcher(t, "or", false, `contains_all(body, !replace_regex('{{empty}}', 'a', 'b'), 'hit')`)
		require.False(t, matcher.MatchDSL(data), "negating a string fails the call instead of matching")
	})
}
