package matchers

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestMatchDSLEmptyNeedleHelperArity covers a helper called with an argument
// count dsl does not accept. The call fails to evaluate, so its value is not
// empty: reading it as an empty needle would let the variadic rewrite drop it and
// turn the failure into a match.
func TestMatchDSLEmptyNeedleHelperArity(t *testing.T) {
	data := map[string]interface{}{"body": "hit", "empty": ""}

	for _, expression := range []string{
		// trim takes exactly two arguments.
		`contains_all(body, trim('{{empty}}', 'a', 'b'), 'hit')`,
		// remove_bad_chars takes exactly two as well.
		`contains_all(body, remove_bad_chars('{{empty}}'), 'hit')`,
		// to_lower takes exactly one.
		`contains_all(body, to_lower('{{empty}}', 'x'), 'hit')`,
		// hex_encode is declared by two signatures and takes at most two.
		`contains_all(body, hex_encode('{{empty}}', 'x', 'y'), 'hit')`,
		// The same failing call nested in a helper the analyzer follows.
		`contains_all(body, replace_regex(hex_encode('{{empty}}', 'x', 'y'), 'a', 'b'), 'hit')`,
	} {
		t.Run(expression, func(t *testing.T) {
			matcher := compileDSLMatcher(t, "or", false, expression)
			require.False(t, matcher.MatchDSL(data), "a call with the wrong argument count fails instead of matching")
		})
	}
}

// TestMatchDSLEmptyNeedleHelperArityAccepted is the other side, and it has to
// tell a dropped empty needle from one that was left in place: contains_any is
// true as soon as one needle is found, and an empty needle is always found, so a
// false answer here means the empty needle was dropped and the needle that is
// left decided the call.
func TestMatchDSLEmptyNeedleHelperArityAccepted(t *testing.T) {
	data := map[string]interface{}{"body": "hit", "empty": ""}

	for _, expression := range []string{
		`contains_any(body, trim('{{empty}}', 'a'), 'absent')`,
		`contains_any(body, url_encode('{{empty}}'), 'absent')`,
		`contains_any(body, url_encode('{{empty}}', true), 'absent')`,
		`contains_any(body, url_encode('{{empty}}', true, 'x'), 'absent')`,
		`contains_any(body, hex_encode('{{empty}}', 'x'), 'absent')`,
	} {
		t.Run(expression, func(t *testing.T) {
			matcher := compileDSLMatcher(t, "or", false, expression)
			require.False(t, matcher.MatchDSL(data), "the empty needle was dropped, so the needle that is left decides the call")
		})
	}

	// The needle that is left still decides the call in both directions.
	present := compileDSLMatcher(t, "or", false, `contains_any(body, trim('{{empty}}', 'a'), 'hit')`)
	require.True(t, present.MatchDSL(data), "the needle that is left still matches")
}
