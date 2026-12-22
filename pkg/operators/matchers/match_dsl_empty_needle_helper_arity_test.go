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
	} {
		t.Run(expression, func(t *testing.T) {
			matcher := compileDSLMatcher(t, "or", false, expression)
			require.False(t, matcher.MatchDSL(data), "a call with the wrong argument count fails instead of matching")
		})
	}
}

// TestMatchDSLEmptyNeedleHelperArityAccepted is the other side: the counts dsl
// accepts keep the empty-value classification, so the empty needle is dropped and
// the needle that is left decides the call.
func TestMatchDSLEmptyNeedleHelperArityAccepted(t *testing.T) {
	data := map[string]interface{}{"body": "hit", "empty": ""}

	for _, expression := range []string{
		`contains_all(body, trim('{{empty}}', 'a'), 'hit')`,
		`contains_all(body, url_encode('{{empty}}'), 'hit')`,
		`contains_all(body, url_encode('{{empty}}', true), 'hit')`,
		// url_encode is declared by signature, so it tolerates the extra argument.
		`contains_all(body, url_encode('{{empty}}', true, 'x'), 'hit')`,
	} {
		t.Run(expression, func(t *testing.T) {
			matcher := compileDSLMatcher(t, "or", false, expression)
			require.True(t, matcher.MatchDSL(data), "the needle that is left decides the call")
		})
	}
}
