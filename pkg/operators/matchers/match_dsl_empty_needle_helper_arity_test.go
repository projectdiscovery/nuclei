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
		// repeat fails when its count is not a non-negative integer.
		`contains_all(body, repeat('{{empty}}', 'x'), 'hit')`,
	} {
		t.Run(expression, func(t *testing.T) {
			matcher := compileDSLMatcher(t, "or", false, expression)
			require.False(t, matcher.MatchDSL(data), "a call with the wrong argument count fails instead of matching")
		})
	}
}

// TestMatchDSLEmptyNeedleHelperArityAccepted is the other side, and it checks
// both directions for every accepted count. contains_any is true as soon as one
// needle is found and an empty needle is always found, so the absent case is
// false only when the empty needle was dropped. The present case is true only
// when the call still evaluates and the needle that is left is the one that
// decided it: a skip or an evaluation error fails it.
func TestMatchDSLEmptyNeedleHelperArityAccepted(t *testing.T) {
	data := map[string]interface{}{"body": "hit", "empty": ""}

	for _, test := range []struct {
		name    string
		absent  string
		present string
	}{
		{"trim with its two arguments", `contains_any(body, trim('{{empty}}', 'a'), 'absent')`, `contains_any(body, trim('{{empty}}', 'a'), 'hit')`},
		{"url_encode with one argument", `contains_any(body, url_encode('{{empty}}'), 'absent')`, `contains_any(body, url_encode('{{empty}}'), 'hit')`},
		{"url_encode with its optional argument", `contains_any(body, url_encode('{{empty}}', true), 'absent')`, `contains_any(body, url_encode('{{empty}}', true), 'hit')`},
		{"url_encode tolerating an extra argument", `contains_any(body, url_encode('{{empty}}', true, 'x'), 'absent')`, `contains_any(body, url_encode('{{empty}}', true, 'x'), 'hit')`},
		{"hex_encode with its two arguments", `contains_any(body, hex_encode('{{empty}}', 'x'), 'absent')`, `contains_any(body, hex_encode('{{empty}}', 'x'), 'hit')`},
		{"repeat with its two arguments", `contains_any(body, repeat('{{empty}}', 3), 'absent')`, `contains_any(body, repeat('{{empty}}', 3), 'hit')`},
	} {
		t.Run(test.name, func(t *testing.T) {
			absent := compileDSLMatcher(t, "or", false, test.absent)
			require.False(t, absent.MatchDSL(data), "the empty needle was dropped, so the needle that is left decides the call")

			present := compileDSLMatcher(t, "or", false, test.present)
			require.True(t, present.MatchDSL(data), "the call still evaluates and the needle that is left matches")
		})
	}
}
