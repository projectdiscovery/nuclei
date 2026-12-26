package matchers

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestMatchDSLEmptyNeedleHelperKeepsEmpty covers the helpers whose value is empty
// when their argument is: the call is an empty needle like any other, so the
// expression must not be left to match every response.
func TestMatchDSLEmptyNeedleHelperKeepsEmpty(t *testing.T) {
	data := map[string]interface{}{"body": "nothing to see here", "empty": ""}

	for _, expression := range []string{
		`contains(body, to_lower('{{empty}}'))`,
		`contains(body, trim_space('{{empty}}'))`,
		`contains(body, base64('{{empty}}'))`,
		`contains(body, trim('{{empty}}', '-'))`,
		`contains(body, replace_regex('{{empty}}', 'a', 'b'))`,
		`contains(body, replace_regex('{{empty}}', '^', ''))`,
		`contains(body, to_title('{{empty}}'))`,
		`contains(body, sort('{{empty}}'))`,
		`contains(body, uniq('{{empty}}'))`,
		`contains(body, repeat('{{empty}}', 3))`,
	} {
		t.Run(expression, func(t *testing.T) {
			matcher := compileDSLMatcher(t, "or", false, expression)
			require.False(t, matcher.MatchDSL(data), "an empty value here is an empty needle")
		})
	}
}

// TestMatchDSLEmptyNeedleHelperNotEmpty covers a helper that does not return an
// empty value for an empty argument. The guard has to leave that call alone: it
// is a real check, and skipping it would drop a real match.
func TestMatchDSLEmptyNeedleHelperNotEmpty(t *testing.T) {
	// base64_py wraps its output in lines of 76 bytes, so an empty input gives a
	// newline rather than an empty string.
	data := map[string]interface{}{"body": "first line\nsecond line", "empty": ""}

	matcher := compileDSLMatcher(t, "or", false, `contains(body, base64_py('{{empty}}'))`)
	require.True(t, matcher.MatchDSL(data), "base64_py of an empty value is a newline, which the body holds")
}

// TestMatchDSLEmptyNeedleHelperUnresolvedArguments covers helper arguments that
// name something the expression has to resolve. A missing name fails the call,
// so the empty needle is not dropped and the failing call does not match.
func TestMatchDSLEmptyNeedleHelperUnresolvedArguments(t *testing.T) {
	data := map[string]interface{}{"body": "hit", "empty": ""}

	for _, expression := range []string{
		`contains_all(body, replace('{{empty}}', 'a', missing), 'hit')`,
		`contains_all(body, replace('{{empty}}', missing, 'b'), 'hit')`,
		`contains_all(body, trim('{{empty}}', 'x' + missing), 'hit')`,
		`contains_all(body, trim('{{empty}}', 1 + missing), 'hit')`,
	} {
		t.Run(expression, func(t *testing.T) {
			matcher := compileDSLMatcher(t, "or", false, expression)
			require.False(t, matcher.MatchDSL(data), "an unresolved argument fails the call instead of matching")
		})
	}
}
