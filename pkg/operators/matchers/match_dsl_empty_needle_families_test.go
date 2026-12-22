package matchers

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestMatchDSLEmptyNeedleEveryFamily covers one expression per family the needle
// table knows, through the spelling the templates use. A marker that rendered
// empty must not turn the call into one that is true for every response.
func TestMatchDSLEmptyNeedleEveryFamily(t *testing.T) {
	data := map[string]interface{}{"body": "nothing to see here", "empty": ""}

	for _, expression := range []string{
		`contains(body, '{{empty}}')`,
		`icontains(body, '{{empty}}')`,
		`contains_all(body, '{{empty}}')`,
		`contains_any(body, '{{empty}}')`,
		`icontains_all(body, '{{empty}}')`,
		`icontains_any(body, '{{empty}}')`,
		`starts_with(body, '{{empty}}')`,
		`ends_with(body, '{{empty}}')`,
		`line_starts_with(body, '{{empty}}')`,
		`line_ends_with(body, '{{empty}}')`,
		`regex('{{empty}}', body)`,
		`regex_all('{{empty}}', body)`,
		`regex_any('{{empty}}', body)`,
	} {
		t.Run(expression, func(t *testing.T) {
			matcher := compileDSLMatcher(t, "or", false, expression)
			require.False(t, matcher.MatchDSL(data), "an empty needle must not match every response")
		})
	}
}

// TestMatchDSLEmptyNeedleVariadicKeepsTheOtherNeedles covers a variadic call with
// an empty needle next to a real one: the empty argument is dropped and the
// needle that is left decides the call.
func TestMatchDSLEmptyNeedleVariadicKeepsTheOtherNeedles(t *testing.T) {
	data := map[string]interface{}{"body": "nothing to see here", "empty": ""}

	present := compileDSLMatcher(t, "or", false, `icontains_any(body, '{{empty}}', 'see')`)
	require.True(t, present.MatchDSL(data), "the needle that is left decides the call")

	absent := compileDSLMatcher(t, "or", false, `icontains_any(body, '{{empty}}', 'absent')`)
	require.False(t, absent.MatchDSL(data), "the needle that is left decides the call")

	all := compileDSLMatcher(t, "or", false, `icontains_all(body, '{{empty}}', 'nothing')`)
	require.True(t, all.MatchDSL(data), "the needle that is left decides the call")
}
