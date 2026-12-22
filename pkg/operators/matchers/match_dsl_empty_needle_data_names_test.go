package matchers

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestMatchDSLEmptyNeedleResolvableNames covers helper arguments that name data
// the matcher resolves: such a name is a value, not a missing one, so the empty
// needle is still dropped instead of matching every response.
func TestMatchDSLEmptyNeedleResolvableNames(t *testing.T) {
	data := map[string]interface{}{"body": "hit", "empty": ""}

	for _, expression := range []string{
		`contains(body, replace('{{empty}}', 'a', body))`,
		`contains(body, trim('{{empty}}', 'x' + body))`,
		`contains(body, repeat('{{empty}}', 1 + 2))`,
		`contains(body, repeat('{{empty}}', (1 + 2) * 2))`,
	} {
		t.Run(expression, func(t *testing.T) {
			matcher := compileDSLMatcher(t, "or", false, expression)
			require.False(t, matcher.MatchDSL(data), "an empty value here is an empty needle")
		})
	}
}
