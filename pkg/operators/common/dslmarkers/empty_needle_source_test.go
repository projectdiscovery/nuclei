package dslmarkers

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// The names that resolve from the data are masked only while the call is read:
// the expressions that come back keep them as written.
func TestResolveForMatchWithSourceKeepsDataNames(t *testing.T) {
	data := map[string]interface{}{"body": "hit", "empty": ""}

	resolved, source, emptyNeedle, err := ResolveForMatchWithSource(
		`contains_any(body, '{{empty}}', 'a', 'b')`, data, nil)
	require.NoError(t, err)
	require.False(t, emptyNeedle)
	require.Equal(t, `contains_any(body, 'a', 'b')`, resolved)
	require.Equal(t, `contains_any(body, 'a', 'b')`, source)
}
