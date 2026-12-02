package expressions

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestEncodedMarkersAreMatchedSeparately(t *testing.T) {
	data := "/a?x=%7B%7Bu%7D%7D&y=%7B%7Bv%7D%7D"

	matches := findVariableMatches(data)
	require.Len(t, matches, 2)
	require.Equal(t, "u", matches[0][1])
	require.Equal(t, "v", matches[1][1])

	known := map[string]interface{}{"u": "1", "v": "2"}
	require.NoError(t, ContainsVariablesWithIgnoreList(known, data))

	err := ContainsUnresolvedVariables(data)
	require.EqualError(t, err, "unresolved variables found: u,v")
}

func TestMixedMarkersAreMatchedSeparately(t *testing.T) {
	matches := findVariableMatches("{{a}}/%7B%7Bb%7D%7D/{{c}}")
	require.Len(t, matches, 3)
	require.Equal(t, "a", matches[0][1])
	require.Equal(t, "b", matches[1][1])
	require.Equal(t, "c", matches[2][1])
}
