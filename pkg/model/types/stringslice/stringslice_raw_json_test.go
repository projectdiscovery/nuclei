package stringslice

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// RawStringSlice keeps its values as written, whatever the format.
func TestRawStringSliceUnmarshalJSONKeepsValues(t *testing.T) {
	var single, many RawStringSlice
	require.NoError(t, json.Unmarshal([]byte(`"https://Example.com/Path?Q=A"`), &single))
	require.Equal(t, []string{"https://Example.com/Path?Q=A"}, single.ToSlice())

	require.NoError(t, json.Unmarshal([]byte(`[" https://Example.com/A ", "B"]`), &many))
	require.Equal(t, []string{" https://Example.com/A ", "B"}, many.ToSlice())

	var fromYAML RawStringSlice
	require.NoError(t, yaml.Unmarshal([]byte("[' https://Example.com/A ', B]"), &fromYAML))
	require.Equal(t, many.ToSlice(), fromYAML.ToSlice())

	var normalized StringSlice
	require.NoError(t, json.Unmarshal([]byte(`[" Foo ", "BAR"]`), &normalized))
	require.Equal(t, []string{"foo", "bar"}, normalized.ToSlice())
}
