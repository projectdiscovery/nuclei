package variables

import (
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/utils/json"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/yaml"
	"github.com/stretchr/testify/require"
)

// A variable that needs request-time data is evaluated per request when the
// template is YAML. A JSON template must do the same instead of running the
// functions in it once while the template is parsed.
func TestVariableJSONLazyLikeYAML(t *testing.T) {
	var fromJSON, fromYAML Variable
	require.NoError(t, json.Unmarshal([]byte(`{"a":"{{BaseURL}}/{{to_upper(\"x\")}}"}`), &fromJSON))
	require.NoError(t, yaml.Unmarshal([]byte("a: '{{BaseURL}}/{{to_upper(\"x\")}}'\n"), &fromYAML))

	require.True(t, fromYAML.LazyEval)
	require.True(t, fromJSON.LazyEval)
	require.Equal(t, fromYAML.GetAll(), fromJSON.GetAll())

	var eager Variable
	require.NoError(t, json.Unmarshal([]byte(`{"a":"{{to_upper(\"x\")}}"}`), &eager))
	require.False(t, eager.LazyEval)
	require.Equal(t, "X", eager.GetAll()["a"])
}
