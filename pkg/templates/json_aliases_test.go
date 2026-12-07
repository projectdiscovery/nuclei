package templates

import (
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/utils/yaml"
	"github.com/stretchr/testify/require"
)

const jsonAliasHead = `"id":"alias-1","info":{"name":"n","author":"a","severity":"info"}`

// The http and tcp keys are the current spelling of requests and network. A
// YAML template loads them, so a JSON template has to as well.
func TestJSONTemplateHTTPAndTCPKeys(t *testing.T) {
	data := `{` + jsonAliasHead + `,"http":[{"method":"GET","path":["{{BaseURL}}"]}],` +
		`"tcp":[{"host":["{{Hostname}}"],"inputs":[{"data":"hi"}]}]}`

	var fromJSON Template
	require.NoError(t, fromJSON.UnmarshalJSON([]byte(data)))
	require.Len(t, fromJSON.RequestsHTTP, 1)
	require.Len(t, fromJSON.RequestsNetwork, 1)

	strict := &Template{}
	require.NoError(t, strict.unmarshalJSONStrict([]byte(data)))
	require.Len(t, strict.RequestsHTTP, 1)
	require.Len(t, strict.RequestsNetwork, 1)

	var fromYAML Template
	require.NoError(t, yaml.Unmarshal([]byte("id: alias-1\ninfo:\n  name: n\n  author: a\n  severity: info\n"+
		"http:\n  - method: GET\n    path:\n      - '{{BaseURL}}'\n"+
		"tcp:\n  - host:\n      - '{{Hostname}}'\n    inputs:\n      - data: hi\n"), &fromYAML))
	require.Len(t, fromYAML.RequestsHTTP, len(fromJSON.RequestsHTTP))
	require.Len(t, fromYAML.RequestsNetwork, len(fromJSON.RequestsNetwork))
}

func TestJSONTemplateRejectsBothSpellings(t *testing.T) {
	request := `[{"method":"GET","path":["{{BaseURL}}"]}]`

	var template Template
	err := template.UnmarshalJSON([]byte(`{` + jsonAliasHead + `,"http":` + request + `,"requests":` + request + `}`))
	require.ErrorContains(t, err, "use http or requests")
}
