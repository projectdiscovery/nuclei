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

// An empty alternate spelling ("requests": []) bypasses the both-spellings
// check, but both keys still enter the multi-protocol queue map, so the HTTP
// requests would be queued twice.
func TestJSONTemplateEmptyAlternateSpellingDoesNotDuplicateQueue(t *testing.T) {
	data := `{` + jsonAliasHead + `,"http":[{"method":"GET","path":["{{BaseURL}}"]}],"requests":[],` +
		`"dns":[{"name":"{{FQDN}}","type":"A","class":"IN"}]}`

	template := &Template{}
	require.NoError(t, template.unmarshalJSONStrict([]byte(data)))
	require.Len(t, template.RequestsQueue, 2) // one http, one dns

	var yamlTemplate Template
	require.NoError(t, yaml.Unmarshal([]byte("id: alias-1\ninfo:\n  name: n\n  author: a\n  severity: info\n"+
		"http:\n  - method: GET\n    path:\n      - '{{BaseURL}}'\n"+
		"requests: []\n"+
		"dns:\n  - name: '{{FQDN}}'\n    type: A\n    class: IN\n"), &yamlTemplate))
	require.Len(t, yamlTemplate.RequestsQueue, 2)
}

// After the alias merge the placeholder field must not survive: marshalling a
// template loaded from http/tcp would emit both spellings, and the strict
// loader rejects its own output on reload.
func TestJSONTemplateMarshalRoundTripKeepsOneSpelling(t *testing.T) {
	data := `{` + jsonAliasHead + `,"http":[{"method":"GET","path":["{{BaseURL}}"]}],` +
		`"tcp":[{"host":["{{Hostname}}"],"inputs":[{"data":"hi"}]}]}`

	template := &Template{}
	require.NoError(t, template.unmarshalJSONStrict([]byte(data)))

	out, err := template.MarshalJSON()
	require.NoError(t, err)

	reloaded := &Template{}
	require.NoError(t, reloaded.unmarshalJSONStrict(out))
	require.Len(t, reloaded.RequestsHTTP, 1)
	require.Len(t, reloaded.RequestsNetwork, 1)
}
