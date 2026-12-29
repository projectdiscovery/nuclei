package templates

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/disk"
	"github.com/stretchr/testify/require"
)

// TestParseTemplateRefusesAnIncludeDirectiveInARemoteTemplate covers the path
// that has no directory to resolve an include against. A remote template is
// never preprocessed, so the directive used to stay a comment and the template
// loaded without the payloads it asked for; it is now refused instead.
func TestParseTemplateRefusesAnIncludeDirectiveInARemoteTemplate(t *testing.T) {
	const source = `id: remote-include

info:
  name: Remote Include
  author: pdteam
  severity: info

http:
  - method: GET
    path:
      - "{{BaseURL}}"
    # !include:payloads.yaml
`

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(source))
	}))
	t.Cleanup(server.Close)

	_, err := NewParser().ParseTemplate(server.URL+"/remote-include.yaml", disk.NewCatalog(""))
	require.ErrorContains(t, err, "include directive cannot be expanded")
}
