package nuclei_test

import (
	"path/filepath"
	"testing"

	nuclei "github.com/projectdiscovery/nuclei/v3/lib"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates/signer"
	"github.com/stretchr/testify/require"
)

// TestSDKSignTemplateRefusesAnInclude guards both include shapes at the SDK
// entry point: a template whose requests all come from an include fails the
// parse before the refusal is reached, and a template with an include beside a
// request must still be refused instead of signed.
func TestSDKSignTemplateRefusesAnInclude(t *testing.T) {
	ne, err := nuclei.NewNucleiEngine(nuclei.DisableUpdateCheck())
	require.NoError(t, err)
	defer ne.Close()

	templateSigner, err := signer.NewTemplateSignerFromFiles(
		filepath.Join("..", "pkg", "templates", "signer", "testdata", "ci.crt"),
		filepath.Join("..", "pkg", "templates", "signer", "testdata", "ci-private-key.pem"),
	)
	require.NoError(t, err)

	requestsOnly := `id: include-requests

info:
  name: Include Requests
  author: pdteam
  severity: info

# !include:requests.yaml
`
	_, err = ne.SignTemplate(templateSigner, []byte(requestsOnly))
	require.ErrorIs(t, err, templates.ErrIncludeCannotBeSigned)

	withRequest := `id: include-payloads

info:
  name: Include Payloads
  author: pdteam
  severity: info

http:
  - method: GET
    path:
      - "{{BaseURL}}/{{users}}"
    payloads:
      # !include:users.yaml
    matchers:
      - type: status
        status:
          - 200
`
	_, err = ne.SignTemplate(templateSigner, []byte(withRequest))
	require.ErrorIs(t, err, templates.ErrIncludeCannotBeSigned)
}
