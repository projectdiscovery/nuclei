package templates

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/templates/signer"
	"github.com/stretchr/testify/require"
)

// TestSignTemplateRefusesAnIncludeThatCarriesTheRequests covers the file signer
// when the parse fails first: a template whose requests all come from an include
// does not parse as written, so -sign used to report "no requests defined" and
// never reached the refusal.
func TestSignTemplateRefusesAnIncludeThatCarriesTheRequests(t *testing.T) {
	initOnce()

	templateSigner, err := signer.NewTemplateSignerFromFiles("signer/testdata/ci.crt", "signer/testdata/ci-private-key.pem")
	require.NoError(t, err)

	dir := t.TempDir()
	childPath := filepath.Join(dir, "requests.yaml")
	require.NoError(t, os.WriteFile(childPath, []byte("http:\n  - method: GET\n    path:\n      - \"{{BaseURL}}\"\n"), 0o600))

	templatePath := filepath.Join(dir, "include-requests.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte(`id: include-requests

info:
  name: Include Requests
  author: pdteam
  severity: info

# !include:`+childPath+`
`), 0o600))

	err = SignTemplate(templateSigner, templatePath)
	require.Error(t, err)
	require.ErrorContains(t, err, "cannot be signed", "the refusal is what the caller needs to see")
	require.NotContains(t, err.Error(), "no requests defined")
}
