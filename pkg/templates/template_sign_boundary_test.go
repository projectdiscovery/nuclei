package templates_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/stretchr/testify/require"
)

const digestInBodyHTTPTemplate = `id: digest-in-body-http

info:
  name: Digest In Body
  author: pdteam
  severity: info

http:
  - raw:
      - |
        GET / HTTP/1.1
        Host: {{Hostname}}
        X-Note: # digest: this is a header value, not a signature
    matchers:
      - type: status
        status:
          - 200
`

// Signing rewrites the template file with the content it extracted, so a body
// line read as a signature deletes everything after it.
func TestSignTemplateKeepsContentAfterBodyMarkerLine(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() {
		testutils.Cleanup(options)
	})
	templates.UseOptionsForSigner(options)

	templateSigner := ciTemplateSigner(t)
	withDefaultTemplateSigner(t, templateSigner)

	templatePath := filepath.Join(t.TempDir(), "digest-in-body-http.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte(digestInBodyHTTPTemplate), 0o600))

	require.NoError(t, templates.SignTemplate(templateSigner, templatePath))

	signed, err := os.ReadFile(templatePath)
	require.NoError(t, err)
	require.Contains(t, string(signed), "matchers:", "the requests after the body marker line survive signing")
	require.Contains(t, string(signed), "# digest: this is a header value", "the body line survives signing")

	verified, err := templates.VerifyTemplateSignature(templatePath)
	require.NoError(t, err)
	require.True(t, verified)
}
