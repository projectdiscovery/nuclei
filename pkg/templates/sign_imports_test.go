package templates_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/stretchr/testify/require"
)

const importOutsideHomeTemplate = `id: sign-import

info:
  name: Sign Import
  author: pdteam
  severity: info

code:
  - engine:
      - sh
      - -c
    source: helper.sh
`

// TestSignTemplateReadsTheTemplatesOwnImports covers a template whose helper
// file sits next to it, outside the templates directory and outside the home
// directory. The helper is part of what the signature covers, so signing and
// verifying read it instead of failing on the scan sandbox.
func TestSignTemplateReadsTheTemplatesOwnImports(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() {
		testutils.Cleanup(options)
	})
	templates.UseOptionsForSigner(options)

	templateSigner := ciTemplateSigner(t)
	withDefaultTemplateSigner(t, templateSigner)

	dir := t.TempDir()
	helperPath := filepath.Join(dir, "helper.sh")
	require.NoError(t, os.WriteFile(helperPath, []byte("echo hello\n"), 0o600))
	templatePath := filepath.Join(dir, "sign-import.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte(importOutsideHomeTemplate), 0o600))

	require.NoError(t, templates.SignTemplate(templateSigner, templatePath))

	verified, err := templates.VerifyTemplateSignature(templatePath)
	require.NoError(t, err)
	require.True(t, verified)

	// The helper is part of the signed content: changing it invalidates the
	// signature, which is why it has to be read at all.
	require.NoError(t, os.WriteFile(helperPath, []byte("echo tampered\n"), 0o600))
	verified, err = templates.VerifyTemplateSignature(templatePath)
	require.NoError(t, err)
	require.False(t, verified, "the helper is part of what was signed")
}
