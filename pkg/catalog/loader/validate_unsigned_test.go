package loader

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

const unsignedTemplate = `id: unsigned-validate

info:
  name: Unsigned validate
  author: pdteam
  severity: info

http:
  - method: GET
    path:
      - "{{BaseURL}}"
    matchers:
      - type: status
        status:
          - 200
`

// TestValidateTemplatesRejectsTemplateTheScanWouldSkip covers the two verdicts
// a single binary used to give for one unsigned template: with
// -disable-unsigned-templates a scan refuses to run it ("no templates provided
// for scan") while -validate called it valid.
func TestValidateTemplatesRejectsTemplateTheScanWouldSkip(t *testing.T) {
	templatePath := filepath.Join(t.TempDir(), "unsigned-validate.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte(unsignedTemplate), 0o600))

	store, output := newValidateStore(t, "loader-unsigned-skipped", templatePath)
	store.config.ExecutorOptions.Options.DisableUnsignedTemplates = true

	require.Error(t, store.ValidateTemplates())
	require.Contains(t, output.String(), "would be skipped by the scan")
	require.Contains(t, output.String(), "unsigned-validate")
}

// TestValidateTemplatesAcceptsUnsignedTemplateWithoutTheFlag keeps the check
// narrow: without -disable-unsigned-templates the scan runs the template, so
// validation passes.
func TestValidateTemplatesAcceptsUnsignedTemplateWithoutTheFlag(t *testing.T) {
	templatePath := filepath.Join(t.TempDir(), "unsigned-validate.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte(unsignedTemplate), 0o600))

	store, _ := newValidateStore(t, "loader-unsigned-allowed", templatePath)
	store.config.ExecutorOptions.Options.DisableUnsignedTemplates = false

	require.NoError(t, store.ValidateTemplates())
}
