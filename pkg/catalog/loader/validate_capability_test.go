package loader

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

const headlessValidateTemplate = `id: headless-validate

info:
  name: Headless validate
  author: pdteam
  severity: info

headless:
  - steps:
      - action: navigate
        args:
          url: "{{BaseURL}}"
    matchers:
      - type: status
        status: [200]
`

// TestValidateReportsATemplateTheScanSkipsForAMissingCapability covers what
// -validate is asked: whether the scan would use the template. A headless
// template without -headless is kept out of the run by the loader, so a CI gate
// that validates and then scans would pass a template the scan never runs.
//
// It warns rather than fails, as the unsigned code and javascript cases do: a
// flag the caller did not pass is not a defect in the template, and validation
// still succeeds.
func TestValidateReportsATemplateTheScanSkipsForAMissingCapability(t *testing.T) {
	templatePath := filepath.Join(t.TempDir(), "headless.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte(headlessValidateTemplate), 0o600))

	store, output := newValidateStore(t, "loader-validate-capability", templatePath)
	store.config.ExecutorOptions.Options.Headless = false

	require.NoError(t, store.ValidateTemplates(), "a missing flag is not a defect in the template")
	require.Contains(t, output.String(), "would be skipped by the scan",
		"validation has to say the scan keeps this template out")
	require.Contains(t, output.String(), "-headless",
		"the warning has to name the flag the caller did not pass")
}
