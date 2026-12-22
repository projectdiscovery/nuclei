//go:build unix

package templates_test

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/stretchr/testify/require"
)

// TestSignTemplateRefusesAFifoImport is the FIFO case of
// TestSignTemplateRefusesANonRegularImport: reading it would block until a
// writer appears, so signing has to refuse it from the stat alone.
func TestSignTemplateRefusesAFifoImport(t *testing.T) {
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
	require.NoError(t, syscall.Mkfifo(helperPath, 0o600))
	templatePath := filepath.Join(dir, "sign-import-fifo.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte(importOutsideHomeTemplate), 0o600))

	err := templates.SignTemplate(templateSigner, templatePath)
	require.Error(t, err)
	require.Contains(t, err.Error(), "is not a regular file")
}
