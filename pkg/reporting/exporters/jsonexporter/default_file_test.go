package jsonexporter

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/stretchr/testify/require"
)

// the generated reporting config lists the exporter with an empty block
func TestEmptyOptionsStillWriteTheReport(t *testing.T) {
	dir := t.TempDir()
	wd, err := os.Getwd()
	require.NoError(t, err)
	require.NoError(t, os.Chdir(dir))
	t.Cleanup(func() { _ = os.Chdir(wd) })

	exporter, err := New(&Options{})
	require.NoError(t, err)
	require.NoError(t, exporter.Export(&output.ResultEvent{TemplateID: "found"}))
	require.NoError(t, exporter.Close(), "the findings must not be lost at the end of the scan")
	data, err := os.ReadFile(filepath.Join(dir, defaultFile))
	require.NoError(t, err)
	require.Contains(t, string(data), `"template-id":"found"`)
}
