package sarif

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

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
	require.NoError(t, exporter.Export(&output.ResultEvent{TemplateID: "found", Host: "example.com"}))
	require.NoError(t, exporter.Close(), "the findings must not be lost at the end of the scan")
	data, err := os.ReadFile(filepath.Join(dir, defaultFile))
	require.NoError(t, err)
	require.Contains(t, string(data), "found")
}

func TestNormalizeAndTruncateKeepsRunesWhole(t *testing.T) {
	// "é" is two bytes; the cut at limit-3 lands inside it
	value := strings.Repeat("a", 10) + "é" + strings.Repeat("b", 20)
	got := normalizeAndTruncate(value, 14)
	require.True(t, utf8.ValidString(got), "%q", got)
	require.True(t, strings.HasSuffix(got, "..."))
	require.LessOrEqual(t, len(got), 14)
}
