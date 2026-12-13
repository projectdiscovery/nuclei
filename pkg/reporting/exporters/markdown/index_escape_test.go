package markdown

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/stretchr/testify/require"
)

// each finding is one row of the index table with three cells
func TestIndexRowStaysOneRowWithThreeCells(t *testing.T) {
	dir := t.TempDir()
	exporter, err := New(&Options{Directory: dir})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, exporter.Close()) })
	require.NoError(t, exporter.Export(&output.ResultEvent{TemplateID: "tpl", Host: "example.com", MatcherName: "status|body\nsecond"}))
	index, err := os.ReadFile(filepath.Join(dir, indexFileName))
	require.NoError(t, err)
	lines := strings.Split(strings.TrimSpace(string(index)), "\n")
	require.Len(t, lines, 3, "header, separator and one finding row:\n%s", index)
	row := lines[2]
	cells := strings.Split(strings.ReplaceAll(row, `\|`, "\x00"), " | ")
	require.Len(t, cells, 3, row)
}

func TestSanitizeFilenamePartReplacesControlCharacters(t *testing.T) {
	require.Equal(t, "a_b_c_d", sanitizeFilenamePart("a\nb\rc\td"))
}

func TestIndexFindingCellEscapesThePipe(t *testing.T) {
	dir := t.TempDir()
	exporter, err := New(&Options{Directory: dir})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, exporter.Close()) })
	require.NoError(t, exporter.Export(&output.ResultEvent{TemplateID: "tpl", Host: "example.com", MatcherName: "status|body"}))
	index, err := os.ReadFile(filepath.Join(dir, indexFileName))
	require.NoError(t, err)
	require.Contains(t, string(index), `tpl status\|body`)
}

func TestIndexLinkTargetSurvivesSpecialCharacters(t *testing.T) {
	require.Equal(t, "a%20b%23c%25d%28e%29.md", linkTarget("", "a b#c%d(e).md"))
	require.Equal(t, "h%28x/f.md", linkTarget("h(x", "f.md"))
	require.Equal(t, "f.md", linkTarget("", "f.md"))
}

func TestIndexHostLinkTextEscapesBrackets(t *testing.T) {
	require.Equal(t, `\[::1\]`, escapeLinkText("[::1]"))
}
