package templates

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/disk"
	"github.com/stretchr/testify/require"
)

// TestParseMarksATemplateThatCarriesIncludes covers what the metadata index needs
// to know: a template whose file carries an include directive describes content
// the file does not hold, so its parsed form cannot be cached against the file.
func TestParseMarksATemplateThatCarriesIncludes(t *testing.T) {
	dir := t.TempDir()
	childPath := filepath.Join(dir, "tags.yaml")
	require.NoError(t, os.WriteFile(childPath, []byte("tags: old\n"), 0o600))

	withInclude := filepath.Join(dir, "with-include.yaml")
	require.NoError(t, os.WriteFile(withInclude, []byte(`id: with-include

info:
  name: With Include
  author: pdteam
  severity: info
  # !include:`+childPath+`

http:
  - method: GET
    path:
      - "{{BaseURL}}"
`), 0o600))

	plain := filepath.Join(dir, "plain.yaml")
	require.NoError(t, os.WriteFile(plain, []byte(`id: plain

info:
  name: Plain
  author: pdteam
  severity: info

http:
  - method: GET
    path:
      - "{{BaseURL}}"
`), 0o600))

	parser := NewParser()
	parsed, err := parser.ParseTemplate(withInclude, disk.NewCatalog(""))
	require.NoError(t, err)
	tmpl, ok := parsed.(*Template)
	require.True(t, ok)
	require.True(t, tmpl.ExpandedIncludes, "a template with an include directive is marked")

	parsed, err = parser.ParseTemplate(plain, disk.NewCatalog(""))
	require.NoError(t, err)
	tmpl, ok = parsed.(*Template)
	require.True(t, ok)
	require.False(t, tmpl.ExpandedIncludes)
}
