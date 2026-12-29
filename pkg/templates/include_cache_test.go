package templates

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/disk"
)

// TestParseTemplateKeepsAnIncludeTemplateListed guards the two views of a
// template that carries an include directive: a listing of the templates has to
// find it, and a parse has to expand the directive again rather than take the
// stored entry back.
func TestParseTemplateKeepsAnIncludeTemplateListed(t *testing.T) {
	dir := t.TempDir()
	child := filepath.Join(dir, "child.yaml")
	require.NoError(t, os.WriteFile(child, []byte("  users:\n    - admin\n"), 0o600))

	parent := filepath.Join(dir, "parent.yaml")
	source := "id: listed-include\ninfo:\n  name: listed include\n  author: test\n  severity: info\nhttp:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/{{users}}\"\n    payloads:\n      # !include:" + child + "\n    matchers:\n      - type: status\n        status:\n          - 200\n"
	require.NoError(t, os.WriteFile(parent, []byte(source), 0o600))

	parser := NewParser()
	parser.NoStrictSyntax = true
	_, err := parser.ParseTemplate(parent, disk.NewCatalog(""))
	require.NoError(t, err)

	listed, _, _ := parser.parsedTemplatesCache.Has(parent)
	require.NotNil(t, listed, "a template with an include directive is missing from the cache a listing reads")

	served, _, _ := parser.parsedTemplatesCache.HasForSyntax(parent, true)
	require.Nil(t, served, "a parse was served the stored entry instead of expanding the directive again")
}
