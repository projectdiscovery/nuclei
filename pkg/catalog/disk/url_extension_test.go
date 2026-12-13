package disk

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// A remote template URL is a template whatever the case of its extension. The
// catalog compared the URL against the lowercase extension list
// case-sensitively, so an uppercase extension fell through to the local path
// lookup and the template was never loaded.
func TestGetTemplatesPathKeepsRemoteTemplateURLWithUppercaseExtension(t *testing.T) {
	cat := NewCatalog(t.TempDir())

	for _, remote := range []string{
		"https://example.com/t.YAML",
		"https://example.com/t.Json?raw=1",
	} {
		got, errs := cat.GetTemplatesPath([]string{remote})
		require.Empty(t, errs, "%s must not be resolved as a local path", remote)
		require.Equal(t, []string{remote}, got, "%s must be kept as a remote template", remote)
	}
}

// The lowercase spellings and query-bearing URLs keep working.
func TestGetTemplatesPathKeepsRemoteTemplateURL(t *testing.T) {
	cat := NewCatalog(t.TempDir())

	for _, remote := range []string{
		"https://example.com/t.yaml",
		"https://example.com/t.json?raw=1",
	} {
		got, errs := cat.GetTemplatesPath([]string{remote})
		require.Empty(t, errs)
		require.Equal(t, []string{remote}, got)
	}
}
