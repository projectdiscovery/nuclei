package templates

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/disk"
)

// TestCachedParseRejectsAnInvalidID pins that a cache entry stored before
// validation is still checked when it is parsed: ParseTemplate fills the
// metadata cache first, and the cached parse used to prepare and compile the
// template without the mandatory-field check the uncached path runs.
func TestCachedParseRejectsAnInvalidID(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bad-id.json")
	const tmpl = `{
  "id": "bad id!",
  "info": {"name": "cached id", "author": ["nuclei"], "severity": "info"},
  "http": [{"method": "GET", "path": ["{{BaseURL}}"]}]
}`
	require.NoError(t, os.WriteFile(path, []byte(tmpl), 0o600))

	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })
	executerOptions := testutils.NewMockExecuterOptions(options, nil)

	parser := NewParser()
	// The metadata read caches the parse before any validation.
	_, err := parser.ParseTemplate(path, disk.NewCatalog(""))
	require.NoError(t, err)

	_, err = parseFromSource(path, nil, executerOptions, parser)
	require.Error(t, err, "the cached parse must reject the id the file is refused for")
	require.Contains(t, err.Error(), "invalid field format")
}
