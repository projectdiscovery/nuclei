package templates

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/disk"
	"github.com/stretchr/testify/require"
)

// The parsed-template cache is keyed by template path, but a template's parsed
// form depends on the parser's NoStrictSyntax setting: a lax parse keeps fields
// a strict parse rejects. Two parsers sharing one cache (NewParserWithParsedCache)
// must therefore not share an entry parsed under the other strictness, or a lax
// parse silently disables validation in the strict parser.
func TestParsedCacheIsScopedToParserStrictness(t *testing.T) {
	const laxTemplate = `{
  "id": "strict-cache-scope",
  "info": {"name": "strict cache scope", "author": "pdteam", "severity": "info"},
  "http": [{"method": "GET", "path": ["{{BaseURL}}"], "matchers": [{"type": "word", "words": ["HTTP"]}], "bogus_field": "typo"}]
}`
	const strictTemplate = `{
  "id": "strict-cache-scope-valid",
  "info": {"name": "strict cache scope valid", "author": "pdteam", "severity": "info"},
  "http": [{"method": "GET", "path": ["{{BaseURL}}"], "matchers": [{"type": "word", "words": ["HTTP"]}]}]
}`

	dir := t.TempDir()
	path := filepath.Join(dir, "strict-cache-scope.json")
	require.NoError(t, os.WriteFile(path, []byte(laxTemplate), 0o600))
	validPath := filepath.Join(dir, "strict-cache-scope-valid.json")
	require.NoError(t, os.WriteFile(validPath, []byte(strictTemplate), 0o600))
	catalog := disk.NewCatalog("")

	cache := NewCache()
	laxParser := NewParserWithParsedCache(cache)
	laxParser.NoStrictSyntax = true
	_, err := laxParser.ParseTemplate(path, catalog)
	require.NoError(t, err, "lax parser should accept the unknown field")

	strictParser := NewParserWithParsedCache(cache)
	_, err = strictParser.ParseTemplate(path, catalog)
	require.ErrorContains(t, err, "unknown field", "strict parser must not reuse the lax entry")

	// The lax entry is still usable by the parser that owns it.
	laxParsed, err := laxParser.ParseTemplate(path, catalog)
	require.NoError(t, err)
	require.NotNil(t, laxParsed)

	// Within one strictness the cache still works: the second parse returns the
	// object the first one stored instead of re-reading the file.
	first, err := strictParser.ParseTemplate(validPath, catalog)
	require.NoError(t, err)
	second, err := strictParser.ParseTemplate(validPath, catalog)
	require.NoError(t, err)
	require.Same(t, first, second, "same-strictness parses must hit the parsed cache")
}
