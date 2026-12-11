package templates

import (
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/disk"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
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

	// A strict entry satisfies a lax lookup without re-parsing or evicting the strict entry.
	laxReused, err := laxParser.ParseTemplate(validPath, catalog)
	require.NoError(t, err)
	require.Same(t, first, laxReused, "strict entry must satisfy lax lookup")
	strictAfterLax, err := strictParser.ParseTemplate(validPath, catalog)
	require.NoError(t, err)
	require.Same(t, first, strictAfterLax, "lax lookup must not evict strict entry")
}

func TestParsedCacheYAMLStrictnessAndNoThrashing(t *testing.T) {
	const laxYAML = `id: strict-cache-yaml
info:
  name: strict cache yaml
  author: pdteam
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}"
    matchers:
      - type: word
        words:
          - HTTP
    bogus_field: typo
`
	const validYAML = `id: strict-cache-yaml-valid
info:
  name: strict cache yaml valid
  author: pdteam
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}"
    matchers:
      - type: word
        words:
          - HTTP
`
	dir := t.TempDir()
	laxPath := filepath.Join(dir, "lax.yaml")
	validPath := filepath.Join(dir, "valid.yaml")
	require.NoError(t, os.WriteFile(laxPath, []byte(laxYAML), 0o600))
	require.NoError(t, os.WriteFile(validPath, []byte(validYAML), 0o600))
	catalog := disk.NewCatalog("")

	cache := NewCache()
	laxParser := NewParserWithParsedCache(cache)
	laxParser.NoStrictSyntax = true
	strictParser := NewParserWithParsedCache(cache)

	// Lax parse succeeds, strict parse rejects, and lax entry is not evicted.
	laxFirst, err := laxParser.ParseTemplate(laxPath, catalog)
	require.NoError(t, err)
	_, err = strictParser.ParseTemplate(laxPath, catalog)
	require.Error(t, err, "strict parser must reject unknown YAML field")
	laxSecond, err := laxParser.ParseTemplate(laxPath, catalog)
	require.NoError(t, err)
	require.Same(t, laxFirst, laxSecond, "strict parse failure must not evict lax entry")

	// Lax parse followed by strict parse on a valid YAML keeps both entries without thrashing.
	laxValid1, err := laxParser.ParseTemplate(validPath, catalog)
	require.NoError(t, err)
	strictValid1, err := strictParser.ParseTemplate(validPath, catalog)
	require.NoError(t, err)
	laxValid2, err := laxParser.ParseTemplate(validPath, catalog)
	require.NoError(t, err)
	strictValid2, err := strictParser.ParseTemplate(validPath, catalog)
	require.NoError(t, err)
	require.Same(t, laxValid1, laxValid2, "strict parse must not evict lax entry")
	require.Same(t, strictValid1, strictValid2, "lax parse must not evict strict entry")
}

func TestParsedCacheCompileParseRespectsStrictness(t *testing.T) {
	const diskYAML = `id: compile-from-disk
info:
  name: compile from disk
  author: pdteam
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}"
    matchers:
      - type: word
        words:
          - HTTP
`
	dir := t.TempDir()
	path := filepath.Join(dir, "compile-strict.yaml")
	require.NoError(t, os.WriteFile(path, []byte(diskYAML), 0o600))
	catalog := disk.NewCatalog("")

	opts := types.DefaultOptions()
	opts.ExecutionId = t.Name()
	require.NoError(t, protocolstate.Init(opts))
	t.Cleanup(func() { protocolstate.Close(opts.ExecutionId) })

	cache := NewCache()
	// Store a lax entry with a sentinel ID so we can tell if Parse reused it.
	laxParser := NewParserWithParsedCache(cache)
	laxParser.NoStrictSyntax = true
	laxParsed, err := laxParser.ParseTemplate(path, catalog)
	require.NoError(t, err)
	laxTpl := laxParsed.(*Template)
	laxTpl.ID = "from-lax-cache"
	cache.StoreForSyntax(path, laxTpl, []byte(diskYAML), nil, true)

	// Strict Parse must ignore the lax cache entry and read from disk.
	strictParser := NewParserWithParsedCache(cache)
	strictOpts := &protocols.ExecutorOptions{
		Options: opts,
		Catalog: catalog,
		Parser:  strictParser,
	}
	gotStrict, err := Parse(path, nil, strictOpts)
	require.NoError(t, err)
	require.Equal(t, "compile-from-disk", gotStrict.ID, "strict Parse must not reuse a lax cached entry")

	// A strict cache entry can be reused by a lax Parse.
	strictTpl := &Template{
		ID:           "from-strict-cache",
		Info:         gotStrict.Info,
		RequestsHTTP: gotStrict.RequestsHTTP,
	}
	cache.Purge()
	cache.StoreForSyntax(path, strictTpl, []byte(diskYAML), nil, false)
	laxOpts := &protocols.ExecutorOptions{
		Options: opts,
		Catalog: catalog,
		Parser:  laxParser,
	}
	gotLax, err := Parse(path, nil, laxOpts)
	require.NoError(t, err)
	require.Equal(t, "from-strict-cache", gotLax.ID, "lax Parse may reuse a strict cached entry")
}

func TestParsedCacheStoreBackwardCompatibility(t *testing.T) {
	cache := NewCache()
	tplWithRaw := &Template{ID: "with-raw"}
	tplWithoutRaw := &Template{ID: "without-raw"}

	cache.Store("with-raw.yaml", tplWithRaw, []byte("id: with-raw"), nil)
	cache.StoreWithoutRaw("without-raw.yaml", tplWithoutRaw, nil)

	for _, noStrict := range []bool{false, true} {
		got, raw, err := cache.HasForSyntax("with-raw.yaml", noStrict)
		require.NoError(t, err)
		require.Same(t, tplWithRaw, got)
		require.Equal(t, []byte("id: with-raw"), raw)

		gotNoRaw, rawNil, err := cache.HasForSyntax("without-raw.yaml", noStrict)
		require.NoError(t, err)
		require.Same(t, tplWithoutRaw, gotNoRaw)
		require.Empty(t, rawNil)
	}

	gotHas, _, err := cache.Has("with-raw.yaml")
	require.NoError(t, err)
	require.Same(t, tplWithRaw, gotHas)

	gotGet, err := cache.Get("without-raw.yaml")
	require.NoError(t, err)
	require.Same(t, tplWithoutRaw, gotGet)
}

func TestParsedCacheConcurrentStrictAndLax(t *testing.T) {
	const laxYAML = `id: concurrent-lax
info:
  name: concurrent lax
  author: pdteam
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}"
    matchers:
      - type: word
        words:
          - HTTP
    bogus_field: typo
`
	const validYAML = `id: concurrent-valid
info:
  name: concurrent valid
  author: pdteam
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}"
    matchers:
      - type: word
        words:
          - HTTP
`
	dir := t.TempDir()
	laxPath := filepath.Join(dir, "concurrent-lax.yaml")
	validPath := filepath.Join(dir, "concurrent-valid.yaml")
	require.NoError(t, os.WriteFile(laxPath, []byte(laxYAML), 0o600))
	require.NoError(t, os.WriteFile(validPath, []byte(validYAML), 0o600))
	catalog := disk.NewCatalog("")

	cache := NewCache()
	laxParser := NewParserWithParsedCache(cache)
	laxParser.NoStrictSyntax = true
	strictParser := NewParserWithParsedCache(cache)

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(4)
		go func() {
			defer wg.Done()
			got, err := laxParser.ParseTemplate(laxPath, catalog)
			require.NoError(t, err)
			require.NotNil(t, got)
		}()
		go func() {
			defer wg.Done()
			_, err := strictParser.ParseTemplate(laxPath, catalog)
			require.Error(t, err)
		}()
		go func() {
			defer wg.Done()
			got, err := laxParser.ParseTemplate(validPath, catalog)
			require.NoError(t, err)
			require.NotNil(t, got)
		}()
		go func() {
			defer wg.Done()
			got, err := strictParser.ParseTemplate(validPath, catalog)
			require.NoError(t, err)
			require.NotNil(t, got)
		}()
	}
	wg.Wait()
}
