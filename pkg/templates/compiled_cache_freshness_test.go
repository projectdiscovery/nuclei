package templates_test

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/disk"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

// compiledCacheTemplate returns an http template whose only request path is path.
func compiledCacheTemplate(path string) string {
	return `id: compiled-cache

info:
  name: Compiled Cache
  author: pdteam
  severity: info

http:
  - method: GET
    path:
      - "` + path + `"
    matchers:
      - type: status
        status:
          - 200
`
}

// rewriteKeepingModTime replaces path with content and restores its
// modification time, which is what an unpacked archive or a copy that keeps
// times does.
func rewriteKeepingModTime(t *testing.T, path, content string) {
	t.Helper()

	info, err := os.Stat(path)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	require.NoError(t, os.Chtimes(path, info.ModTime(), info.ModTime()))

	after, err := os.Stat(path)
	require.NoError(t, err)
	require.True(t, after.ModTime().Equal(info.ModTime()), "the rewrite keeps the modification time")
	require.Equal(t, int64(len(content)), after.Size())
}

func parseWith(t *testing.T, options *types.Options, templatePath, dir string, parser *templates.Parser) *templates.Template {
	t.Helper()

	executerOptions := testutils.NewMockExecuterOptions(options.Copy(), nil)
	executerOptions.TemplatePath = templatePath
	executerOptions.Catalog = disk.NewCatalog(dir)
	executerOptions.Parser = parser

	template, err := templates.Parse(templatePath, nil, executerOptions)
	require.NoError(t, err)

	return template
}

// inPlacePreprocessor rewrites a marker inside the same backing array, which a
// custom Preprocessor is free to do.
type inPlacePreprocessor struct{}

func (inPlacePreprocessor) Exists(data []byte) bool { return bytes.Contains(data, []byte("/aaaa")) }

func (inPlacePreprocessor) ProcessNReturnData(data []byte) ([]byte, map[string]interface{}) {
	if i := bytes.Index(data, []byte("/aaaa")); i >= 0 {
		copy(data[i:], []byte("/bbbb"))
	}

	return data, nil
}

// TestCompiledCacheDigestDescribesTheSourceAsRead covers a preprocessor that
// rewrites the source in place: the digest has to describe the bytes as they
// were read, or every later parse of the unchanged file finds the entry stale
// and compiles the template again.
func TestCompiledCacheDigestDescribesTheSourceAsRead(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() {
		testutils.Cleanup(options)
	})

	dir := t.TempDir()
	templatePath := filepath.Join(dir, "in-place.yaml")
	source := compiledCacheTemplate("/aaaa")
	require.NoError(t, os.WriteFile(templatePath, []byte(source), 0o600))

	parser := templates.NewParser()
	executerOptions := testutils.NewMockExecuterOptions(options.Copy(), nil)
	executerOptions.TemplatePath = templatePath
	executerOptions.Catalog = disk.NewCatalog(dir)
	executerOptions.Parser = parser

	_, err := templates.Parse(templatePath, inPlacePreprocessor{}, executerOptions)
	require.NoError(t, err)

	digest, ok := parser.CompiledCache().Digest(templatePath)
	require.True(t, ok, "no compiled entry was stored")
	require.Equal(t, sha256.Sum256([]byte(source)), digest, "the stored digest describes the rewritten source")
}

// TestParseDoesNotReuseACompiledTemplateForAChangedFile covers the compiled
// cache an engine keeps for its lifetime: a template replaced without changing
// its size or modification time must not be served from it, because the
// compiled request and the verdict it carries belong to the old bytes.
func TestParseDoesNotReuseACompiledTemplateForAChangedFile(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() {
		testutils.Cleanup(options)
	})

	dir := t.TempDir()
	templatePath := filepath.Join(dir, "compiled-cache.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte(compiledCacheTemplate("/aaaa")), 0o600))

	// One parser, as an engine that owns its parser has.
	parser := templates.NewParser()
	require.Equal(t, "/aaaa", parseWith(t, options, templatePath, dir, parser).RequestsHTTP[0].Path[0])

	rewriteKeepingModTime(t, templatePath, compiledCacheTemplate("/bbbb"))

	second := parseWith(t, options, templatePath, dir, parser)
	require.Equal(t, "/bbbb", second.RequestsHTTP[0].Path[0], "the parse must come from the file as it is now")
}

// TestParseIgnoresACompiledEntryThatCarriesNoTemplate covers a caller of the
// exported compiled cache that stores an entry holding only an error: the entry
// has no template, so the parse must fall back to the file rather than
// dereference it.
func TestParseIgnoresACompiledEntryThatCarriesNoTemplate(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() {
		testutils.Cleanup(options)
	})

	dir := t.TempDir()
	templatePath := filepath.Join(dir, "no-template.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte(compiledCacheTemplate("/aaaa")), 0o600))

	parser := templates.NewParser()
	parser.CompiledCache().StoreWithoutRaw(templatePath, nil, errors.New("stored by a caller"))

	executerOptions := testutils.NewMockExecuterOptions(options.Copy(), nil)
	executerOptions.TemplatePath = templatePath
	executerOptions.Catalog = disk.NewCatalog(dir)
	executerOptions.Parser = parser

	// The stored error comes back; the entry is never dereferenced.
	template, err := templates.Parse(templatePath, nil, executerOptions)
	require.Error(t, err)
	require.Contains(t, err.Error(), "stored by a caller")
	require.Nil(t, template)
}

// BenchmarkCompiledCacheHit measures the cost of the freshness check on the
// compiled-cache hit path. Run it with -bench and compare with benchstat rather
// than carrying the timing in the unit test run.
func BenchmarkCompiledCacheHit(b *testing.B) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	b.Cleanup(func() { testutils.Cleanup(options) })

	dir := b.TempDir()
	const count = 200
	paths := make([]string, 0, count)
	for i := 0; i < count; i++ {
		path := filepath.Join(dir, fmt.Sprintf("t%03d.yaml", i))
		if err := os.WriteFile(path, []byte(compiledCacheTemplate(fmt.Sprintf("/p%03d", i))), 0o600); err != nil {
			b.Fatal(err)
		}
		paths = append(paths, path)
	}

	parser := templates.NewParser()
	for _, path := range paths {
		if _, err := parseForBenchmark(options, path, dir, parser); err != nil {
			b.Fatal(err)
		}
	}

	b.ResetTimer()
	for i := 0; b.Loop(); i++ {
		path := paths[i%count]
		if _, err := parseForBenchmark(options, path, dir, parser); err != nil {
			b.Fatal(err)
		}
	}
}

func parseForBenchmark(options *types.Options, templatePath, dir string, parser *templates.Parser) (*templates.Template, error) {
	executerOptions := testutils.NewMockExecuterOptions(options.Copy(), nil)
	executerOptions.TemplatePath = templatePath
	executerOptions.Catalog = disk.NewCatalog(dir)
	executerOptions.Parser = parser

	template, err := templates.Parse(templatePath, nil, executerOptions)
	// The mock options own a limiter that starts a worker goroutine and a
	// ticker, and nothing else stops it: a benchmark that builds one per
	// iteration would keep every one of them alive and measure its own growth.
	if executerOptions.RateLimiter != nil {
		executerOptions.RateLimiter.Stop()
	}

	return template, err
}

// TestCompiledCacheHitDoesNotFetchARemoteTemplate covers a template loaded from
// a URL: its compiled entry keeps no digest, because checking one would fetch
// the template again on every hit. The hit has to come from the cache alone.
func TestCompiledCacheHitDoesNotFetchARemoteTemplate(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	var requests atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		_, _ = w.Write([]byte(compiledCacheTemplate("/remote")))
	}))
	t.Cleanup(server.Close)

	parser := templates.NewParser()
	templateURL := server.URL + "/remote.yaml"

	for i := 0; i < 3; i++ {
		parsed, err := parseForBenchmark(options, templateURL, "", parser)
		require.NoError(t, err)
		require.Equal(t, "/remote", parsed.RequestsHTTP[0].Path[0])
	}

	require.Equal(t, int64(1), requests.Load(), "a cache hit must not fetch the template again")
}
