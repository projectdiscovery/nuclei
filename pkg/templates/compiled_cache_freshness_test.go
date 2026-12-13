package templates_test

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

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

// TestCompiledCacheHitCost measures the cost of the freshness check on the
// compiled-cache hit path.
func TestCompiledCacheHitCost(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	dir := t.TempDir()
	const count = 200
	paths := make([]string, 0, count)
	for i := 0; i < count; i++ {
		path := filepath.Join(dir, fmt.Sprintf("t%03d.yaml", i))
		require.NoError(t, os.WriteFile(path, []byte(compiledCacheTemplate(fmt.Sprintf("/p%03d", i))), 0o600))
		paths = append(paths, path)
	}

	parser := templates.NewParser()
	for _, path := range paths {
		parseWith(t, options, path, dir, parser)
	}

	const rounds = 10
	start := time.Now()
	for round := 0; round < rounds; round++ {
		for _, path := range paths {
			parseWith(t, options, path, dir, parser)
		}
	}
	elapsed := time.Since(start)
	t.Logf("COST compiled-cache hit %v per template (%d templates, %d rounds)", elapsed/(rounds*count), count, rounds)
}
