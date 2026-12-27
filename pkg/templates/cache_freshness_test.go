package templates_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/disk"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

// templateWithPath returns an http template whose only request path is path.
func templateWithPath(path string) string {
	return `id: stale-cache

info:
  name: Stale Cache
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

// rewriteKeepingStamp replaces path with content and restores its modification
// time, which is what an unpacked archive or a copy that preserves times does.
func rewriteKeepingStamp(t *testing.T, path, content string) {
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

// TestParseDoesNotReuseAParsedTemplateForAChangedFile covers a file replaced
// without changing its size or modification time: the parsed cache is shared
// between executions, so it must not hand the new file's parse the old bytes
// and the old verification verdict.
func TestParseDoesNotReuseAParsedTemplateForAChangedFile(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() {
		testutils.Cleanup(options)
	})

	dir := t.TempDir()
	templatePath := filepath.Join(dir, "stale-cache.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte(templateWithPath("/aaaa")), 0o600))

	// The first execution loads, parses and caches the template, which is the
	// order the loader uses.
	parent := templates.NewParser()
	tagFilter, err := templates.NewTagFilter(&templates.TagFilterConfig{})
	require.NoError(t, err)
	loaded, err := parent.LoadTemplate(templatePath, tagFilter, nil, disk.NewCatalog(dir))
	require.NoError(t, err)
	require.True(t, loaded)

	first := parseWithParser(t, options, templatePath, dir, parent)
	require.Equal(t, "/aaaa", first.RequestsHTTP[0].Path[0])

	// The file is replaced with different content of the same size, keeping its
	// modification time.
	rewriteKeepingStamp(t, templatePath, templateWithPath("/bbbb"))

	// A second execution shares the parsed cache with the first.
	second := parseWithParser(t, options, templatePath, dir, templates.NewExecutionParser(parent))
	require.Equal(t, "/bbbb", second.RequestsHTTP[0].Path[0], "the parse must come from the file as it is now")
}

func parseWithParser(t *testing.T, options *types.Options, templatePath, dir string, parser *templates.Parser) *templates.Template {
	t.Helper()

	executerOptions := testutils.NewMockExecuterOptions(options.Copy(), nil)
	executerOptions.TemplatePath = templatePath
	executerOptions.Catalog = disk.NewCatalog(dir)
	executerOptions.Parser = parser

	template, err := templates.Parse(templatePath, nil, executerOptions)
	require.NoError(t, err)

	return template
}

// TestParseDoesNotReuseAVerifiedVerdictForChangedContent covers the verdict
// itself: the signature verdict belongs to the bytes that were signed, so a
// file replaced with unsigned content of the same size and modification time
// must not keep it.
func TestParseDoesNotReuseAVerifiedVerdictForChangedContent(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() {
		testutils.Cleanup(options)
	})

	templateSigner := ciTemplateSigner(t)
	withDefaultTemplateSigner(t, templateSigner)

	dir := t.TempDir()
	templatePath := filepath.Join(dir, "stale-verdict.yaml")
	signed := signTemplateForTest(t, templateSigner, templateWithPath("/aaaa"))
	require.NoError(t, os.WriteFile(templatePath, []byte(signed), 0o600))

	parent := templates.NewParser()
	tagFilter, err := templates.NewTagFilter(&templates.TagFilterConfig{})
	require.NoError(t, err)
	loaded, err := parent.LoadTemplate(templatePath, tagFilter, nil, disk.NewCatalog(dir))
	require.NoError(t, err)
	require.True(t, loaded)
	require.True(t, parseWithParser(t, options, templatePath, dir, parent).Verified)

	// The replacement is unsigned, the same length as the signed file, and
	// keeps its modification time.
	replacement := templateWithPath("/bbbb")
	padding := len(signed) - len(replacement) - len("\n# ")
	require.Positive(t, padding)
	rewriteKeepingStamp(t, templatePath, replacement+"\n# "+strings.Repeat("x", padding))

	second := parseWithParser(t, options, templatePath, dir, templates.NewExecutionParser(parent))
	require.Equal(t, "/bbbb", second.RequestsHTTP[0].Path[0], "the parse must come from the file as it is now")
	require.False(t, second.Verified, "the verdict belongs to the bytes that were signed")
}

// TestParseTemplateDoesNotServeAStaleEntryAfterAMismatch covers the stat-based
// lookup the loader uses for filters. Once the bytes on disk stop matching the
// parse, that entry has to go: otherwise tag, severity and ID filters run
// against the old content and can drop a file whose new content matches.
func TestParseTemplateDoesNotServeAStaleEntryAfterAMismatch(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() {
		testutils.Cleanup(options)
	})

	dir := t.TempDir()
	templatePath := filepath.Join(dir, "stale-entry.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte(templateWithPath("/aaaa")), 0o600))

	parser := templates.NewParser()
	executerOptions := testutils.NewMockExecuterOptions(options.Copy(), nil)
	executerOptions.TemplatePath = templatePath
	executerOptions.Catalog = disk.NewCatalog(dir)
	executerOptions.Parser = parser

	cached, err := parser.ParseTemplate(templatePath, disk.NewCatalog(dir))
	require.NoError(t, err)
	require.Equal(t, "/aaaa", cached.(*templates.Template).RequestsHTTP[0].Path[0])

	rewriteKeepingStamp(t, templatePath, templateWithPath("/bbbb"))

	// Parse sees the mismatch and drops the entry it cannot trust.
	fresh := parseWithParser(t, options, templatePath, dir, parser)
	require.Equal(t, "/bbbb", fresh.RequestsHTTP[0].Path[0])

	// The stat-based lookup must not bring the old content back.
	after, err := parser.ParseTemplate(templatePath, disk.NewCatalog(dir))
	require.NoError(t, err)
	require.Equal(t, "/bbbb", after.(*templates.Template).RequestsHTTP[0].Path[0], "the stale entry is gone, not just bypassed once")
}

func TestLoadTemplateFiltersOnTheCurrentBytesBeforeCompilation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "metadata.yaml")
	addTag := func(tag string) string {
		return strings.Replace(templateWithPath("/status"), "  severity: info\n", "  severity: info\n  tags: "+tag+"\n", 1)
	}
	original, replacement := addTag("old"), addTag("new")
	require.Len(t, replacement, len(original))
	require.NoError(t, os.WriteFile(path, []byte(original), 0o600))

	catalog := disk.NewCatalog(dir)
	parser := templates.NewParser()
	originalFilter, err := templates.NewTagFilter(&templates.TagFilterConfig{Tags: []string{"old"}})
	require.NoError(t, err)
	loaded, err := parser.LoadTemplate(path, originalFilter, nil, catalog)
	require.NoError(t, err)
	require.True(t, loaded)

	rewriteKeepingStamp(t, path, replacement)
	newFilter, err := templates.NewTagFilter(&templates.TagFilterConfig{Tags: []string{"new"}})
	require.NoError(t, err)
	loaded, err = parser.LoadTemplate(path, newFilter, nil, catalog)
	require.NoError(t, err)
	require.True(t, loaded, "the new tag must be seen even if no compile has checked the source yet")

	loaded, err = parser.LoadTemplate(path, originalFilter, nil, catalog)
	require.NoError(t, err)
	require.False(t, loaded, "the old tag must not match the rewritten template")
}

// TestParseTemplateChecksAnExpandedIncludeAgainstTheFile covers a YAML template
// whose include directive is expanded before parsing. That entry keeps no raw
// bytes, because they cannot rebuild the parse, so it records the source it was
// read from and the file is compared against those instead.
func TestParseTemplateChecksAnExpandedIncludeAgainstTheFile(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() {
		testutils.Cleanup(options)
	})

	dir := t.TempDir()
	writeInclude := func(name, path string) string {
		full := filepath.Join(dir, name)
		body := "http:\n  - method: GET\n    path:\n      - \"" + path + "\"\n    matchers:\n      - type: status\n        status:\n          - 200\n"
		require.NoError(t, os.WriteFile(full, []byte(body), 0o600))

		return full
	}
	first, second := writeInclude("aaaa.yaml", "/aaaa"), writeInclude("bbbb.yaml", "/bbbb")

	sourceFor := func(include string) string {
		return "id: included-cache\n\ninfo:\n  name: Included Cache\n  author: pdteam\n  severity: info\n# !include:" + include + "\n"
	}
	root := filepath.Join(dir, "root.yaml")
	require.NoError(t, os.WriteFile(root, []byte(sourceFor(first)), 0o600))

	catalog := disk.NewCatalog(dir)
	parser := templates.NewParser()

	cached, err := parser.ParseTemplate(root, catalog)
	require.NoError(t, err)
	require.Equal(t, "/aaaa", cached.(*templates.Template).RequestsHTTP[0].Path[0])

	// The file is replaced with one that includes the other partial, keeping its
	// size and modification time.
	rewriteKeepingStamp(t, root, sourceFor(second))

	fresh, err := parser.ParseTemplate(root, catalog)
	require.NoError(t, err)
	require.Equal(t, "/bbbb", fresh.(*templates.Template).RequestsHTTP[0].Path[0], "the parse must come from the file as it is now")
}

// TestLoadTemplateRefreshesAnExpandedInclude covers a rewrite of the included
// file alone. The root's own bytes are unchanged, so the entry, which has no
// source bytes because its parse came from expanded content, cannot be checked
// against them: it is parsed again, and the filters see the include as it is.
func TestLoadTemplateRefreshesAnExpandedInclude(t *testing.T) {
	dir := t.TempDir()
	child := filepath.Join(dir, "child.yaml")
	require.NoError(t, os.WriteFile(child, []byte("tags: alpha\n"), 0o600))

	root := filepath.Join(dir, "root.yaml")
	source := `id: include-stale
info:
  name: Include stale
  author: pdteam
  severity: info
  # !include:child.yaml
http:
  - method: GET
    path:
      - "/status"
`
	require.NoError(t, os.WriteFile(root, []byte(source), 0o600))

	catalog := disk.NewCatalog(dir)
	parser := templates.NewParser()
	oldFilter, err := templates.NewTagFilter(&templates.TagFilterConfig{Tags: []string{"alpha"}})
	require.NoError(t, err)
	loaded, err := parser.LoadTemplate(root, oldFilter, nil, catalog)
	require.NoError(t, err)
	require.True(t, loaded)

	// The included file is rewritten to the same length and modification time.
	info, err := os.Stat(child)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(child, []byte("tags: gamma\n"), 0o600))
	require.NoError(t, os.Chtimes(child, info.ModTime(), info.ModTime()))

	newFilter, err := templates.NewTagFilter(&templates.TagFilterConfig{Tags: []string{"gamma"}})
	require.NoError(t, err)
	loaded, err = parser.LoadTemplate(root, newFilter, nil, catalog)
	require.NoError(t, err)
	require.True(t, loaded, "an expanded include must be read again, not served from the old parse")

	loaded, err = parser.LoadTemplate(root, oldFilter, nil, catalog)
	require.NoError(t, err)
	require.False(t, loaded, "the tag the include no longer carries must not match")
}

// TestLoadTemplateReprocessesARestoredInclude covers an include whose file was
// missing when the template was first read. The read reports the missing file
// rather than loading the template with the directive still in it, and the root's
// bytes do not change when the file appears, but the parse does: the entry has to
// be read again rather than served on matching bytes.
func TestLoadTemplateReprocessesARestoredInclude(t *testing.T) {
	dir := t.TempDir()
	child := filepath.Join(dir, "child.yaml")
	root := filepath.Join(dir, "root.yaml")
	source := `id: include-restored
info:
  name: Include restored
  author: pdteam
  severity: info
  # !include:child.yaml
http:
  - method: GET
    path:
      - "/status"
`
	require.NoError(t, os.WriteFile(root, []byte(source), 0o600))

	catalog := disk.NewCatalog(dir)
	parser := templates.NewParser()
	alphaFilter, err := templates.NewTagFilter(&templates.TagFilterConfig{Tags: []string{"alpha"}})
	require.NoError(t, err)

	_, err = parser.LoadTemplate(root, alphaFilter, nil, catalog)
	require.Error(t, err, "a template whose include is missing is reported, not loaded without it")
	require.Contains(t, err.Error(), "child.yaml")

	// The include appears after the first read, and the root is unchanged.
	require.NoError(t, os.WriteFile(child, []byte("tags: alpha\n"), 0o600))

	loaded, err := parser.LoadTemplate(root, alphaFilter, nil, catalog)
	require.NoError(t, err)
	require.True(t, loaded, "the restored include has to be read again")
}

// TestLoadTemplateWarmUpDoesNotServeTheOldBytes covers the order the loader uses
// and the compiled cache follows: LoadTemplate warms the parsed cache, the file
// changes, and the parse that compiles has to come from the file as it is now.
// A compiled entry built from the warm-up's bytes is served for content that is
// gone, and every later parse recompiles those same old bytes.
func TestLoadTemplateWarmUpDoesNotServeTheOldBytes(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() {
		testutils.Cleanup(options)
	})

	dir := t.TempDir()
	templatePath := filepath.Join(dir, "warm-up.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte(templateWithPath("/aaaa")), 0o600))

	// the loader parses the template before anything compiles it
	parser := templates.NewParser()
	tagFilter, err := templates.NewTagFilter(&templates.TagFilterConfig{})
	require.NoError(t, err)
	loaded, err := parser.LoadTemplate(templatePath, tagFilter, nil, disk.NewCatalog(dir))
	require.NoError(t, err)
	require.True(t, loaded)

	// the file is replaced with different content of the same size, keeping its
	// modification time
	rewriteKeepingStamp(t, templatePath, templateWithPath("/bbbb"))

	first := parseWithParser(t, options, templatePath, dir, parser)
	require.Equal(t, "/bbbb", first.RequestsHTTP[0].Path[0],
		"the parse must come from the file, not from the bytes the warm-up left")

	// the same parser again: an engine keeps one for its lifetime, so the second
	// parse must not fall back to the entry the first one compiled from.
	second := parseWithParser(t, options, templatePath, dir, parser)
	require.Equal(t, "/bbbb", second.RequestsHTTP[0].Path[0],
		"a later parse must not serve the compiled requests of the old bytes")
}
