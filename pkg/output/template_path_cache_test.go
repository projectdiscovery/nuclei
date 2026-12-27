package output

import (
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
	"github.com/projectdiscovery/nuclei/v3/pkg/keys"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils"
	"github.com/stretchr/testify/require"
)

// withTemplatesDirectory points the templates directory at dir for the
// duration of a test. The directory is process-wide configuration, so the
// previous value is restored when the test ends.
func withTemplatesDirectory(t *testing.T, dir string) {
	t.Helper()
	previous := config.DefaultConfig.TemplatesDirectory
	config.DefaultConfig.TemplatesDirectory = dir
	t.Cleanup(func() { config.DefaultConfig.TemplatesDirectory = previous })
}

// newTemplateTestWriter returns a writer that writes JSON records nowhere: the
// tests care about what the writer puts on the event, not where it goes.
func newTemplateTestWriter() *StandardWriter {
	return &StandardWriter{json: true, mutex: &sync.Mutex{}, DisableStdout: true}
}

func writeTemplateEvent(t *testing.T, w *StandardWriter, templatePath, templateID, verifier string) *ResultEvent {
	t.Helper()
	event := &ResultEvent{
		TemplateID:       templateID,
		TemplatePath:     templatePath,
		TemplateVerifier: verifier,
		Type:             "http",
		Host:             "example.com",
		Matched:          "https://example.com/",
	}
	require.NoError(t, w.Write(event))
	return event
}

// The cache must answer exactly what the uncached resolution answers. This
// compares the two across the shapes a template path takes: inside the
// templates directory, outside it, below a symlinked directory, and with and
// without the verifier that marks a template as coming from the repository.
func TestTemplatePathURLMatchesUncachedResolution(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "http", "cves"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "http", "cves", "a.yaml"), []byte("id: a\n"), 0o644))

	linked := filepath.Join(t.TempDir(), "templates-link")
	require.NoError(t, os.Symlink(dir, linked))

	outside := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(outside, "b.yaml"), []byte("id: b\n"), 0o644))

	withTemplatesDirectory(t, dir)
	w := newTemplateTestWriter()

	cases := []struct {
		name     string
		path     string
		id       string
		verifier string
	}{
		{name: "inside the templates directory", path: filepath.Join(dir, "http", "cves", "a.yaml"), id: "a", verifier: keys.PDVerifier},
		{name: "inside, no verifier", path: filepath.Join(dir, "http", "cves", "a.yaml"), id: "a"},
		{name: "below a symlinked directory", path: filepath.Join(linked, "http", "cves", "a.yaml"), id: "a", verifier: keys.PDVerifier},
		{name: "outside the templates directory", path: filepath.Join(outside, "b.yaml"), id: "b", verifier: keys.PDVerifier},
		{name: "file that does not exist", path: filepath.Join(dir, "missing.yaml"), id: "missing"},
		{name: "empty path", path: "", id: "a"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wantPath, wantURL := utils.TemplatePathURL(tc.path, tc.id, tc.verifier)
			for attempt := 0; attempt < 3; attempt++ {
				gotPath, gotURL := w.templatePathURL(tc.path, tc.id, tc.verifier)
				require.Equal(t, wantPath, gotPath)
				require.Equal(t, wantURL, gotURL)
			}
		})
	}
}

// The relative path a result reports depends on the templates directory, so a
// cached answer taken under one directory would be wrong under another. The
// cache has to notice the change rather than keep answering for the old one.
func TestTemplatePathCacheFollowsTemplatesDirectoryChange(t *testing.T) {
	// The same file is asked for under a directory and then under its parent, so
	// it reports a different relative path each time. Asking for a different file
	// each time would miss the cache on its own and hide a stale entry.
	root := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(root, "sub"), 0o755))
	template := filepath.Join(root, "sub", "a.yaml")
	require.NoError(t, os.WriteFile(template, []byte("id: a\n"), 0o644))

	withTemplatesDirectory(t, filepath.Join(root, "sub"))
	w := newTemplateTestWriter()

	underSub := writeTemplateEvent(t, w, template, "a", "")
	require.Equal(t, "a.yaml", underSub.Template)

	withTemplatesDirectory(t, root)

	underRoot := writeTemplateEvent(t, w, template, "a", "")
	require.Equal(t, filepath.Join("sub", "a.yaml"), underRoot.Template,
		"the entry stored for the file under its own directory must not answer for the parent directory")

	// The same path asked again under the new directory is still right.
	again := writeTemplateEvent(t, w, template, "a", "")
	require.Equal(t, filepath.Join("sub", "a.yaml"), again.Template)
}

// A path resolved under one template id must not answer for another: the
// repository URL is built from the id, so a hit carries the id it was stored
// for and a different id re-resolves.
func TestTemplatePathCacheKeepsIdsApart(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "a.yaml"), []byte("id: a\n"), 0o644))
	withTemplatesDirectory(t, dir)

	w := newTemplateTestWriter()

	first := writeTemplateEvent(t, w, filepath.Join(dir, "a.yaml"), "first-id", keys.PDVerifier)
	require.Equal(t, utils.TemplatesRepoURL+"first-id", first.TemplateURL)

	second := writeTemplateEvent(t, w, filepath.Join(dir, "a.yaml"), "second-id", keys.PDVerifier)
	require.Equal(t, utils.TemplatesRepoURL+"second-id", second.TemplateURL)

	third := writeTemplateEvent(t, w, filepath.Join(dir, "a.yaml"), "first-id", "")
	require.Equal(t, "", third.TemplateURL)
}

// The cache is bounded so a writer fed synthetic, ever-changing template paths
// cannot grow it without end. Overflowing it must cost a re-resolution, never a
// wrong answer.
func TestTemplatePathCacheIsBounded(t *testing.T) {
	dir := t.TempDir()
	withTemplatesDirectory(t, dir)

	w := newTemplateTestWriter()

	total := maxTemplatePathEntries + 64
	for i := 0; i < total; i++ {
		path := filepath.Join(dir, "t", "template-"+strconv.Itoa(i)+".yaml")
		event := &ResultEvent{TemplateID: "t", TemplatePath: path, Type: "http", Host: "example.com"}
		require.NoError(t, w.Write(event))
		require.Equal(t, filepath.Join("t", "template-"+strconv.Itoa(i)+".yaml"), event.Template)
	}

	require.LessOrEqual(t, w.templatePaths.size(), maxTemplatePathEntries)
}

// Reaching the bound evicts one entry, not the whole cache: the templates
// that ran before the overflow stay remembered and do not have to resolve
// their paths again.
func TestTemplatePathCacheEvictsOneEntryAtBound(t *testing.T) {
	c := &templatePathCache{}
	for i := 0; i < maxTemplatePathEntries; i++ {
		key := "template-" + strconv.Itoa(i) + ".yaml"
		c.store(key, templateLocation{path: key})
	}
	require.Equal(t, maxTemplatePathEntries, c.size())

	c.store("overflow.yaml", templateLocation{path: "overflow.yaml"})
	require.Equal(t, maxTemplatePathEntries, c.size())

	c.mu.Lock()
	defer c.mu.Unlock()
	require.Contains(t, c.entries, "overflow.yaml")
	evicted := 0
	for i := 0; i < maxTemplatePathEntries; i++ {
		key := "template-" + strconv.Itoa(i) + ".yaml"
		if _, ok := c.entries[key]; !ok {
			evicted++
		}
	}
	require.Equal(t, 1, evicted)
}

// A failure event with a verifier resolves its template path once and keeps
// the verifier on the event it writes, so the write that follows hits the
// entry the failure already stored instead of resolving again with no verifier.
func TestWriteFailureResolvesTemplatePathOnce(t *testing.T) {
	dir := t.TempDir()
	templateFile := filepath.Join(dir, "http", "a.yaml")
	require.NoError(t, os.MkdirAll(filepath.Dir(templateFile), 0o755))
	require.NoError(t, os.WriteFile(templateFile, []byte("id: a\n"), 0o644))
	withTemplatesDirectory(t, dir)

	w := newTemplateTestWriter()
	w.matcherStatus = true
	before := templatePathResolutions.Load()
	wrapped := &InternalWrappedEvent{InternalEvent: InternalEvent{
		"template-path":     templateFile,
		"template-id":       "a",
		"template-verifier": keys.PDVerifier,
		"type":              "http",
		"host":              "http://example.com",
		"response":          "HTTP/1.1 200 OK\r\n\r\nbody",
	}}
	require.NoError(t, w.WriteFailure(wrapped))
	require.Equal(t, int64(1), templatePathResolutions.Load()-before)

	require.NoError(t, w.WriteFailure(wrapped))
	require.Equal(t, int64(1), templatePathResolutions.Load()-before)
	require.Equal(t, 1, w.templatePaths.size())
}

// A template that matches many times must resolve its location once. This is
// the behaviour the walk-per-result bug broke: the cache holds one entry after
// a hundred results for the same template.
func TestWriteResolvesTemplateOncePerTemplate(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "http"), 0o755))
	templateFile := filepath.Join(dir, "http", "a.yaml")
	require.NoError(t, os.WriteFile(templateFile, []byte("id: a\n"), 0o644))
	withTemplatesDirectory(t, dir)

	w := newTemplateTestWriter()
	before := templatePathResolutions.Load()
	for i := 0; i < 100; i++ {
		event := writeTemplateEvent(t, w, templateFile, "a", keys.PDVerifier)
		require.Equal(t, filepath.Join("http", "a.yaml"), event.Template)
	}
	require.Equal(t, int64(1), templatePathResolutions.Load()-before)
	require.Equal(t, 1, w.templatePaths.size())
}

// Every result a scan writes for a template repeats that template's
// filesystem walk, and the walk is what makes the write allocate beyond
// formatting the record: the canonicalized paths, the relative path and the
// slices that hold them. One walk per template means the per-result cost stops
// depending on how many times the template matched.
//
// Resolving the path on every result costs 53 allocations per write against 19
// when the path is resolved once, and 3.3KB of garbage with it, so the bound
// sits between the two.
//
// The race detector instruments every memory access and allocates for its own
// bookkeeping, which moves both numbers far above the bound, so this assertion
// only runs in a build without it. TestWriteResolvesTemplateOncePerTemplate
// guards the same contract there and does not depend on allocation counts.
func TestWriteDoesNotAllocatePerResultForTemplatePath(t *testing.T) {
	if raceDetectorEnabled {
		t.Skip("allocation counts are not comparable under the race detector")
	}

	dir := t.TempDir()
	templateFile := filepath.Join(dir, "http", "cves", "cve-2026-0001.yaml")
	require.NoError(t, os.MkdirAll(filepath.Dir(templateFile), 0o755))
	require.NoError(t, os.WriteFile(templateFile, []byte("id: cve-2026-0001\n"), 0o644))
	withTemplatesDirectory(t, dir)

	w := newTemplateTestWriter()
	event := writeTemplateEvent(t, w, templateFile, "cve-2026-0001", keys.PDVerifier)
	require.Equal(t, filepath.Join("http", "cves", "cve-2026-0001.yaml"), event.Template)

	allocs := testing.AllocsPerRun(20, func() {
		require.NoError(t, w.Write(event))
	})
	require.Less(t, allocs, 30.0)
}
