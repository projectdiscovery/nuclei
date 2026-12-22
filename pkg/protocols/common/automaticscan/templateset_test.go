package automaticscan

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/disk"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/loader"
	"github.com/projectdiscovery/nuclei/v3/pkg/input/provider"
	"github.com/projectdiscovery/nuclei/v3/pkg/loader/workflow"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/stretchr/testify/require"
)

const templateSetTestTemplate = `id: set-%d

info:
  name: set template %d
  author: bench
  severity: info
  tags: tech-set

http:
  - method: GET
    path:
      - "{{BaseURL}}/p%d"
    matchers:
      - type: status
        status:
          - 200
`

func writeTemplateSet(t *testing.T, dir string, count int) {
	t.Helper()
	for i := 0; i < count; i++ {
		name := filepath.Join(dir, fmt.Sprintf("t%d.yaml", i))
		require.NoError(t, os.WriteFile(name, []byte(fmt.Sprintf(templateSetTestTemplate, i, i, i)), 0o600))
	}
}

// newTemplateSetService builds a service whose store reads the given directory,
// the way -as builds one over the user's template directories.
func newTemplateSetService(tb testing.TB, dir string) *Service {
	tb.Helper()
	options := testutils.DefaultOptions.Copy()
	options.Logger = &gologger.Logger{}
	options.ExecutionId = "test-template-set"
	testutils.Init(options)

	catalog := disk.NewCatalog(config.DefaultConfig.TemplatesDirectory)
	executerOpts := testutils.NewMockExecuterOptions(options, nil)
	executerOpts.Parser = templates.NewParser()
	workflowLoader, err := workflow.NewLoader(executerOpts)
	require.NoError(tb, err)
	executerOpts.WorkflowLoader = workflowLoader

	store, err := loader.New(loader.NewConfig(options, catalog, executerOpts))
	require.NoError(tb, err)

	return &Service{
		opts:         executerOpts,
		store:        store,
		templateDirs: []string{dir},
		ServiceOpts: Options{
			ExecuterOpts: executerOpts,
			Store:        store,
			Target:       provider.NewSimpleInputProviderWithUrls("test", "http://127.0.0.1"),
		},
		templateSets: newTemplateSetCache(),
	}
}

func TestTemplateSetIsLoadedOnceWhileTheTemplatesAreUnchanged(t *testing.T) {
	dir := t.TempDir()
	writeTemplateSet(t, dir, 2)
	service := newTemplateSetService(t, dir)

	first, err := service.loadTemplatesWithTags([]string{"tech-set"})
	require.NoError(t, err)
	require.Len(t, first, 2)

	// the same tag set in another order is the same set
	second, err := service.loadTemplatesWithTags([]string{"tech-set"})
	require.NoError(t, err)
	require.Len(t, second, 2)
	require.Same(t, first[0], second[0], "the second host reuses the loaded set")

	hits, misses, loads := service.templateSets.stats()
	require.Equal(t, 1, hits)
	require.Equal(t, 1, misses)
	require.Equal(t, 1, loads)
}

func TestTemplateSetIsReloadedAfterAnEdit(t *testing.T) {
	dir := t.TempDir()
	writeTemplateSet(t, dir, 1)
	service := newTemplateSetService(t, dir)

	first, err := service.loadTemplatesWithTags([]string{"tech-set"})
	require.NoError(t, err)
	require.Equal(t, 1, first[0].TotalRequests)

	// a template edited between two hosts is read again for the second host
	edited := `id: set-0

info:
  name: set template 0
  author: bench
  severity: info
  tags: tech-set

http:
  - method: GET
    path:
      - "{{BaseURL}}/p0"
      - "{{BaseURL}}/p1"
    matchers:
      - type: status
        status:
          - 200
`
	require.NoError(t, os.WriteFile(filepath.Join(dir, "t0.yaml"), []byte(edited), 0o600))

	second, err := service.loadTemplatesWithTags([]string{"tech-set"})
	require.NoError(t, err)
	require.Equal(t, 2, second[0].TotalRequests, "the edited template is loaded again")

	_, misses, loads := service.templateSets.stats()
	require.Equal(t, 2, misses)
	require.Equal(t, 2, loads)
}

func TestTemplateSetIsReloadedAfterARemoval(t *testing.T) {
	dir := t.TempDir()
	writeTemplateSet(t, dir, 2)
	service := newTemplateSetService(t, dir)

	first, err := service.loadTemplatesWithTags([]string{"tech-set"})
	require.NoError(t, err)
	require.Len(t, first, 2)

	require.NoError(t, os.Remove(filepath.Join(dir, "t1.yaml")))

	second, err := service.loadTemplatesWithTags([]string{"tech-set"})
	require.NoError(t, err)
	require.Len(t, second, 1, "a removed template is not served from the cache")
}

// Hosts that detected the same tags reach the loader together: one of them
// loads the set and the rest wait for that result instead of loading it again.
func TestTemplateSetIsLoadedOnceForConcurrentHosts(t *testing.T) {
	dir := t.TempDir()
	writeTemplateSet(t, dir, 5)
	service := newTemplateSetService(t, dir)

	const hosts = 16
	results := make([][]*templates.Template, hosts)
	errs := make([]error, hosts)
	var wg sync.WaitGroup
	for i := 0; i < hosts; i++ {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			results[index], errs[index] = service.loadTemplatesWithTags([]string{"tech-set"})
		}(i)
	}
	wg.Wait()

	for i := 0; i < hosts; i++ {
		require.NoError(t, errs[i])
		require.Len(t, results[i], 5)
		require.Same(t, results[0][0], results[i][0], "host %d got a different set", i)
	}
	_, _, loads := service.templateSets.stats()
	require.Equal(t, 1, loads, "the set is loaded once for all hosts")
}

// Two different tag sets are two different sets: one is not served for the
// other.
func TestTemplateSetIsPerTagSet(t *testing.T) {
	dir := t.TempDir()
	writeTemplateSet(t, dir, 1)
	// a second template that only the second tag set selects
	other := filepath.Join(dir, "other.yaml")
	require.NoError(t, os.WriteFile(other, []byte(`id: other-0

info:
  name: other template
  author: bench
  severity: info
  tags: tech-other

http:
  - method: GET
    path:
      - "{{BaseURL}}/other"
    matchers:
      - type: status
        status:
          - 200
`), 0o600))

	service := newTemplateSetService(t, dir)

	first, err := service.loadTemplatesWithTags([]string{"tech-set"})
	require.NoError(t, err)
	require.Len(t, first, 1)

	second, err := service.loadTemplatesWithTags([]string{"tech-other"})
	require.NoError(t, err)
	require.Len(t, second, 1)
	require.NotEqual(t, first[0].ID, second[0].ID, "the second tag set got its own templates")

	_, _, loads := service.templateSets.stats()
	require.Equal(t, 2, loads)
}

// A tag can contain the separator the key used to join tags with, so two
// different tag sets must not produce one key.
func TestTemplateSetKeyDistinguishesACommaInATag(t *testing.T) {
	require.NotEqual(t, templateSetKey([]string{"x,y"}), templateSetKey([]string{"x", "y"}))
	require.Equal(t, templateSetKey([]string{"a", "b"}), templateSetKey([]string{"b", "a"}))
}

// The flight that loads a set must be keyed by the catalog it was loaded from,
// so a host that saw a changed catalog does not join a flight that read the old
// one.
func TestTemplateSetFlightKeyIncludesTheFingerprint(t *testing.T) {
	first := templateSetFlightKey("tags", "fingerprint-one")
	second := templateSetFlightKey("tags", "fingerprint-two")
	require.NotEqual(t, first, second)
	require.Equal(t, first, templateSetFlightKey("tags", "fingerprint-one"))
}

// With template caching turned off the set has to be loaded again for every
// host, the way it is parsed again.
func TestTemplateSetIsReloadedWhenCachingIsDisabled(t *testing.T) {
	dir := t.TempDir()
	writeTemplateSet(t, dir, 1)
	service := newTemplateSetService(t, dir)
	service.opts.Options.DoNotCacheTemplates = true
	service.ServiceOpts.ExecuterOpts.Options.DoNotCacheTemplates = true

	first, err := service.loadTemplatesWithTags([]string{"tech-set"})
	require.NoError(t, err)
	second, err := service.loadTemplatesWithTags([]string{"tech-set"})
	require.NoError(t, err)

	require.NotSame(t, first[0], second[0], "a host with caching off loads its own set")
	hits, misses, loads := service.templateSets.stats()
	require.Equal(t, 0, hits)
	require.Equal(t, 0, misses)
	require.Equal(t, 0, loads)
}

// A template the parser rejects fails the same way for every host, so the
// hosts share one load of the rest and the broken template is left out for all
// of them.
func TestTemplateSetExcludesABrokenTemplateForEveryHost(t *testing.T) {
	dir := t.TempDir()
	writeTemplateSet(t, dir, 2)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "broken.yaml"), []byte("id: broken\ninfo: [not, a, map]\n"), 0o600))
	service := newTemplateSetService(t, dir)

	first, err := service.loadTemplatesWithTags([]string{"tech-set"})
	require.NoError(t, err)
	require.Len(t, first, 2)

	second, err := service.loadTemplatesWithTags([]string{"tech-set"})
	require.NoError(t, err)
	require.Len(t, second, 2)

	for _, loaded := range append(first, second...) {
		require.NotEqual(t, "broken", loaded.ID, "the broken template is not served")
	}
	_, _, loads := service.templateSets.stats()
	require.Equal(t, 1, loads, "the broken template does not make every host load again")
}
