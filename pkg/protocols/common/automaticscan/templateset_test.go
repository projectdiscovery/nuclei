package automaticscan

import (
	"fmt"
	"os"
	"path/filepath"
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

	hits, misses := service.templateSets.stats()
	require.Equal(t, 1, hits)
	require.Equal(t, 1, misses)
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

	_, misses := service.templateSets.stats()
	require.Equal(t, 2, misses)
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
