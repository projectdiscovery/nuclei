package automaticscan

//nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/gologger"
	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/disk"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/loader"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/automaticscan/techgraph"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
)

const clusterableTemplate = `id: %s

info:
  name: %s
  author: test
  severity: info
  tags: %s

http:
  - method: GET
    path:
      - "{{BaseURL}}/"
    matchers:
      - type: word
        words:
          - "%s"
`

// newGraphService builds a service whose universe is the templates in dir,
// selected through graph.
//
//nolint:exhaustruct,exhaustruct_v5 // fixtures keep zero-value defaults
func newGraphService(t *testing.T, dir string, graph *techgraph.Graph, tier techgraph.Tier, userTags []string) *Service {
	t.Helper()

	options := testutils.DefaultOptions.Copy()
	options.Logger = &gologger.Logger{}
	options.ExecutionId = t.Name()
	options.Tags = userTags
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	catalog := disk.NewCatalog(dir)
	executerOpts := testutils.NewMockExecuterOptions(options, nil)
	executerOpts.Catalog = catalog
	executerOpts.Parser = templates.NewParser()

	store, err := loader.New(loader.NewConfig(options, catalog, executerOpts))
	require.NoError(t, err)

	return &Service{
		opts:         executerOpts,
		store:        store,
		ServiceOpts:  Options{ExecuterOpts: executerOpts, Store: store},
		templateDirs: []string{dir},
		selector:     techgraph.NewSelector(graph),
		tier:         tier,
	}
}

func writeTemplate(t *testing.T, dir, id, tags string) {
	t.Helper()
	body := fmt.Sprintf(clusterableTemplate, id, id, tags, id)
	require.NoError(t, os.WriteFile(filepath.Join(dir, id+".yaml"), []byte(body), 0o600))
}

// Clustering must not change the templates of the universe that every target
// shares: a later target running one of them alone would report the cluster id.
func TestSelectWithGraphLeavesUniverseUnclustered(t *testing.T) {
	dir := t.TempDir()
	writeTemplate(t, dir, "wp-one", "wordpress")
	writeTemplate(t, dir, "wp-two", "wordpress")

	graph := &techgraph.Graph{Techs: map[string]*techgraph.Tech{
		"wordpress": {ID: "wordpress", Product: "wordpress", Templates: []techgraph.TemplateRef{{ID: "wp-one"}, {ID: "wp-two"}}},
	}}
	service := newGraphService(t, dir, graph, techgraph.TierLean, nil)

	input := contextargs.NewMetaInput()
	input.Input = "http://127.0.0.1"

	universe, err := service.ensureUniverse()
	require.NoError(t, err)
	require.Len(t, universe, 2)

	for range 2 {
		out := service.selectWithGraph(input, []string{"wordpress"})
		require.Len(t, out, 1, "the two templates send one request")
		require.Contains(t, out[0].ID, "cluster-")
	}

	for _, id := range []string{"wp-one", "wp-two"} {
		for _, req := range universe[id].RequestsHTTP {
			require.Equal(t, id, req.Options().TemplateID, "the shared template keeps its own id")
		}
	}
}

// Tags the user passes with -tags select every template that carries them, as on
// the legacy path, not only the ones the graph links to the detected tech.
func TestSelectWithGraphHonoursUserTags(t *testing.T) {
	dir := t.TempDir()
	writeTemplate(t, dir, "wp-one", "wordpress")
	writeTemplate(t, dir, "wp-cve", "wordpress,cve")
	writeTemplate(t, dir, "some-cve", "cve")

	graph := &techgraph.Graph{Techs: map[string]*techgraph.Tech{
		"wordpress": {ID: "wordpress", Product: "wordpress", Templates: []techgraph.TemplateRef{{ID: "wp-one"}, {ID: "wp-cve"}}},
	}}
	service := newGraphService(t, dir, graph, techgraph.TierBalanced, []string{"cve"})
	service.opts.Options.DisableClustering = true

	input := contextargs.NewMetaInput()
	input.Input = "http://127.0.0.1"

	out := service.selectWithGraph(input, []string{"wordpress", "cve"})
	ids := make([]string, 0, len(out))
	for _, tpl := range out {
		ids = append(ids, tpl.ID)
	}
	require.ElementsMatch(t, []string{"some-cve", "wp-cve"}, ids)
}

// A -t template outside the templates directory, tagged with a detected tech,
// is selected as on the legacy path although the graph doesn't know it.
func TestSelectWithGraphKeepsCustomTemplates(t *testing.T) {
	dir := t.TempDir()
	writeTemplate(t, dir, "wp-one", "wordpress")
	writeTemplate(t, dir, "my-wp-check", "wordpress")
	writeTemplate(t, dir, "my-php-check", "php")
	writeTemplate(t, dir, "my-two-techs", "wordpress,joomla")
	nested := filepath.Join(dir, "http", "cves")
	require.NoError(t, os.MkdirAll(nested, 0o755))
	writeTemplate(t, nested, "my-nested-php", "php")

	graph := &techgraph.Graph{Techs: map[string]*techgraph.Tech{
		"wordpress": {ID: "wordpress", Product: "wordpress", Aliases: []string{"wordpress"}, Templates: []techgraph.TemplateRef{{ID: "wp-one"}}},
		"joomla":    {ID: "joomla", Product: "joomla", Aliases: []string{"joomla"}, Templates: []techgraph.TemplateRef{{ID: "jm-one"}}},
		"php":       {ID: "php", Product: "php", Aliases: []string{"php"}, Templates: []techgraph.TemplateRef{{ID: "php-one"}}},
	}}
	service := newGraphService(t, dir, graph, techgraph.TierBalanced, nil)
	service.opts.Options.DisableClustering = true

	input := contextargs.NewMetaInput()
	input.Input = "http://127.0.0.1"

	out := service.selectWithGraph(input, []string{"wordpress", "php"})
	ids := make([]string, 0, len(out))
	for _, tpl := range out {
		ids = append(ids, tpl.ID)
	}
	require.ElementsMatch(t, []string{"my-wp-check", "my-php-check", "my-two-techs", "my-nested-php", "wp-one"}, ids)
}
