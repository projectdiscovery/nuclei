package workflow

import (
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/catalog"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/stringslice"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/dns"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	templateTypes "github.com/projectdiscovery/nuclei/v3/pkg/templates/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/stats"
	"github.com/projectdiscovery/nuclei/v3/pkg/workflows"
	"github.com/stretchr/testify/require"
)

type countingCatalog struct {
	catalog.Catalog
	paths []string
	walks int
}

func (c *countingCatalog) GetTemplatesPath([]string) ([]string, map[string]error) {
	c.walks++
	return c.paths, nil
}

type countingParser struct {
	templates map[string]*templates.Template
	parses    map[string]int
}

func (p *countingParser) ParseTemplate(path string, _ catalog.Catalog) (any, error) {
	p.parses[path]++
	return p.templates[path], nil
}

func (p *countingParser) LoadTemplate(string, any, []string, catalog.Catalog) (bool, error) {
	panic("tag lookups must not reparse through LoadTemplate")
}

func (p *countingParser) LoadWorkflow(string, catalog.Catalog) (bool, error) {
	return false, nil
}

func TestGetTemplatePathsByTagsReadsTemplatesDirectoryOnce(t *testing.T) {
	template := func(id, tags string) *templates.Template {
		return &templates.Template{ID: id, Info: model.Info{
			Name:           id,
			Authors:        stringslice.StringSlice{Value: "author"},
			Tags:           stringslice.StringSlice{Value: tags},
			SeverityHolder: severity.Holder{Severity: severity.Info},
		}}
	}
	parser := &countingParser{
		templates: map[string]*templates.Template{
			"wordpress.yaml": template("wordpress", "wordpress"),
			"jira.yaml":      template("jira", "jira"),
		},
		parses: make(map[string]int),
	}
	cat := &countingCatalog{paths: []string{"wordpress.yaml", "jira.yaml"}}
	loader, err := NewLoader(&protocols.ExecutorOptions{Options: types.DefaultOptions(), Catalog: cat, Parser: parser})
	require.NoError(t, err)
	walksBeforeLookups := cat.walks

	require.Equal(t, []string{"wordpress.yaml"}, loader.GetTemplatePathsByTags([]string{"wordpress"}, false))
	require.Equal(t, []string{"jira.yaml"}, loader.GetTemplatePathsByTags([]string{"jira"}, false))

	require.Equal(t, 1, cat.walks-walksBeforeLookups, "templates directory walked per lookup")
	require.Equal(t, map[string]int{"wordpress.yaml": 1, "jira.yaml": 1}, parser.parses, "templates parsed per lookup")
}

func TestGetTemplatePathsByTagsNoValidateAppliesExclusionsButSeverity(t *testing.T) {
	template := func(id string, tags ...string) *templates.Template {
		return &templates.Template{ID: id, Info: model.Info{
			Name:           id,
			Authors:        stringslice.StringSlice{Value: "author"},
			Tags:           stringslice.StringSlice{Value: tags},
			SeverityHolder: severity.Holder{Severity: severity.Info},
		}}
	}
	excludedSeverity := template("excluded-severity", "step")
	excludedSeverity.Info.SeverityHolder.Severity = severity.Low
	excludedProtocol := template("excluded-protocol", "step")
	excludedProtocol.RequestsDNS = []*dns.Request{{}}
	workflow := template("workflow", "step")
	workflow.Workflows = []*workflows.WorkflowTemplate{{Template: "selected.yaml"}}
	parser := &countingParser{
		templates: map[string]*templates.Template{
			"selected.yaml":          template("selected", "step"),
			"included.yaml":          template("included", "step", "included"),
			"excluded-tag.yaml":      template("excluded-tag", "step", "excluded"),
			"excluded-id.yaml":       template("excluded-id", "step"),
			"excluded-severity.yaml": excludedSeverity,
			"excluded-protocol.yaml": excludedProtocol,
			"untagged.yaml":          template("untagged", "other"),
			"workflow.yaml":          workflow,
		},
		parses: make(map[string]int),
	}
	options := types.DefaultOptions()
	options.IncludeIds = []string{"untagged"}
	options.ExcludeTags = []string{"excluded", "included"}
	options.IncludeTags = []string{"included"}
	options.ExcludeIds = []string{"excluded-id"}
	options.ExcludeSeverities = severity.Severities{severity.Low}
	options.ExcludeProtocols = templateTypes.ProtocolTypes{templateTypes.DNSProtocol}
	cat := &countingCatalog{paths: slices.Collect(maps.Keys(parser.templates))}
	loader, err := NewLoader(&protocols.ExecutorOptions{Options: options, Catalog: cat, Parser: parser})
	require.NoError(t, err)

	require.Empty(t, loader.GetTemplatePathsByTags([]string{"step"}, false))
	loaded := loader.GetTemplatePathsByTags([]string{"step"}, true)
	require.ElementsMatch(t, []string{"selected.yaml", "included.yaml", "excluded-severity.yaml"}, loaded)
}

func TestGetTemplatePathsByTagsCountsSyntaxWarningsOfLoadedTemplates(t *testing.T) {
	// a template without severity has a syntax warning
	unrated := &templates.Template{ID: "unrated", Info: model.Info{
		Name:    "unrated",
		Authors: stringslice.StringSlice{Value: "author"},
		Tags:    stringslice.StringSlice{Value: "step"},
	}}
	tests := []struct {
		name     string
		ids      []string
		warnings int64
	}{
		{name: "loaded", warnings: 1},
		{name: "filtered out", ids: []string{"other"}, warnings: 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			parser := &countingParser{
				templates: map[string]*templates.Template{"unrated.yaml": unrated},
				parses:    make(map[string]int),
			}
			options := types.DefaultOptions()
			options.IncludeIds = tc.ids
			cat := &countingCatalog{paths: []string{"unrated.yaml"}}
			loader, err := NewLoader(&protocols.ExecutorOptions{Options: options, Catalog: cat, Parser: parser})
			require.NoError(t, err)

			before := stats.GetValue(templates.TemplateSyntaxWarningStats)
			loader.GetTemplatePathsByTags([]string{"step"}, false)
			require.Equal(t, tc.warnings, stats.GetValue(templates.TemplateSyntaxWarningStats)-before)
		})
	}
}

// -eid takes wildcards, and a workflow step that pulls templates by tag has to
// honour them the same way the metadata index filter does for a normal run.
func TestGetTemplatePathsByTagsExcludeIdWildcard(t *testing.T) {
	template := func(id string, tags ...string) *templates.Template {
		return &templates.Template{ID: id, Info: model.Info{
			Name:           id,
			Authors:        stringslice.StringSlice{Value: "author"},
			Tags:           stringslice.StringSlice{Value: tags},
			SeverityHolder: severity.Holder{Severity: severity.Info},
		}}
	}
	parser := &countingParser{
		templates: map[string]*templates.Template{
			"cve-2020-1111.yaml": template("cve-2020-1111", "step"),
			"cve-2021-1111.yaml": template("cve-2021-1111", "step"),
		},
		parses: make(map[string]int),
	}
	options := types.DefaultOptions()
	options.ExcludeIds = []string{"CVE-2020-*"}
	cat := &countingCatalog{paths: slices.Collect(maps.Keys(parser.templates))}
	loader, err := NewLoader(&protocols.ExecutorOptions{Options: options, Catalog: cat, Parser: parser})
	require.NoError(t, err)

	require.Equal(t, []string{"cve-2021-1111.yaml"}, loader.GetTemplatePathsByTags([]string{"step"}, false),
		"a wildcard exclusion must drop the template it matches")
}

type recordingURLCatalog struct {
	catalog.Catalog
	requested [][]string
}

func (c *recordingURLCatalog) GetTemplatesPath(defs []string) ([]string, map[string]error) {
	c.requested = append(c.requested, slices.Clone(defs))
	return defs, nil
}

type stubAllowParser struct{}

func (stubAllowParser) ParseTemplate(string, catalog.Catalog) (any, error) { return nil, nil }
func (stubAllowParser) LoadTemplate(string, any, []string, catalog.Catalog) (bool, error) {
	return true, nil
}
func (stubAllowParser) LoadWorkflow(string, catalog.Catalog) (bool, error) { return false, nil }

func TestGetTemplatePathsEnforcesRemoteTemplateDomainAllowlist(t *testing.T) {
	options := types.DefaultOptions()
	options.RemoteTemplateDomainList = []string{"example.com"}
	cat := &recordingURLCatalog{}
	loader, err := NewLoader(&protocols.ExecutorOptions{
		Options: options,
		Catalog: cat,
		Parser:  stubAllowParser{},
	})
	require.NoError(t, err)
	cat.requested = nil

	got := loader.GetTemplatePaths([]string{
		"https://attacker.example/step.yaml",
		"ftp://example.com/step.yaml",
		"https://example.com/allowed.yaml",
		"https://cloud.projectdiscovery.io/trusted.yaml",
	}, false)

	require.ElementsMatch(t, []string{
		"https://example.com/allowed.yaml",
		"https://cloud.projectdiscovery.io/trusted.yaml",
	}, got)
	require.Len(t, cat.requested, 1)
	require.Equal(t, []string{
		"https://example.com/allowed.yaml",
		"https://cloud.projectdiscovery.io/trusted.yaml",
	}, cat.requested[0])
}

func TestGetTemplatePathsRejectsRedirectOutsideAllowlist(t *testing.T) {
	const validTemplate = `id: redirect-step
info:
  name: Redirect Step
  author: tester
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}"
`
	unlistedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(validTemplate))
	}))
	defer unlistedSrv.Close()

	allowedRedirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(validTemplate))
	}))
	defer allowedRedirectSrv.Close()

	entrySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/bad.yaml":
			http.Redirect(w, r, unlistedSrv.URL+"/step.yaml", http.StatusFound)
		case "/good.yaml":
			http.Redirect(w, r, allowedRedirectSrv.URL+"/download", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer entrySrv.Close()

	entryURL, err := url.Parse(entrySrv.URL)
	require.NoError(t, err)
	allowedRedirectURL, err := url.Parse(allowedRedirectSrv.URL)
	require.NoError(t, err)

	options := types.DefaultOptions()
	options.RemoteTemplateDomainList = []string{entryURL.Host, allowedRedirectURL.Host}
	cat := &recordingURLCatalog{}
	loader, err := NewLoader(&protocols.ExecutorOptions{
		Options: options,
		Catalog: cat,
		Parser:  templates.NewParser(),
	})
	require.NoError(t, err)

	got := loader.GetTemplatePaths([]string{
		entrySrv.URL + "/bad.yaml",
		entrySrv.URL + "/good.yaml",
	}, false)

	require.Equal(t, []string{entrySrv.URL + "/good.yaml"}, got)
}

func TestGetTemplatePathsDoesNotReuseCachedRemoteTemplateAcrossAllowlists(t *testing.T) {
	const validTemplate = `id: cached-redirect-step
info:
  name: Cached Redirect Step
  author: tester
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}"
`
	extraSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(validTemplate))
	}))
	defer extraSrv.Close()

	entrySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, extraSrv.URL+"/step.yaml", http.StatusFound)
	}))
	defer entrySrv.Close()

	entryURL, err := url.Parse(entrySrv.URL)
	require.NoError(t, err)
	extraURL, err := url.Parse(extraSrv.URL)
	require.NoError(t, err)

	sharedParser := templates.NewParser()
	stepURL := entrySrv.URL + "/step.yaml"

	broaderOpts := types.DefaultOptions()
	broaderOpts.RemoteTemplateDomainList = []string{entryURL.Host, extraURL.Host}
	broaderLoader, err := NewLoader(&protocols.ExecutorOptions{
		Options: broaderOpts,
		Catalog: &recordingURLCatalog{},
		Parser:  sharedParser,
	})
	require.NoError(t, err)
	require.Equal(t, []string{stepURL}, broaderLoader.GetTemplatePaths([]string{stepURL}, false))

	narrowerOpts := types.DefaultOptions()
	narrowerOpts.RemoteTemplateDomainList = []string{entryURL.Host}
	narrowerLoader, err := NewLoader(&protocols.ExecutorOptions{
		Options: narrowerOpts,
		Catalog: &recordingURLCatalog{},
		Parser:  sharedParser,
	})
	require.NoError(t, err)
	require.Empty(t, narrowerLoader.GetTemplatePaths([]string{stepURL}, false))
}

func TestRemoteCatalogReusesAcceptedSnapshotWithoutRefetching(t *testing.T) {
	const cleanTemplate = `id: snapshot-clean
info:
  name: Snapshot Clean
  author: tester
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}"
`
	const excludedTemplate = `id: snapshot-dos
info:
  name: Snapshot DoS
  author: tester
  severity: info
  tags: dos
http:
  - method: GET
    path:
      - "{{BaseURL}}"
`
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if hits == 1 {
			_, _ = w.Write([]byte(cleanTemplate))
			return
		}
		_, _ = w.Write([]byte(excludedTemplate))
	}))
	defer srv.Close()

	srvURL, err := url.Parse(srv.URL)
	require.NoError(t, err)

	opts := types.DefaultOptions()
	opts.ExecutionId = "workflow-remote-snapshot-test"
	require.NoError(t, protocolstate.Init(opts))
	t.Cleanup(func() { protocolstate.Close(opts.ExecutionId) })
	opts.RemoteTemplateDomainList = []string{srvURL.Host}
	opts.ExcludeTags = []string{"dos"}
	execOpts := &protocols.ExecutorOptions{
		Options: opts,
		Catalog: &recordingURLCatalog{},
		Parser:  templates.NewParser(),
	}
	loader, err := NewLoader(execOpts)
	require.NoError(t, err)

	stepURL := srv.URL + "/step.yaml"
	require.Equal(t, []string{stepURL}, loader.GetTemplatePaths([]string{stepURL}, false))
	require.Equal(t, 1, hits)

	provider, ok := loader.(interface {
		RemoteCatalog() catalog.Catalog
		MatchesRemoteTemplateDomains([]string) bool
	})
	require.True(t, ok)
	require.True(t, provider.MatchesRemoteTemplateDomains(config.EffectiveRemoteTemplateDomains(opts.RemoteTemplateDomainList)))
	require.False(t, provider.MatchesRemoteTemplateDomains([]string{"other.example"}))
	compileOpts := execOpts.Copy()
	compileOpts.Catalog = provider.RemoteCatalog()
	compiled, err := templates.Parse(stepURL, nil, compileOpts)
	require.NoError(t, err)
	require.Equal(t, "snapshot-clean", compiled.ID)
	require.Equal(t, 1, hits, "compilation must reuse the snapshot accepted by workflow filtering")
}

func TestWorkflowLoaderDisabledTemplateCacheFetchesFreshRemoteTemplate(t *testing.T) {
	const firstTemplate = `id: workflow-fresh-one
info:
  name: Workflow Fresh One
  author: tester
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}"
`
	const secondTemplate = `id: workflow-fresh-two
info:
  name: Workflow Fresh Two
  author: tester
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}"
`
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) == 1 {
			_, _ = w.Write([]byte(firstTemplate))
			return
		}
		_, _ = w.Write([]byte(secondTemplate))
	}))
	defer srv.Close()

	srvURL, err := url.Parse(srv.URL)
	require.NoError(t, err)
	sharedParser := templates.NewParser()
	stepURL := srv.URL + "/step.yaml"

	newLoader := func() *workflowLoader {
		options := types.DefaultOptions()
		options.RemoteTemplateDomainList = []string{srvURL.Host}
		options.DoNotCacheTemplates = true
		loader, err := NewLoader(&protocols.ExecutorOptions{
			Options:    options,
			Catalog:    &recordingURLCatalog{},
			Parser:     sharedParser,
			DoNotCache: true,
		})
		require.NoError(t, err)
		return loader.(*workflowLoader)
	}

	firstLoader := newLoader()
	require.Equal(t, []string{stepURL}, firstLoader.GetTemplatePaths([]string{stepURL}, false))
	require.Equal(t, int32(1), hits.Load())

	secondLoader := newLoader()
	require.Equal(t, []string{stepURL}, secondLoader.GetTemplatePaths([]string{stepURL}, false))
	require.Equal(t, int32(2), hits.Load())

	parsed, err := sharedParser.ParseTemplate(stepURL, secondLoader.remoteCatalog)
	require.NoError(t, err)
	template, ok := parsed.(*templates.Template)
	require.True(t, ok)
	require.Equal(t, "workflow-fresh-two", template.ID)
}
