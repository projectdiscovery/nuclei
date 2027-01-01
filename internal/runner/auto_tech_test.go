package runner

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/disk"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/loader"
	"github.com/projectdiscovery/nuclei/v3/pkg/core"
	"github.com/projectdiscovery/nuclei/v3/pkg/input/provider"
	"github.com/projectdiscovery/nuclei/v3/pkg/input/targetprofile"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/extractors"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/progress"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	httpprotocol "github.com/projectdiscovery/nuclei/v3/pkg/protocols/http"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestDetectedTechCollectsNamesPerTarget(t *testing.T) {
	rootDetect := &templates.Template{ID: "root-detect", RequestsHTTP: []*httpprotocol.Request{{Path: []string{"{{RootURL}}/"}}}}
	detected := newDetectedTech([]*templates.Template{rootDetect})
	detected.add(metaInput("https://a.example/app"), []*output.ResultEvent{
		{TemplateID: "tomcat-detect", MatcherStatus: true, Info: model.Info{Metadata: map[string]any{"product": "tomcat"}}},
		{TemplateID: "tech-detect", MatcherName: "nginx", MatcherStatus: true},
		{TemplateID: "php-detect"},
	})
	detected.add(metaInput("https://a.example/app"), []*output.ResultEvent{{TemplateID: "tech-detect", MatcherName: "nginx", MatcherStatus: true}})
	// run once for the origin, on whichever target claimed it
	detected.add(metaInput("https://a.example/app"), []*output.ResultEvent{{TemplateID: "root-detect", MatcherName: "jetty", MatcherStatus: true}})

	require.Equal(t, []string{"jetty", "nginx", "root", "tech", "tomcat"}, names(detected.of(metaInput("https://a.example/app"))))
	require.Equal(t, []string{"jetty", "root"}, names(detected.of(metaInput("https://a.example/other"))), "a sibling gets what its origin showed")
	require.Empty(t, names(detected.of(metaInput("https://b.example"))))
}

func TestDetectedTechRecordsVersions(t *testing.T) {
	rootDetect := &templates.Template{ID: "root-detect", RequestsHTTP: []*httpprotocol.Request{{Path: []string{"{{RootURL}}/"}}}}
	detected := newDetectedTech([]*templates.Template{rootDetect})
	jenkins := model.Info{Metadata: map[string]any{"product": "jenkins"}}
	detected.add(metaInput("https://a.example/app"), []*output.ResultEvent{
		{TemplateID: "jenkins-detect", MatcherStatus: true, Info: jenkins, ExtractorName: "version", ExtractedResults: []string{" 2.150.1 ", "2.150.1"}},
		{TemplateID: "tomcat-detect", MatcherStatus: true, ExtractorName: "build", ExtractedResults: []string{"9.0.1"}},
		{TemplateID: "wordpress-detect", MatcherStatus: true, ExtractorName: "version_by_generator", ExtractedResults: []string{"6.4.2"}},
		{TemplateID: "wordpress-detect", MatcherStatus: true, ExtractorName: "version_by_js", ExtractedResults: []string{"6.4.2"}},
		{TemplateID: "akismet-detect", MatcherStatus: true, ExtractorName: "detected_version", ExtractedResults: []string{"5.3"}},
		{TemplateID: "grafana-detect", MatcherStatus: true, ExtractorName: "versionless", ExtractedResults: []string{"10.0.0"}},
		{TemplateID: "tech-detect", MatcherName: "nginx", MatcherStatus: true, ExtractedResults: []string{"1.25.3"}},
		{TemplateID: "php-detect", MatcherStatus: true, ExtractorName: "version", ExtractedResults: []string{"8.1.0", "8.2.0"}},
		{TemplateID: "gitlab-detect", MatcherStatus: false, ExtractorName: "version", ExtractedResults: []string{"16.0.0"}},
	})
	// the origin shows another jetty version than the target; both are kept
	// for the target profile to drop
	detected.add(metaInput("https://a.example/app"), []*output.ResultEvent{{TemplateID: "jetty-detect", MatcherStatus: true, ExtractorName: "version", ExtractedResults: []string{"9.4.0"}}})
	detected.add(metaInput("https://a.example/app"), []*output.ResultEvent{{TemplateID: "root-detect", MatcherName: "jetty", MatcherStatus: true, ExtractorName: "version", ExtractedResults: []string{"10.0.0"}}})

	_, versions := detected.of(metaInput("https://a.example/app"))
	require.Equal(t, map[string][]string{"jenkins": {"2.150.1"}, "wordpress": {"6.4.2"}, "akismet": {"5.3"}, "root": {"10.0.0"}, "jetty": {"9.4.0", "10.0.0"}, "php": {"8.1.0", "8.2.0"}}, versions)
	_, versions = detected.of(metaInput("https://a.example/other"))
	require.Equal(t, map[string][]string{"root": {"10.0.0"}, "jetty": {"10.0.0"}}, versions, "a sibling gets what its origin showed")
}

func TestDetectedTechReadsVersionOfVersionOnlyTemplates(t *testing.T) {
	akismet := versionTemplate("akismet-detect", &extractors.Extractor{Name: "internal_detected_version", Internal: true}, &extractors.Extractor{Name: "detected_version"})
	mixed := versionTemplate("mixed-detect", &extractors.Extractor{Name: "detected_version"}, &extractors.Extractor{Name: "build"})
	detected := newDetectedTech([]*templates.Template{akismet, mixed})
	// an outdated plugin fires the named outdated_version matcher, so the
	// result has a matcher name and no extractor name
	detected.add(metaInput("https://a.example"), []*output.ResultEvent{
		{TemplateID: "akismet-detect", MatcherName: "outdated_version", MatcherStatus: true, ExtractedResults: []string{"4.0"}},
		{TemplateID: "mixed-detect", MatcherName: "outdated_version", MatcherStatus: true, ExtractedResults: []string{"1.0", "r42"}},
		{TemplateID: "plain-detect", MatcherName: "outdated_version", MatcherStatus: true, ExtractedResults: []string{"2.0"}},
	})
	_, versions := detected.of(metaInput("https://a.example"))
	require.Equal(t, map[string][]string{"akismet": {"4.0"}, "outdated_version": {"4.0"}}, versions, "only a template whose one visible extractor is a version extractor counts")
}

type requestLister struct {
	protocols.Executer
	requests []protocols.Request
}

func (l requestLister) ProtocolRequests() []protocols.Request { return l.requests }

func versionTemplate(id string, extractorList ...*extractors.Extractor) *templates.Template {
	request := &httpprotocol.Request{CompiledOperators: &operators.Operators{Extractors: extractorList}}
	return &templates.Template{ID: id, Executer: requestLister{requests: []protocols.Request{request}}}
}

func names(tech []string, _ map[string][]string) []string {
	return tech
}

func metaInput(target string) *contextargs.MetaInput {
	return &contextargs.MetaInput{Input: target}
}

type recordedProgress struct {
	progress.Progress
	templates int
	total     int64
	inits     int
	tasks     int64
}

func (p *recordedProgress) Init(hostCount int64, rulesCount int, requestCount int64) {
	p.inits++
	p.templates = rulesCount
	p.total = requestCount
}
func (p *recordedProgress) AddToTotal(delta int64)     { p.total += delta }
func (p *recordedProgress) AddToTaskTotal(delta int64) { p.tasks += delta }
func (p *recordedProgress) IncrementTasksBy(int64)     {}

func TestSharedRunProgressStartsOnce(t *testing.T) {
	recorded := &recordedProgress{}
	shared := &sharedRunProgress{Progress: recorded, templates: 10}
	shared.Init(2, 3, 40)
	shared.AddToTaskTotal(6)
	shared.Init(2, 7, 25)
	shared.AddToTaskTotal(4)
	require.Equal(t, 1, recorded.inits)
	require.Equal(t, 10, recorded.templates)
	require.EqualValues(t, 65, recorded.total)
	require.EqualValues(t, 10, recorded.tasks, "task counts reach the tracker")
}

type unresolvedProgress struct {
	recordedProgress
	skipped uint64
}

func (p *unresolvedProgress) IncrementSkippedUnresolved(count int64) { p.skipped += uint64(count) }
func (p *unresolvedProgress) SkippedUnresolved() uint64              { return p.skipped }

func TestSharedRunProgressForwardsUnresolvedCounter(t *testing.T) {
	inner := &unresolvedProgress{}
	shared := &sharedRunProgress{Progress: inner}
	var counter progress.UnresolvedCounter = shared
	counter.IncrementSkippedUnresolved(2)
	require.EqualValues(t, 2, inner.skipped)
	require.EqualValues(t, 2, shared.SkippedUnresolved())

	plain := &sharedRunProgress{Progress: &recordedProgress{}}
	require.NotPanics(t, func() { plain.IncrementSkippedUnresolved(1) })
	require.Zero(t, plain.SkippedUnresolved())
}

func TestVersionSkipsCountsEveryTargetOfASelection(t *testing.T) {
	cve := &templates.Template{ID: "tomcat-cve", Path: "/templates/http/cves/tomcat-cve.yaml", TotalRequests: 2, Info: model.Info{
		Metadata: map[string]any{"product": "tomcat", "affected-versions": []any{"< 9.0.31"}},
	}}
	profiles := targetprofile.NewRegistry("/templates")
	patched := map[string][]string{"tomcat": {"10.1.0"}}
	require.NoError(t, profiles.BindTech(metaInput("https://a.example"), []string{"tomcat"}, patched))
	require.NoError(t, profiles.BindTech(metaInput("https://b.example"), []string{"tomcat"}, patched))
	require.NoError(t, profiles.BindTech(metaInput("https://c.example"), []string{"tomcat"}, map[string][]string{"tomcat": {"9.0.30"}}))
	profiles.Prepare([]*templates.Template{cve})

	r := &Runner{inputProvider: provider.NewSimpleInputProviderWithUrls("", "https://a.example", "https://b.example", "https://c.example")}
	runs, requests := r.versionSkips(profiles, []*templates.Template{cve})
	require.Equal(t, 2, runs, "both patched targets share one selection and both count")
	require.Equal(t, 4, requests)
}

func TestVersionSkipsSkipsSelfContainedTemplates(t *testing.T) {
	selfContained := &templates.Template{ID: "tomcat-self", Path: "/templates/http/cves/tomcat-self.yaml", SelfContained: true, TotalRequests: 2, Info: model.Info{
		Metadata: map[string]any{"product": "tomcat", "affected-versions": []any{"< 9.0.31"}},
	}}
	profiles := targetprofile.NewRegistry("/templates")
	patched := map[string][]string{"tomcat": {"10.1.0"}}
	require.NoError(t, profiles.BindTech(metaInput("https://a.example"), []string{"tomcat"}, patched))
	require.NoError(t, profiles.BindTech(metaInput("https://b.example"), []string{"tomcat"}, patched))
	profiles.Prepare([]*templates.Template{selfContained})

	r := &Runner{inputProvider: provider.NewSimpleInputProviderWithUrls("", "https://a.example", "https://b.example")}
	runs, requests := r.versionSkips(profiles, []*templates.Template{selfContained})
	require.Zero(t, runs, "a self-contained template runs without a target selection")
	require.Zero(t, requests)
}

func TestVersionSkipsCountsOriginScopedOncePerOriginAndIP(t *testing.T) {
	originCVE := &templates.Template{
		ID: "tomcat-origin", Path: "/templates/http/cves/tomcat-origin.yaml", TotalRequests: 2,
		RequestsHTTP: []*httpprotocol.Request{{Path: []string{"{{RootURL}}/health"}}},
		Info: model.Info{
			Metadata: map[string]any{"product": "tomcat", "affected-versions": []any{"< 9.0.31"}},
		},
	}
	require.True(t, originCVE.IsOriginScoped())

	profiles := targetprofile.NewRegistry("/templates")
	patched := map[string][]string{"tomcat": {"10.1.0"}}
	inputs := []*contextargs.MetaInput{
		metaInput("https://a.example/app"),
		metaInput("https://a.example/other"),
		{Input: "https://a.example/app", CustomIP: "192.0.2.10"},
		metaInput("https://b.example/"),
		metaInput("https://c.example/app"),
		metaInput("https://c.example/other"),
	}
	for i, input := range inputs {
		versions := patched
		if i == len(inputs)-1 {
			versions = map[string][]string{"tomcat": {"9.0.30"}}
		}
		require.NoError(t, profiles.BindTech(input, []string{"tomcat"}, versions))
	}
	profiles.Prepare([]*templates.Template{originCVE})

	source := provider.NewSimpleInputProvider()
	source.Inputs = inputs
	r := &Runner{inputProvider: source}
	runs, requests := r.versionSkips(profiles, []*templates.Template{originCVE})
	require.Equal(t, 3, runs, "one skip each for two origins on a.example, its custom IP, and b.example, none for c.example where a target runs it")
	require.Equal(t, 6, requests)
}

func TestVersionSkipsKeepsCountWithUnskippedOriginScopedTemplate(t *testing.T) {
	originTemplate := func(id, path string, requests int, constraint string) *templates.Template {
		return &templates.Template{
			ID: id, Path: path, TotalRequests: requests,
			RequestsHTTP: []*httpprotocol.Request{{Path: []string{"{{RootURL}}/health"}}},
			Info: model.Info{
				Metadata: map[string]any{"product": "tomcat", "affected-versions": []any{constraint}},
			},
		}
	}
	skipped := originTemplate("tomcat-origin", "/templates/http/cves/tomcat-origin.yaml", 2, "< 9.0.31")
	allowed := originTemplate("tomcat-origin-allowed", "/templates/http/cves/tomcat-origin-allowed.yaml", 5, ">= 9.0.0")
	require.True(t, skipped.IsOriginScoped())
	require.True(t, allowed.IsOriginScoped())

	profiles := targetprofile.NewRegistry("/templates")
	require.NoError(t, profiles.BindTech(metaInput("https://a.example/app"), []string{"tomcat"}, map[string][]string{"tomcat": {"10.1.0"}}))
	require.NoError(t, profiles.BindTech(metaInput("https://b.example/"), []string{"tomcat"}, map[string][]string{"tomcat": {"9.0.30"}}))
	profiles.Prepare([]*templates.Template{skipped, allowed})

	source := provider.NewSimpleInputProvider()
	source.Inputs = []*contextargs.MetaInput{metaInput("https://a.example/app"), metaInput("https://b.example/")}
	r := &Runner{inputProvider: source}
	runs, requests := r.versionSkips(profiles, []*templates.Template{skipped, allowed})
	require.Equal(t, 1, runs, "the allowed origin template adds no skip")
	require.Equal(t, 2, requests)
}

func TestDetectedTechKeepsAnAmbiguousVersionUnknown(t *testing.T) {
	cve := &templates.Template{ID: "php-cve", Path: "/templates/http/cves/php-cve.yaml", Info: model.Info{
		Metadata: map[string]any{"product": "php", "affected-versions": []any{">= 8.2.0, < 8.2.5"}},
	}}
	detected := newDetectedTech(nil)
	php := model.Info{Metadata: map[string]any{"product": "php"}}
	detected.add(metaInput("https://a.example"), []*output.ResultEvent{
		{TemplateID: "php-detect", MatcherStatus: true, Info: php, ExtractorName: "version", ExtractedResults: []string{"8.1.0", "8.2.0"}},
		{TemplateID: "php-banner-detect", MatcherStatus: true, Info: php, ExtractorName: "version", ExtractedResults: []string{"8.1.0"}},
	})
	tech, versions := detected.of(metaInput("https://a.example"))

	profiles := targetprofile.NewRegistry("/templates")
	require.NoError(t, profiles.BindTech(metaInput("https://a.example"), tech, versions))
	profiles.Prepare([]*templates.Template{cve})
	require.True(t, profiles.For(metaInput("https://a.example")).Allows(cve.Path), "a result with several versions leaves php's version unknown")
}

const autoTechTemplateYAML = `id: tech-detect
info:
  name: Tech detect
  author: pdteam
  severity: info
  tags: tech
http:
  - method: GET
    path:
      - "{{BaseURL}}"
`

type techDetectExecuter struct{}

func (techDetectExecuter) Compile() error { return nil }
func (techDetectExecuter) Requests() int  { return 1 }
func (techDetectExecuter) Execute(ctx *scan.ScanContext) (bool, error) {
	ctx.LogEvent(&output.InternalWrappedEvent{Results: []*output.ResultEvent{{
		TemplateID: "tech-detect", MatcherName: "nginx", MatcherStatus: true,
	}}})
	return true, nil
}
func (techDetectExecuter) ExecuteWithResults(*scan.ScanContext) ([]*output.ResultEvent, error) {
	return nil, nil
}

// A scan with -auto-tech binds the tech it detects to the profiles of the
// targets it ran on. A resumed scan cannot pass -auto-tech with -resume, so its
// digest is the plain target list. The checkpoint written after the scan must
// keep that digest, or resuming the same list drops the progress.
func TestAutoTechCheckpointKeepsDigestOfThePlainTargetList(t *testing.T) { //nolint:paralleltest // shared DefaultConfig
	root := t.TempDir()
	cfg := config.DefaultConfig
	oldRoot := cfg.TemplatesDirectory
	t.Cleanup(func() { cfg.SetTemplatesDir(oldRoot) })
	cfg.SetTemplatesDir(root)

	path := filepath.Join(root, "http", "tech-detect.yaml")
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, []byte(autoTechTemplateYAML), 0o600))

	options := types.DefaultOptions()
	options.ExecutionId = t.Name()
	options.Templates = []string{path}
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	executorOpts := &protocols.ExecutorOptions{
		Options:   options,
		Logger:    options.Logger,
		Parser:    templates.NewParser(),
		ResumeCfg: types.NewResumeCfg(),
	}
	store, err := loader.New(loader.NewConfig(options, disk.NewCatalog(root), executorOpts))
	require.NoError(t, err)
	require.NoError(t, store.LoadTemplatesOnlyMetadata())
	require.Len(t, store.Templates(), 1)

	template := store.Templates()[0]
	template.Executer = techDetectExecuter{}
	template.TotalRequests = 1

	profiles := targetprofile.NewRegistry(t.TempDir())
	input := profiledInput{
		InputProvider: &inputsProvider{inputs: []string{"https://a.example"}},
		profiles:      profiles,
	}
	before := inputsDigest(input)
	require.False(t, profiles.Scoped())

	resumeCfg := types.NewResumeCfg()
	resumeCfg.ResumeFrom["tech-detect"] = &types.ResumeInfo{InFlight: map[uint32]struct{}{0: {}}}
	runner := &Runner{
		options:       options,
		Logger:        options.Logger,
		inputProvider: input,
		resumeCfg:     resumeCfg,
	}

	engine := core.New(options)
	engine.SetExecuterOptions(executorOpts)
	_, err = runner.executeWithDetectedTech(executorOpts, store, engine)
	require.NoError(t, err)
	require.True(t, profiles.Scoped(), "the detected tech narrowed the target profiles")

	checkpoint := filepath.Join(t.TempDir(), "resume.cfg")
	require.NoError(t, runner.SaveResumeConfig(checkpoint))
	data, err := os.ReadFile(checkpoint)
	require.NoError(t, err)

	saved := types.NewResumeCfg()
	require.NoError(t, json.Unmarshal(data, &saved))
	saved.Compile()
	dropped, mismatch := saved.ApplyInputsDigest(before)
	require.False(t, mismatch, "resuming the same target list keeps the saved progress")
	require.Zero(t, dropped)
	require.Contains(t, saved.ResumeFrom, "tech-detect")
}
