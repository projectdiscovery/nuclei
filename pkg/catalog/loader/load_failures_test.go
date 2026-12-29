package loader

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/formatter"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/disk"
	"github.com/projectdiscovery/nuclei/v3/pkg/loader/workflow"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils"
	"github.com/stretchr/testify/require"
)

const loadFailureGoodTemplate = `id: load-failure-good

info:
  name: Load Failure Good
  author: pdteam
  severity: info

http:
  - method: GET
    path:
      - "{{BaseURL}}"
    matchers:
      - type: status
        status:
          - 200
`

// TestScanReportsTemplatesThatFailedToLoad covers the scan path rather than
// -validate: a directory with one good template and one that does not parse
// loads the good one, and the broken one is reported with its path and cause
// instead of vanishing. Before this the only trace of it was a loader warning
// that the default verbosity hides, so the run printed "Templates loaded for
// current scan: 1" and the user could not tell whether the directory held one
// template or two.
func TestScanReportsTemplatesThatFailedToLoad(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.yaml")
	broken := filepath.Join(dir, "broken.yaml")
	require.NoError(t, os.WriteFile(good, []byte(loadFailureGoodTemplate), 0o600))
	require.NoError(t, os.WriteFile(broken, []byte("id: broken\nhttp:\n  - method: GET\n    path: [\"unclosed\n"), 0o600))

	store := newScanStore(t, "loader-load-failures", dir)
	require.NoError(t, store.Load())

	require.Len(t, store.Templates(), 1, "the template that parses still loads")
	failures := store.LoadFailures()
	require.Len(t, failures, 1, "the template that does not parse has to be reported")
	require.Equal(t, broken, failures[0].Path)
	require.Contains(t, failures[0].Cause.Error(), "Could not load template")
}

// TestRecordLoadFailureKeepsOneEntryPerPathAndCause covers the guard directly:
// the load path can reach the recording from more than one place for the same
// file, and the user should read it once.
func TestRecordLoadFailureKeepsOneEntryPerPathAndCause(t *testing.T) {
	store := &Store{}
	cause := fmt.Errorf("Could not load template broken.yaml: yaml: line 8: found unexpected end of stream")

	store.recordLoadFailure("broken.yaml", cause)
	store.recordLoadFailure("broken.yaml", cause)
	store.recordLoadFailure("broken.yaml", fmt.Errorf("a different cause"))

	failures := store.LoadFailures()
	require.Len(t, failures, 2)
	require.Equal(t, "broken.yaml", failures[0].Path)
	require.Equal(t, cause.Error(), failures[0].Cause.Error())
}

// TestScanKeepsAPassiveSkipOutOfTheFailures keeps -passive quiet: a template
// whose paths are not the base URL cannot be matched offline, so the passive
// mode leaves it out on purpose and that is not a failure. The path below is
// what makes compileOfflineHTTPRequest refuse it: only {{BaseURL}}, {{BaseURL}}/
// and / are accepted.
func TestScanKeepsAPassiveSkipOutOfTheFailures(t *testing.T) {
	dir := t.TempDir()
	template := strings.Replace(loadFailureGoodTemplate, "{{BaseURL}}", "{{BaseURL}}/admin", 1)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "admin.yaml"), []byte(template), 0o600))

	store := newScanStore(t, "loader-load-failures-passive", dir)
	store.config.ExecutorOptions.Options.OfflineHTTP = true
	require.NoError(t, store.Load())

	require.Empty(t, store.Templates(), "the passive mode cannot match a path that is not the base URL")
	require.Empty(t, store.LoadFailures(), "a passive skip is not a load failure")
}

// TestScanWithoutFailuresReportsNone is the other half: a directory whose
// templates all load leaves nothing to report, so the summary line stays as it
// was.
func TestScanWithoutFailuresReportsNone(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "good.yaml"), []byte(loadFailureGoodTemplate), 0o600))

	store := newScanStore(t, "loader-load-failures-none", dir)
	require.NoError(t, store.Load())

	require.Len(t, store.Templates(), 1)
	require.Empty(t, store.LoadFailures())
}

// newScanStore builds the store a scan uses, with validation off, so the tests
// exercise the load path the CLI runs rather than the -validate path.
func newScanStore(t *testing.T, executionID, templatePath string) *Store {
	t.Helper()

	options := testutils.DefaultOptions.Copy()
	var output bytes.Buffer
	logger := &gologger.Logger{}
	logger.SetFormatter(formatter.NewCLI(false))
	logger.SetWriter(&utils.CaptureWriter{Buffer: &output})
	logger.SetMaxLevel(levels.LevelDebug)
	options.Logger = logger
	options.ExecutionId = executionID
	options.Templates = []string{templatePath}
	options.Validate = false
	options.TemplateLoadingConcurrency = 1
	testutils.Init(options)
	t.Cleanup(func() {
		testutils.Cleanup(options)
	})

	catalog := disk.NewCatalog("")
	executerOpts := testutils.NewMockExecuterOptions(options, nil)
	executerOpts.Catalog = catalog
	parser := templates.NewParser()
	parser.ShouldValidate = true
	executerOpts.Parser = parser
	executerOpts.Logger = options.Logger

	workflowLoader, err := workflow.NewLoader(executerOpts)
	require.NoError(t, err)
	executerOpts.WorkflowLoader = workflowLoader

	store, err := New(NewConfig(options, catalog, executerOpts))
	require.NoError(t, err)
	return store
}

// TestScanReportsATemplateShadowedByADuplicateID covers the other way a scan
// runs less than it was given: two files with one id, one of them dropped. The
// message names the file that did not run and the one it lost to, because the
// usual case is a local template shadowed by a community one that sorts first.
func TestScanReportsATemplateShadowedByADuplicateID(t *testing.T) {
	dir := t.TempDir()
	first := filepath.Join(dir, "a-first.yaml")
	second := filepath.Join(dir, "b-second.yaml")
	template := func(path string) string {
		return `id: duplicate-id

info:
  name: duplicate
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
	require.NoError(t, os.WriteFile(first, []byte(template("/first")), 0o600))
	require.NoError(t, os.WriteFile(second, []byte(template("/second")), 0o600))

	store := newScanStore(t, "loader-load-failures-duplicate", dir)
	require.NoError(t, store.Load())

	require.Len(t, store.Templates(), 1, "only one of the two runs")
	failures := store.LoadFailures()
	require.Len(t, failures, 1, "the file that did not run has to be reported")
	require.Equal(t, second, failures[0].Path)
	require.Contains(t, failures[0].Cause.Error(), "duplicate template id")
	require.Contains(t, failures[0].Cause.Error(), first)
}

// TestScanReportsWorkflowsThatFailedToLoad covers -w: a workflow that does not
// parse, or misses a mandatory field, is dropped the same way a template is,
// and has to be reported the same way. A plain template in the workflow
// directory is not a workflow and is not a failure.
func TestScanReportsWorkflowsThatFailedToLoad(t *testing.T) {
	dir := t.TempDir()
	broken := filepath.Join(dir, "broken.yaml")
	unnamed := filepath.Join(dir, "unnamed.yaml")
	require.NoError(t, os.WriteFile(broken, []byte("id: broken\nworkflows:\n  - template: [\"unclosed\n"), 0o600))
	require.NoError(t, os.WriteFile(unnamed, []byte("id: unnamed\ninfo:\n  author: pdteam\n  severity: info\nworkflows:\n  - template: missing.yaml\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "plain.yaml"), []byte(loadFailureGoodTemplate), 0o600))

	store := newScanStore(t, "loader-load-failures-workflows", dir)
	store.finalTemplates = nil
	store.finalWorkflows = []string{dir}
	require.NoError(t, store.Load())

	require.Empty(t, store.Workflows())
	failures := store.LoadFailures()
	require.Len(t, failures, 2, "both broken workflows have to be reported: %v", failures)
	require.Equal(t, broken, failures[0].Path)
	require.Equal(t, unnamed, failures[1].Path)
}

// A template that loads with a warning is loaded. LoadTemplate reports
// (true, warning) for one that leaves out severity, and compile sets it to
// unknown outside -validate, so the template runs; without the guard on the
// boolean, the warning would be read as a failure and a template that runs
// would be reported as one the scan did not run.
func TestScanKeepsATemplateThatLoadedWithAWarningOutOfTheFailures(t *testing.T) {
	const withoutSeverity = `id: load-failure-warning

info:
  name: Load Failure Warning
  author: pdteam

http:
  - method: GET
    path:
      - "{{BaseURL}}"
    matchers:
      - type: status
        status:
          - 200
`
	dir := t.TempDir()
	warned := filepath.Join(dir, "warned.yaml")
	require.NoError(t, os.WriteFile(warned, []byte(withoutSeverity), 0o600))

	store := newScanStore(t, "loader-load-warning", dir)
	require.NoError(t, store.Load())

	loaded := store.Templates()
	require.Len(t, loaded, 1, "a template that loads with a warning still loads")
	require.Equal(t, "load-failure-warning", loaded[0].ID)
	require.Empty(t, store.LoadFailures(), "a warning is not a failure to load")
}

// TestListingReportsTemplatesThatFailedToLoad covers -tl and -td: listing mode
// parses templates only far enough to read their metadata, and a template that
// does not parse has to be recorded there too so the listing names it.
func TestListingReportsTemplatesThatFailedToLoad(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.yaml")
	broken := filepath.Join(dir, "broken.yaml")
	require.NoError(t, os.WriteFile(good, []byte(loadFailureGoodTemplate), 0o600))
	require.NoError(t, os.WriteFile(broken, []byte("id: broken\nhttp:\n  - method: GET\n    path: [\"unclosed\n"), 0o600))

	store := newScanStore(t, "loader-load-failures-listing", dir)
	store.config.ExecutorOptions.Options.TemplateList = true
	require.NoError(t, store.LoadTemplatesOnlyMetadata())

	require.Len(t, store.Templates(), 1, "the template that parses still lists")
	failures := store.LoadFailures()
	require.Len(t, failures, 1, "the template that does not parse has to be named")
	require.Equal(t, broken, failures[0].Path)
	require.Contains(t, failures[0].Cause.Error(), "Could not load template")
}

// TestTagListingReportsTemplatesThatFailedToLoad covers -tgl: tag listing loads
// templates the same way, and a template that does not parse has to be named.
func TestTagListingReportsTemplatesThatFailedToLoad(t *testing.T) {
	dir := t.TempDir()
	broken := filepath.Join(dir, "broken.yaml")
	require.NoError(t, os.WriteFile(broken, []byte("id: broken\nhttp:\n  - method: GET\n    path: [\"unclosed\n"), 0o600))

	store := newScanStore(t, "loader-load-failures-tags", dir)
	store.config.ExecutorOptions.Options.TagList = true
	_, err := store.LoadTemplateTags()
	require.NoError(t, err)

	failures := store.LoadFailures()
	require.Len(t, failures, 1, "the template that does not parse has to be named")
	require.Equal(t, broken, failures[0].Path)
}
