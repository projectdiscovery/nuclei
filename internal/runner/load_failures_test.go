package runner

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/logrusorgru/aurora/v4"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/formatter"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/gologger/writer"
	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/disk"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/loader"
	"github.com/projectdiscovery/nuclei/v3/pkg/loader/workflow"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils"
	"github.com/stretchr/testify/require"
)

const runnerLoadFailureGoodTemplate = `id: runner-load-failure-good

info:
  name: Runner Load Failure Good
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

// TestDisplayExecutionInfoNamesTemplatesThatFailedToLoad is the behavioural
// half of the fix: the summary a scan prints has to name a template it could
// not load, and say how many failed, at the default verbosity. Before this the
// run printed "Templates loaded for current scan: 1" for a directory of two
// templates and named nothing, so a scan that ran less than it was given read
// as a complete one.
func TestDisplayExecutionInfoNamesTemplatesThatFailedToLoad(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.yaml")
	broken := filepath.Join(dir, "broken.yaml")
	require.NoError(t, os.WriteFile(good, []byte(runnerLoadFailureGoodTemplate), 0o600))
	require.NoError(t, os.WriteFile(broken, []byte("id: broken\nhttp:\n  - method: GET\n    path: [\"unclosed\n"), 0o600))

	store := newRunnerScanStore(t, "runner-load-failures", dir)
	require.NoError(t, store.Load())
	require.Len(t, store.Templates(), 1, "the template that parses still loads")

	var printed bytes.Buffer
	// gologger.Print writes to the package logger rather than the runner's, so
	// both are captured into the same buffer here.
	gologger.DefaultLogger.SetWriter(&utils.CaptureWriter{Buffer: &printed})
	t.Cleanup(func() {
		gologger.DefaultLogger.SetWriter(writer.NewCLI())
	})

	logger := &gologger.Logger{}
	logger.SetFormatter(formatter.NewCLI(false))
	logger.SetWriter(&utils.CaptureWriter{Buffer: &printed})
	logger.SetMaxLevel(levels.LevelInfo)

	r := &Runner{options: testutils.DefaultOptions.Copy(), Logger: logger}
	r.colorizer = aurora.New(aurora.WithColors(false))
	r.inputProvider = &inputsProvider{inputs: []string{"127.0.0.1"}}

	r.displayExecutionInfo(store)

	output := printed.String()
	require.Contains(t, output, broken, "the summary has to name the template that did not load")
	require.Contains(t, output, "1 failed to load", "the summary has to state how many templates failed")
}

// TestDisplayExecutionInfoReportsFailuresWhenNothingLoads covers the directory
// that is nothing but broken templates: no template loads, so the summary that
// counts them has nothing to say, and the failure count has to stand on its own.
func TestDisplayExecutionInfoReportsFailuresWhenNothingLoads(t *testing.T) {
	dir := t.TempDir()
	broken := filepath.Join(dir, "broken.yaml")
	require.NoError(t, os.WriteFile(broken, []byte("id: broken\nhttp:\n  - method: GET\n    path: [\"unclosed\n"), 0o600))

	store := newRunnerScanStore(t, "runner-load-failures-empty", dir)
	require.NoError(t, store.Load())
	require.Empty(t, store.Templates())

	var printed bytes.Buffer
	gologger.DefaultLogger.SetWriter(&utils.CaptureWriter{Buffer: &printed})
	t.Cleanup(func() {
		gologger.DefaultLogger.SetWriter(writer.NewCLI())
	})

	logger := &gologger.Logger{}
	logger.SetFormatter(formatter.NewCLI(false))
	logger.SetWriter(&utils.CaptureWriter{Buffer: &printed})
	logger.SetMaxLevel(levels.LevelInfo)

	r := &Runner{options: testutils.DefaultOptions.Copy(), Logger: logger}
	r.colorizer = aurora.New(aurora.WithColors(false))
	r.inputProvider = &inputsProvider{inputs: []string{"127.0.0.1"}}

	r.displayExecutionInfo(store)

	output := printed.String()
	require.Contains(t, output, "0 (1 failed to load)")
	require.Contains(t, output, broken)
}

// TestDisplayExecutionInfoStaysQuietWhenEveryTemplateLoads keeps the new line
// out of a clean run.
func TestDisplayExecutionInfoStaysQuietWhenEveryTemplateLoads(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "good.yaml"), []byte(runnerLoadFailureGoodTemplate), 0o600))

	store := newRunnerScanStore(t, "runner-load-failures-clean", dir)
	require.NoError(t, store.Load())
	require.Len(t, store.Templates(), 1)

	var printed bytes.Buffer
	gologger.DefaultLogger.SetWriter(&utils.CaptureWriter{Buffer: &printed})
	t.Cleanup(func() {
		gologger.DefaultLogger.SetWriter(writer.NewCLI())
	})

	logger := &gologger.Logger{}
	logger.SetFormatter(formatter.NewCLI(false))
	logger.SetWriter(&utils.CaptureWriter{Buffer: &printed})
	logger.SetMaxLevel(levels.LevelInfo)

	r := &Runner{options: testutils.DefaultOptions.Copy(), Logger: logger}
	r.colorizer = aurora.New(aurora.WithColors(false))
	r.inputProvider = &inputsProvider{inputs: []string{"127.0.0.1"}}

	r.displayExecutionInfo(store)

	output := printed.String()
	require.NotContains(t, output, "failed to load")
	require.NotContains(t, output, "Template not loaded")
	require.Contains(t, output, "Templates loaded for current scan: 1")
}

// newRunnerScanStore builds the store a scan uses over a template directory,
// with validation off, so the runner tests exercise the load path the CLI runs.
func newRunnerScanStore(t *testing.T, executionID, templatePath string) *loader.Store {
	t.Helper()

	options := testutils.DefaultOptions.Copy()
	options.ExecutionId = executionID
	options.Templates = []string{templatePath}
	options.Validate = false
	options.TemplateLoadingConcurrency = 1
	options.Logger = &gologger.Logger{}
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

	store, err := loader.New(loader.NewConfig(options, catalog, executerOpts))
	require.NoError(t, err)
	return store
}

// TestLoadFailureReportForPlanAndReplay covers the modes that return before
// displayExecutionInfo: they still name the template that failed to load and
// state the count.
func TestLoadFailureReportForPlanAndReplay(t *testing.T) {
	dir := t.TempDir()
	broken := filepath.Join(dir, "broken.yaml")
	require.NoError(t, os.WriteFile(broken, []byte("id: broken\nhttp:\n  - method: GET\n    path: [\"unclosed\n"), 0o600))

	store := newRunnerScanStore(t, "runner-load-failures-plan", dir)
	require.NoError(t, store.Load())

	var printed bytes.Buffer
	gologger.DefaultLogger.SetWriter(&utils.CaptureWriter{Buffer: &printed})
	t.Cleanup(func() {
		gologger.DefaultLogger.SetWriter(writer.NewCLI())
	})

	r := &Runner{options: testutils.DefaultOptions.Copy(), Logger: &gologger.Logger{}}
	r.colorizer = aurora.New(aurora.WithColors(false))
	r.printLoadFailureCount(store, r.printLoadFailures(store))

	output := printed.String()
	require.Contains(t, output, broken)
	require.Contains(t, output, "0 (1 failed to load)")
}
