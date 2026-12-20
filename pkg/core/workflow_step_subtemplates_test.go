package core

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/disk"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/stringslice"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/workflows"
)

// failingExecuter stands for a step template whose only request fails.
type failingExecuter struct {
	calls atomic.Int32
}

func (f *failingExecuter) Compile() error { return nil }
func (f *failingExecuter) Requests() int  { return 1 }

func (f *failingExecuter) Execute(*scan.ScanContext) (bool, error) {
	f.calls.Add(1)
	return false, errors.New("timeout")
}

func (f *failingExecuter) ExecuteWithResults(*scan.ScanContext) ([]*output.ResultEvent, error) {
	f.calls.Add(1)
	return nil, errors.New("timeout")
}

const namedMatcherStepSource = `id: step-with-named-matcher

info:
  name: step with named matcher
  author: pdteam
  severity: info

http:
  - method: GET
    path:
      - "{{BaseURL}}/step"

    matchers:
      - type: word
        name: ok-matcher
        words:
          - "ok"
`

// subStepSource is a subtemplate that hits its own path, so a test can tell
// which branches of the workflow ran.
func subStepSource(id, path string) string {
	return `id: ` + id + `

info:
  name: ` + id + `
  author: pdteam
  severity: info

http:
  - method: GET
    path:
      - "{{BaseURL}}` + path + `"

    matchers:
      - type: word
        words:
          - "ok"
`
}

// newStepPair parses a workflow step template into an executer pair.
func newStepPair(t *testing.T, options *types.Options, dir, id, source string) (*workflows.ProtocolExecuterPair, *protocols.ExecutorOptions) {
	t.Helper()

	path := filepath.Join(dir, id+".yaml")
	require.NoError(t, os.WriteFile(path, []byte(source), 0o600))

	executerOptions := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   id,
		Info: model.Info{Name: id, SeverityHolder: severity.Holder{Severity: severity.Info}},
	})
	executerOptions.Parser = templates.NewParser()
	executerOptions.Catalog = disk.NewCatalog("")
	t.Cleanup(executerOptions.RateLimiter.Stop)

	template, err := templates.Parse(path, nil, executerOptions)
	require.NoError(t, err, "could not parse the step template %s", id)
	require.NoError(t, template.Executer.Compile(), "could not compile the step template %s", id)

	return &workflows.ProtocolExecuterPair{Executer: template.Executer, Options: executerOptions}, executerOptions
}

// A step has two ways to run subtemplates: the subtemplates it declares
// directly, and the subtemplates of a matcher it names. Both are part of the
// same step, so a step that declares both runs both. The step-level subtemplates
// were gated on the step's own result only, which a step with matchers never
// sets, so they silently never ran.
//
//nolint:paralleltest // testutils.Init state is shared
func TestWorkflowStepRunsItsSubtemplatesNextToAMatcher(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)

	var pathsMu sync.Mutex
	var paths []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pathsMu.Lock()
		paths = append(paths, r.URL.Path)
		pathsMu.Unlock()
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(server.Close)

	dir := t.TempDir()
	step, stepOptions := newStepPair(t, options, dir, "step-with-named-matcher", namedMatcherStepSource)
	matcherSub, _ := newStepPair(t, options, dir, "matcher-sub", subStepSource("matcher-sub", "/matcher-sub"))
	stepSub, _ := newStepPair(t, options, dir, "step-sub", subStepSource("step-sub", "/step-sub"))

	matcher := &workflows.Matcher{
		Name:         stringslice.New([]string{"ok-matcher"}),
		Subtemplates: []*workflows.WorkflowTemplate{{Executers: []*workflows.ProtocolExecuterPair{matcherSub}}},
	}
	require.NoError(t, matcher.Compile())

	workflow := &workflows.Workflow{
		Options: stepOptions,
		Workflows: []*workflows.WorkflowTemplate{{
			Executers:    []*workflows.ProtocolExecuterPair{step},
			Matchers:     []*workflows.Matcher{matcher},
			Subtemplates: []*workflows.WorkflowTemplate{{Executers: []*workflows.ProtocolExecuterPair{stepSub}}},
		}},
	}

	engine := &Engine{}
	input := contextargs.NewWithInput(context.Background(), server.URL)
	ctx := scan.NewScanContext(context.Background(), input)
	engine.executeWorkflow(ctx, workflow)

	pathsMu.Lock()
	got := append([]string(nil), paths...)
	pathsMu.Unlock()
	require.Contains(t, got, "/matcher-sub", "the subtemplates of the matched matcher run")
	require.Contains(t, got, "/step-sub", "the step's own subtemplates run too")
}

// The step's own subtemplates run when the step's template matches, whatever a
// workflow matcher selects: a matcher that names something the template does
// not have must not keep the step's own subtemplates from running.
//
//nolint:paralleltest // testutils.Init state is shared
func TestWorkflowStepRunsItsOwnSubtemplatesWhenAMatcherDoesNotMatch(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)

	var pathsMu sync.Mutex
	var paths []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pathsMu.Lock()
		paths = append(paths, r.URL.Path)
		pathsMu.Unlock()
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(server.Close)

	dir := t.TempDir()
	step, stepOptions := newStepPair(t, options, dir, "step-with-named-matcher", namedMatcherStepSource)
	matcherSub, _ := newStepPair(t, options, dir, "matcher-sub", subStepSource("matcher-sub", "/matcher-sub"))
	stepSub, _ := newStepPair(t, options, dir, "step-sub", subStepSource("step-sub", "/step-sub"))

	// the matcher names a matcher the step template does not define
	matcher := &workflows.Matcher{
		Name:         stringslice.New([]string{"other-matcher"}),
		Subtemplates: []*workflows.WorkflowTemplate{{Executers: []*workflows.ProtocolExecuterPair{matcherSub}}},
	}
	require.NoError(t, matcher.Compile())

	workflow := &workflows.Workflow{
		Options: stepOptions,
		Workflows: []*workflows.WorkflowTemplate{{
			Executers:    []*workflows.ProtocolExecuterPair{step},
			Matchers:     []*workflows.Matcher{matcher},
			Subtemplates: []*workflows.WorkflowTemplate{{Executers: []*workflows.ProtocolExecuterPair{stepSub}}},
		}},
	}

	engine := &Engine{}
	input := contextargs.NewWithInput(context.Background(), server.URL)
	ctx := scan.NewScanContext(context.Background(), input)
	engine.executeWorkflow(ctx, workflow)

	pathsMu.Lock()
	got := append([]string(nil), paths...)
	pathsMu.Unlock()
	require.NotContains(t, got, "/matcher-sub", "the matcher did not match, so its subtemplates do not run")
	require.Contains(t, got, "/step-sub", "the step's own subtemplates run because the step's template matched")
}

// A step that names matchers stops when its template errors, so neither the
// matcher's subtemplates nor the step's own run on a failed step.
func TestWorkflowStepWithAFailedTemplateRunsNoSubtemplates(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)

	var pathsMu sync.Mutex
	var paths []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pathsMu.Lock()
		paths = append(paths, r.URL.Path)
		pathsMu.Unlock()
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(server.Close)

	dir := t.TempDir()
	matcherSub, _ := newStepPair(t, options, dir, "matcher-sub", subStepSource("matcher-sub", "/matcher-sub"))
	stepSub, _ := newStepPair(t, options, dir, "step-sub", subStepSource("step-sub", "/step-sub"))

	matcher := &workflows.Matcher{
		Name:         stringslice.New([]string{"ok-matcher"}),
		Subtemplates: []*workflows.WorkflowTemplate{{Executers: []*workflows.ProtocolExecuterPair{matcherSub}}},
	}
	require.NoError(t, matcher.Compile())

	// a step template that fails on its only request
	failing := &failingExecuter{}
	failingOptions := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "failing-step"})
	t.Cleanup(failingOptions.RateLimiter.Stop)

	workflow := &workflows.Workflow{
		Options: failingOptions,
		Workflows: []*workflows.WorkflowTemplate{{
			Executers:    []*workflows.ProtocolExecuterPair{{Executer: failing, Options: failingOptions}},
			Matchers:     []*workflows.Matcher{matcher},
			Subtemplates: []*workflows.WorkflowTemplate{{Executers: []*workflows.ProtocolExecuterPair{stepSub}}},
		}},
	}

	engine := &Engine{}
	input := contextargs.NewWithInput(context.Background(), server.URL)
	ctx := scan.NewScanContext(context.Background(), input)
	engine.executeWorkflow(ctx, workflow)

	pathsMu.Lock()
	got := append([]string(nil), paths...)
	pathsMu.Unlock()
	require.NotContains(t, got, "/matcher-sub", "a failed step runs none of the matcher's subtemplates")
	require.NotContains(t, got, "/step-sub", "a failed step runs none of its own subtemplates")
	require.EqualValues(t, 1, failing.calls.Load(),
		"the failed step ran, so its subtemplates were skipped rather than never reached")
}
