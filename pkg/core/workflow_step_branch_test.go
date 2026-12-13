package core

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/disk"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/stringslice"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/workflows"
)

const matcherStepSource = `id: sub-matcher-step

info:
  name: sub matcher step
  author: pdteam
  severity: info

http:
  - method: GET
    path:
      - "{{BaseURL}}/a"

    matchers:
      - type: word
        name: ok-matcher
        words:
          - "ok"
`

// newWorkflowStepExecuter parses a step template into a workflow executer pair,
// the way the workflow loader hands one to the engine.
func newWorkflowStepExecuter(t *testing.T, options *types.Options, dir, id, source string) (*workflows.ProtocolExecuterPair, *protocols.ExecutorOptions) {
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

// subValueServer answers the requests of the fixtures above and records every
// path it was asked for.
func subValueServer(t *testing.T) (*httptest.Server, func() []string) {
	t.Helper()

	var pathsMu sync.Mutex
	var paths []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pathsMu.Lock()
		paths = append(paths, r.URL.Path)
		pathsMu.Unlock()

		body := "ok"
		switch r.URL.Path {
		case "/sub":
			body = "token=abc"
		case "/parent":
			body = "shared=first"
		case "/sub-shared":
			body = "shared=second"
		case "/sib-a":
			body = "val=a"
		case "/sib-b":
			body = "val=b"
		}
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(server.Close)

	return server, func() []string {
		pathsMu.Lock()
		defer pathsMu.Unlock()
		return append([]string(nil), paths...)
	}
}

const nestedStepSource = `id: sub-nested-step

info:
  name: sub nested step
  author: pdteam
  severity: info

http:
  - method: GET
    path:
      - "{{BaseURL}}/inner"

    matchers:
      - type: word
        name: inner-matcher
        words:
          - "ok"
`

const nestedLeafSource = `id: sub-nested-leaf

info:
  name: sub nested leaf
  author: pdteam
  severity: info

http:
  - method: GET
    path:
      - "{{BaseURL}}/leaf"

    matchers:
      - type: word
        words:
          - "ok"
`

// A step waits for its branch, so a step whose subtemplates have subtemplates
// of their own must still finish: the waiting step holds no pool slot, because
// a step gives its slot back before it spawns its children (#8074). A single
// template thread is the case that deadlocked before that fix.
//
//nolint:paralleltest // testutils.Init state is shared
func TestWorkflowNestedSubtemplatesFinishWithOneThread(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	options.TemplateThreads = 1

	server, requestedPaths := subValueServer(t)

	dir := t.TempDir()
	step, stepOptions := newWorkflowStepExecuter(t, options, dir, "sub-matcher-step", matcherStepSource)
	nested, _ := newWorkflowStepExecuter(t, options, dir, "sub-nested-step", nestedStepSource)
	leaf, _ := newWorkflowStepExecuter(t, options, dir, "sub-nested-leaf", nestedLeafSource)

	innerMatcher := &workflows.Matcher{
		Name:         stringslice.New([]string{"inner-matcher"}),
		Subtemplates: []*workflows.WorkflowTemplate{{Executers: []*workflows.ProtocolExecuterPair{leaf}}},
	}
	require.NoError(t, innerMatcher.Compile())
	outerMatcher := &workflows.Matcher{
		Name: stringslice.New([]string{"ok-matcher"}),
		Subtemplates: []*workflows.WorkflowTemplate{{
			Executers: []*workflows.ProtocolExecuterPair{nested},
			Matchers:  []*workflows.Matcher{innerMatcher},
		}},
	}
	require.NoError(t, outerMatcher.Compile())

	workflow := &workflows.Workflow{
		Options: stepOptions,
		Workflows: []*workflows.WorkflowTemplate{
			{Executers: []*workflows.ProtocolExecuterPair{step}, Matchers: []*workflows.Matcher{outerMatcher}},
		},
	}

	engine := &Engine{}
	input := contextargs.NewWithInput(context.Background(), server.URL)
	ctx := scan.NewScanContext(context.Background(), input)

	done := make(chan struct{})
	go func() {
		defer close(done)
		engine.executeWorkflow(ctx, workflow)
	}()

	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("the workflow did not finish: a waiting step is holding a pool slot its children need")
	}

	require.Contains(t, requestedPaths(), "/leaf", "the subtemplate of a subtemplate ran")
}
