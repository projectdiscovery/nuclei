package core

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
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

		_, _ = io.WriteString(w, "ok")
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

	// Both nested steps have to be inside their request before either is
	// answered: with the two slots occupied together, a step that kept its slot
	// while waiting for its leaf has nothing left to run the leaf on.
	var pathsMu sync.Mutex
	var paths []string
	innerArrived := make(chan struct{}, 2)
	innerRelease := make(chan struct{})
	var innerOnce sync.Once
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pathsMu.Lock()
		paths = append(paths, r.URL.Path)
		pathsMu.Unlock()
		if r.URL.Path == "/inner" {
			innerArrived <- struct{}{}
			<-innerRelease
		}
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(server.Close)
	// Registered after Close so it runs first: a handler blocked on the barrier
	// would otherwise keep the server open and the cleanup would hang.
	t.Cleanup(func() { innerOnce.Do(func() { close(innerRelease) }) })
	requestedPaths := func() []string {
		pathsMu.Lock()
		defer pathsMu.Unlock()
		return append([]string(nil), paths...)
	}

	dir := t.TempDir()
	step, stepOptions := newWorkflowStepExecuter(t, options, dir, "sub-matcher-step", matcherStepSource)
	nested, _ := newWorkflowStepExecuter(t, options, dir, "sub-nested-step", nestedStepSource)
	leaf, _ := newWorkflowStepExecuter(t, options, dir, "sub-nested-leaf", nestedLeafSource)

	innerMatcher := &workflows.Matcher{
		Name:         stringslice.New([]string{"inner-matcher"}),
		Subtemplates: []*workflows.WorkflowTemplate{{Executers: []*workflows.ProtocolExecuterPair{leaf}}},
	}
	require.NoError(t, innerMatcher.Compile())
	// Two nested steps take both pool slots (one template thread becomes two),
	// so a step that kept its slot while waiting for its leaf would hang.
	nestedStep := &workflows.WorkflowTemplate{
		Executers: []*workflows.ProtocolExecuterPair{nested},
		Matchers:  []*workflows.Matcher{innerMatcher},
	}
	outerMatcher := &workflows.Matcher{
		Name:         stringslice.New([]string{"ok-matcher"}),
		Subtemplates: []*workflows.WorkflowTemplate{nestedStep, nestedStep},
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

	for range 2 {
		select {
		case <-innerArrived:
		case <-time.After(30 * time.Second):
			t.Fatal("the second nested step never ran: the first is holding the slot it needs")
		}
	}
	innerOnce.Do(func() { close(innerRelease) })

	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("the workflow did not finish: a waiting step is holding a pool slot its children need")
	}

	require.Contains(t, requestedPaths(), "/leaf", "the subtemplate of a subtemplate ran")
}

const slowBranchSource = `id: sub-slow-branch

info:
  name: sub slow branch
  author: pdteam
  severity: info

http:
  - method: GET
    path:
      - "{{BaseURL}}/sub"

    matchers:
      - type: word
        words:
          - "ok"
`

const afterStepSource = `id: sub-after-step

info:
  name: sub after step
  author: pdteam
  severity: info

http:
  - method: GET
    path:
      - "{{BaseURL}}/after"

    matchers:
      - type: word
        words:
          - "ok"
`

// A later step runs after the branch of an earlier one, not beside it. The
// branch here takes long enough that a step which did not wait would reach the
// server first, and the server records what it saw.
//
//nolint:paralleltest // testutils.Init state is shared
func TestWorkflowNextStepStartsAfterTheBranchFinishes(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)

	// The branch is held open until the test releases it, so the window in which
	// a step that did not wait would reach the server is the test's to control
	// rather than a sleep's.
	var early atomic.Bool
	var pathsMu sync.Mutex
	var paths []string
	subStarted := make(chan struct{}, 1)
	releaseBranch := make(chan struct{})
	var releaseOnce sync.Once
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pathsMu.Lock()
		paths = append(paths, r.URL.Path)
		pathsMu.Unlock()
		switch r.URL.Path {
		case "/sub":
			subStarted <- struct{}{}
			<-releaseBranch
		case "/after":
			select {
			case <-releaseBranch:
			default:
				early.Store(true)
			}
		}
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(server.Close)
	// Registered after Close so it runs first, for the same reason as above.
	t.Cleanup(func() { releaseOnce.Do(func() { close(releaseBranch) }) })
	pathsSeen := func() []string {
		pathsMu.Lock()
		defer pathsMu.Unlock()
		return append([]string(nil), paths...)
	}

	dir := t.TempDir()
	step, stepOptions := newWorkflowStepExecuter(t, options, dir, "sub-matcher-step", matcherStepSource)
	branch, _ := newWorkflowStepExecuter(t, options, dir, "sub-slow-branch", slowBranchSource)
	after, _ := newWorkflowStepExecuter(t, options, dir, "sub-after-step", afterStepSource)

	matcher := &workflows.Matcher{
		Name:         stringslice.New([]string{"ok-matcher"}),
		Subtemplates: []*workflows.WorkflowTemplate{{Executers: []*workflows.ProtocolExecuterPair{branch}}},
	}
	require.NoError(t, matcher.Compile())

	workflow := &workflows.Workflow{
		Options: stepOptions,
		Workflows: []*workflows.WorkflowTemplate{
			{Executers: []*workflows.ProtocolExecuterPair{step}, Matchers: []*workflows.Matcher{matcher}},
			{Executers: []*workflows.ProtocolExecuterPair{after}},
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
	case <-subStarted:
	case <-time.After(30 * time.Second):
		t.Fatal("the branch never reached the server")
	}
	// A step that did not wait has this window to reach the server while the
	// branch is still held open.
	time.Sleep(200 * time.Millisecond)
	releaseOnce.Do(func() { close(releaseBranch) })

	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("the workflow did not finish")
	}

	require.False(t, early.Load(),
		"the step after the branch reached the server before the branch finished")
	require.Contains(t, pathsSeen(), "/after", "the later step still runs once the branch is done")
}
