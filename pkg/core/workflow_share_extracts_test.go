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
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/progress"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/workflows"
)

// newStepExecuter writes source to a template file in dir, parses it, compiles
// it, and returns the template with the options it was compiled with.
func newStepExecuter(t *testing.T, options *types.Options, dir, id, source string) (*templates.Template, *protocols.ExecutorOptions) {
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
	require.NoError(t, err, "could not parse the step template")
	require.NoError(t, template.Executer.Compile(), "could not compile the step template")
	return template, executerOptions
}

const extractingStepSource = `id: share-extracting

info:
  name: share extracting
  author: pdteam
  severity: info

http:
  - method: GET
    path:
      - "{{BaseURL}}/token"

    extractors:
      - type: regex
        name: token
        part: body
        regex:
          - "token=([a-z]+)"
`

const usingStepSource = `id: share-using

info:
  name: share using
  author: pdteam
  severity: info

http:
  - method: GET
    path:
      - "{{BaseURL}}/use-{{token}}"

    matchers:
      - type: word
        words:
          - "token"
`

// A step's named extractor belongs to the workflow: a later step references it
// by name, as the workflows documentation describes ("any named extractor from
// one template can be seamlessly accessed in another"). A step without
// subtemplates never filled the workflow input, so the later step's request was
// dropped with "unresolved variables found" and nothing was reported.
//
//nolint:paralleltest // testutils.Init state is shared
func TestWorkflowStepExtractsReachTheNextStep(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)

	var pathsMu sync.Mutex
	var paths []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pathsMu.Lock()
		paths = append(paths, r.URL.Path)
		pathsMu.Unlock()
		_, _ = io.WriteString(w, "token=abc")
	}))
	t.Cleanup(server.Close)

	// each template of a scan runs with its own options
	dir := t.TempDir()
	extractingTemplate, extractingOptions := newStepExecuter(t, options, dir, "share-extracting", extractingStepSource)
	usingTemplate, usingOptions := newStepExecuter(t, options, dir, "share-using", usingStepSource)

	workflow := &workflows.Workflow{
		Options: extractingOptions,
		Workflows: []*workflows.WorkflowTemplate{
			{Executers: []*workflows.ProtocolExecuterPair{{Executer: extractingTemplate.Executer, Options: extractingOptions}}},
			{Executers: []*workflows.ProtocolExecuterPair{{Executer: usingTemplate.Executer, Options: usingOptions}}},
		},
	}

	engine := &Engine{}
	input := contextargs.NewWithInput(context.Background(), server.URL)
	ctx := scan.NewScanContext(context.Background(), input)
	require.True(t, engine.executeWorkflow(ctx, workflow), "the second step matched on the value the first extracted")

	pathsMu.Lock()
	got := append([]string(nil), paths...)
	pathsMu.Unlock()
	require.Contains(t, got, "/token", "the extracting step ran")
	require.Contains(t, got, "/use-token=abc",
		"the later step sends its request with the value the earlier step extracted")
}

const twoValueExtractingStepSource = `id: share-alias-two

info:
  name: share alias two
  author: pdteam
  severity: info

http:
  - method: GET
    path:
      - "{{BaseURL}}/extract-two"

    extractors:
      - type: regex
        name: paths
        part: body
        regex:
          - "[a-z]+"
`

const oneValueExtractingStepSource = `id: share-alias-one

info:
  name: share alias one
  author: pdteam
  severity: info

http:
  - method: GET
    path:
      - "{{BaseURL}}/extract-one"

    extractors:
      - type: regex
        name: paths
        part: body
        regex:
          - "[a-z]+"
`

const aliasUsingStepSource = `id: share-alias-using

info:
  name: share alias using
  author: pdteam
  severity: info

http:
  - method: GET
    path:
      - "{{BaseURL}}/use-{{paths}}"

    matchers:
      - type: word
        words:
          - "use"
`

// A multi-value extract also writes name0, name1, ... so a step can reference
// one value by index. When a later step writes the same name with fewer values
// the aliases the old value used must go with it: a step referencing the second
// value of the earlier extract would otherwise render a value the workflow no
// longer holds.
//
//nolint:paralleltest // testutils.Init state is shared
func TestWorkflowStepDropsAliasesOfAReplacedExtract(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)

	var pathsMu sync.Mutex
	var paths []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pathsMu.Lock()
		paths = append(paths, r.URL.Path)
		pathsMu.Unlock()

		switch r.URL.Path {
		case "/extract-two":
			_, _ = io.WriteString(w, "alpha beta")
		case "/extract-one":
			_, _ = io.WriteString(w, "gamma")
		default:
			_, _ = io.WriteString(w, "use ok")
		}
	}))
	t.Cleanup(server.Close)

	dir := t.TempDir()
	twoValuesTemplate, twoOptions := newStepExecuter(t, options, dir, "share-alias-two", twoValueExtractingStepSource)
	oneValueTemplate, oneValueOptions := newStepExecuter(t, options, dir, "share-alias-one", oneValueExtractingStepSource)
	usingTemplate, usingOptions := newStepExecuter(t, options, dir, "share-alias-using", aliasUsingStepSource)

	workflow := &workflows.Workflow{
		Options: twoOptions,
		Workflows: []*workflows.WorkflowTemplate{
			{Executers: []*workflows.ProtocolExecuterPair{{Executer: twoValuesTemplate.Executer, Options: twoOptions}}},
			{Executers: []*workflows.ProtocolExecuterPair{{Executer: oneValueTemplate.Executer, Options: oneValueOptions}}},
			{Executers: []*workflows.ProtocolExecuterPair{{Executer: usingTemplate.Executer, Options: usingOptions}}},
		},
	}

	engine := &Engine{}
	input := contextargs.NewWithInput(context.Background(), server.URL)
	ctx := scan.NewScanContext(context.Background(), input)
	require.True(t, engine.executeWorkflow(ctx, workflow), "the last step matched on the value the middle step extracted")

	pathsMu.Lock()
	got := append([]string(nil), paths...)
	pathsMu.Unlock()
	require.Contains(t, got, "/use-gamma", "the last step renders the value the middle step extracted")

	sharedPaths, ok := input.Get("paths")
	require.True(t, ok)
	require.Equal(t, "gamma", sharedPaths)
	_, ok = input.Get("paths0")
	require.False(t, ok, "the first value of the replaced extract is gone")
	_, ok = input.Get("paths1")
	require.False(t, ok, "the second value of the replaced extract is gone")
}

const clusteredExtractingStepSource = `id: share-cluster-extracting

info:
  name: share cluster extracting
  author: pdteam
  severity: info

http:
  - method: GET
    path:
      - "{{BaseURL}}/token"

    extractors:
      - type: regex
        name: token
        part: body
        regex:
          - "token=([a-z]+)"
`

const clusteredTwinStepSource = `id: share-cluster-twin

info:
  name: share cluster twin
  author: pdteam
  severity: info

http:
  - method: GET
    path:
      - "{{BaseURL}}/token"

    matchers:
      - type: word
        words:
          - "token"
`

// A step whose templates send identical requests runs as one cluster, which
// sends the request once and evaluates every member against the response. The
// step still owns the workflow's execution environment: the extract of a
// clustered member has to reach the next step like the extract of a lone
// template does. The cluster's Execute wrote the results itself and never fired
// the caller's callback, so the extracts were dropped and the next step was
// dropped with "unresolved variables found" (the same gap #8316 fixed for
// ExecuteWithResults).
//
//nolint:paralleltest // testutils.Init state is shared
func TestWorkflowClusteredStepExtractsReachTheNextStep(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)

	var pathsMu sync.Mutex
	var paths []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pathsMu.Lock()
		paths = append(paths, r.URL.Path)
		pathsMu.Unlock()
		_, _ = io.WriteString(w, "token=abc")
	}))
	t.Cleanup(server.Close)

	dir := t.TempDir()
	extracting, extractingOptions := newStepExecuter(t, options, dir, "share-cluster-extracting", clusteredExtractingStepSource)
	twin, _ := newStepExecuter(t, options, dir, "share-cluster-twin", clusteredTwinStepSource)

	clustered, clusterCount, _ := templates.ClusterTemplates([]*templates.Template{extracting, twin}, extractingOptions)
	require.Equal(t, 2, clusterCount, "the step's two templates send the same request, so they cluster")
	require.Len(t, clustered, 1)

	using, usingOptions := newStepExecuter(t, options, dir, "share-cluster-using", usingStepSource)

	workflow := &workflows.Workflow{
		Options: extractingOptions,
		Workflows: []*workflows.WorkflowTemplate{
			{Executers: []*workflows.ProtocolExecuterPair{{Executer: clustered[0].Executer, Options: extractingOptions}}},
			{Executers: []*workflows.ProtocolExecuterPair{{Executer: using.Executer, Options: usingOptions}}},
		},
	}

	engine := &Engine{}
	input := contextargs.NewWithInput(context.Background(), server.URL)
	ctx := scan.NewScanContext(context.Background(), input)
	require.True(t, engine.executeWorkflow(ctx, workflow), "the last step matched on the value the clustered step extracted")

	pathsMu.Lock()
	got := append([]string(nil), paths...)
	pathsMu.Unlock()
	require.Contains(t, got, "/use-token=abc",
		"the step after a clustered step sends its request with the value the cluster extracted")
}

// The workflow store gets what a step extracted, not every key the step's input
// carries: a protocol writes values such as the resolved base URL into the input
// of the request it sends, and those belong to that step.
func TestWorkflowStoreReceivesOnlyTheStepExtracts(t *testing.T) {
	workflowInput := contextargs.New(context.Background())
	stepInput := workflowInput.Clone()

	extracted := newStepExtracts()
	extracted.record(setWorkflowExtracts(stepInput, map[string][]string{
		"token": {"abc"},
		"paths": {"one", "two"},
	}))
	// a value the step's own input carries that the step did not extract
	stepInput.Set("BaseURL", "https://example.com")

	promoteStepExtracts(workflowInput, extracted)

	require.Equal(t, "abc", mustWorkflowValue(t, workflowInput, "token"))
	require.Equal(t, "two", mustWorkflowValue(t, workflowInput, "paths1"))

	_, ok := workflowInput.Get("BaseURL")
	require.False(t, ok,
		"a value the step's input carries but did not extract must not reach the workflow store")
}

func mustWorkflowValue(t *testing.T, input *contextargs.Context, key string) interface{} {
	t.Helper()
	value, ok := input.Get(key)
	require.True(t, ok, "the workflow store has no %s", key)
	return value
}

// A subtemplate is a step of its own: what it extracts stays in its input. The
// root step's tracker is what the workflow store receives, so a child that
// recorded into it would put its value in front of the next root step, with the
// value depending on whether the child happened to finish before the root
// returned.
//
//nolint:paralleltest // testutils state is shared
func TestWorkflowSubtemplateExtractsStayOutOfTheNextStep(t *testing.T) {
	progressBar, _ := progress.NewStatsTicker(0, false, false, false, 0)
	options := func(id string) *protocols.ExecutorOptions {
		return &protocols.ExecutorOptions{TemplateID: id, Progress: progressBar}
	}

	childLogged := make(chan struct{})
	child := &mockExecuter{result: true, executeScanHook: func(ctx *scan.ScanContext) {
		ctx.LogEvent(&output.InternalWrappedEvent{
			OperatorsResult: &operators.Result{Extracts: map[string][]string{"token": {"from-child"}}},
			Results:         []*output.ResultEvent{{}},
		})
		close(childLogged)
	}}
	root := &mockExecuter{result: true, outputs: []*output.InternalWrappedEvent{{
		OperatorsResult: &operators.Result{
			Matches:  map[string][]string{"tomcat": {}},
			Extracts: map[string][]string{"root": {"from-root"}},
		},
		Results: []*output.ResultEvent{{}},
	}}}
	// The root step waits for the child to record before it returns, so a child
	// that recorded into the root's tracker would be in the snapshot. Waiting on
	// the child rather than sleeping keeps that independent of scheduling.
	slow := &mockExecuter{result: true, executeScanHook: func(*scan.ScanContext) {
		select {
		case <-childLogged:
		case <-time.After(5 * time.Second):
			t.Error("the subtemplate never ran")
		}
	}}

	workflow := &workflows.Workflow{
		Options: &protocols.ExecutorOptions{Options: &types.Options{TemplateThreads: 10}},
		Workflows: []*workflows.WorkflowTemplate{{
			Executers: []*workflows.ProtocolExecuterPair{
				{Executer: root, Options: options("parent-template")},
				{Executer: slow, Options: options("parent-template-slow")},
			},
			Matchers: []*workflows.Matcher{{
				Name: stringslice.StringSlice{Value: "tomcat"},
				Subtemplates: []*workflows.WorkflowTemplate{{
					Executers: []*workflows.ProtocolExecuterPair{{Executer: child, Options: options("child-template")}},
				}},
			}},
		}},
	}

	engine := &Engine{}
	input := contextargs.NewWithInput(context.Background(), "https://test.com")
	ctx := scan.NewScanContext(context.Background(), input)
	require.True(t, engine.executeWorkflow(ctx, workflow))

	value, ok := input.Get("root")
	require.True(t, ok, "the step's own extract reaches the workflow store")
	require.Equal(t, "from-root", value)
	_, ok = input.Get("token")
	require.False(t, ok, "a subtemplate's extract stays in the subtemplate")
}

// A step can record the same extract twice: two executers, or two requests. The
// aliases of the value that was replaced go with it, even when the workflow
// store held nothing before, or a later step can reference name1 and send a
// value the workflow no longer holds.
//
//nolint:paralleltest // testutils state is shared
func TestWorkflowStepDropsAliasesReplacedInTheSameStep(t *testing.T) {
	progressBar, _ := progress.NewStatsTicker(0, false, false, false, 0)
	options := func(id string) *protocols.ExecutorOptions {
		return &protocols.ExecutorOptions{TemplateID: id, Progress: progressBar}
	}
	// the step has no matchers and no subtemplates, so its executers run
	// through Execute and log their extracts from the scan hook
	first := &mockExecuter{result: true, executeScanHook: func(ctx *scan.ScanContext) {
		ctx.LogEvent(&output.InternalWrappedEvent{
			OperatorsResult: &operators.Result{Extracts: map[string][]string{"paths": {"alpha", "beta"}}},
			Results:         []*output.ResultEvent{{}},
		})
	}}
	second := &mockExecuter{result: true, executeScanHook: func(ctx *scan.ScanContext) {
		ctx.LogEvent(&output.InternalWrappedEvent{
			OperatorsResult: &operators.Result{Extracts: map[string][]string{"paths": {"gamma"}}},
			Results:         []*output.ResultEvent{{}},
		})
	}}

	workflow := &workflows.Workflow{
		Options: &protocols.ExecutorOptions{Options: &types.Options{TemplateThreads: 10}},
		Workflows: []*workflows.WorkflowTemplate{{
			Executers: []*workflows.ProtocolExecuterPair{
				{Executer: first, Options: options("share-alias-two")},
				{Executer: second, Options: options("share-alias-one")},
			},
		}},
	}

	engine := &Engine{}
	input := contextargs.NewWithInput(context.Background(), "https://test.com")
	ctx := scan.NewScanContext(context.Background(), input)
	require.True(t, engine.executeWorkflow(ctx, workflow))

	value, ok := input.Get("paths")
	require.True(t, ok)
	require.Equal(t, "gamma", value)
	_, ok = input.Get("paths0")
	require.False(t, ok, "the first value of the replaced extract is gone")
	_, ok = input.Get("paths1")
	require.False(t, ok, "the second value of the replaced extract is gone")
}

// An extract can be named like the alias of another one: paths: [alpha, beta]
// also writes paths0 and paths1, and a step may extract paths1 on its own.
// Replacing paths afterwards drops the aliases that value left behind, but the
// extract that took the name over is not one of them.
//
//nolint:paralleltest // testutils state is shared
func TestWorkflowStepKeepsAnExtractNamedLikeAnAlias(t *testing.T) {
	progressBar, _ := progress.NewStatsTicker(0, false, false, false, 0)
	options := func(id string) *protocols.ExecutorOptions {
		return &protocols.ExecutorOptions{TemplateID: id, Progress: progressBar}
	}
	extracting := func(values map[string][]string) *mockExecuter {
		return &mockExecuter{result: true, executeScanHook: func(ctx *scan.ScanContext) {
			ctx.LogEvent(&output.InternalWrappedEvent{
				OperatorsResult: &operators.Result{Extracts: values},
				Results:         []*output.ResultEvent{{}},
			})
		}}
	}

	workflow := &workflows.Workflow{
		Options: &protocols.ExecutorOptions{Options: &types.Options{TemplateThreads: 10}},
		Workflows: []*workflows.WorkflowTemplate{{
			Executers: []*workflows.ProtocolExecuterPair{
				{Executer: extracting(map[string][]string{"paths": {"alpha", "beta"}}), Options: options("share-alias-many")},
				{Executer: extracting(map[string][]string{"paths1": {"other"}}), Options: options("share-alias-named")},
				{Executer: extracting(map[string][]string{"paths": {"gamma"}}), Options: options("share-alias-replaced")},
			},
		}},
	}

	engine := &Engine{}
	input := contextargs.NewWithInput(context.Background(), "https://test.com")
	ctx := scan.NewScanContext(context.Background(), input)
	require.True(t, engine.executeWorkflow(ctx, workflow))

	value, ok := input.Get("paths")
	require.True(t, ok)
	require.Equal(t, "gamma", value)
	value, ok = input.Get("paths1")
	require.True(t, ok, "the extract named paths1 survives the replacement of paths")
	require.Equal(t, "other", value)
	_, ok = input.Get("paths0")
	require.False(t, ok, "the alias the replaced value left behind is gone")
}
