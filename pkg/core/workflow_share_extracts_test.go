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

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/disk"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/projectdiscovery/nuclei/v3/pkg/workflows"
)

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

	dir := t.TempDir()
	extractingPath := filepath.Join(dir, "extracting.yaml")
	usingPath := filepath.Join(dir, "using.yaml")
	require.NoError(t, os.WriteFile(extractingPath, []byte(extractingStepSource), 0o600))
	require.NoError(t, os.WriteFile(usingPath, []byte(usingStepSource), 0o600))

	// each template of a scan runs with its own options
	stepExecuter := func(id, path string) (*workflows.ProtocolExecuterPair, *protocols.ExecutorOptions) {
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

		return &workflows.ProtocolExecuterPair{Executer: template.Executer, Options: executerOptions}, executerOptions
	}

	extracting, extractingOptions := stepExecuter("share-extracting", extractingPath)
	using, usingOptions := stepExecuter("share-using", usingPath)

	workflow := &workflows.Workflow{
		Options: extractingOptions,
		Workflows: []*workflows.WorkflowTemplate{
			{Executers: []*workflows.ProtocolExecuterPair{extracting}},
			{Executers: []*workflows.ProtocolExecuterPair{using}},
		},
	}
	_ = usingOptions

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
	stepExecuter := func(id, source string) (*workflows.ProtocolExecuterPair, *protocols.ExecutorOptions) {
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

		return &workflows.ProtocolExecuterPair{Executer: template.Executer, Options: executerOptions}, executerOptions
	}

	twoValues, twoOptions := stepExecuter("share-alias-two", twoValueExtractingStepSource)
	oneValue, _ := stepExecuter("share-alias-one", oneValueExtractingStepSource)
	using, _ := stepExecuter("share-alias-using", aliasUsingStepSource)

	workflow := &workflows.Workflow{
		Options: twoOptions,
		Workflows: []*workflows.WorkflowTemplate{
			{Executers: []*workflows.ProtocolExecuterPair{twoValues}},
			{Executers: []*workflows.ProtocolExecuterPair{oneValue}},
			{Executers: []*workflows.ProtocolExecuterPair{using}},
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
	parse := func(id, source string) (*templates.Template, *protocols.ExecutorOptions) {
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
		require.NoError(t, err, "could not parse %s", id)
		require.NoError(t, template.Executer.Compile(), "could not compile %s", id)
		return template, executerOptions
	}

	extracting, extractingOptions := parse("share-cluster-extracting", clusteredExtractingStepSource)
	twin, _ := parse("share-cluster-twin", clusteredTwinStepSource)

	clustered, clusterCount, _ := templates.ClusterTemplates([]*templates.Template{extracting, twin}, extractingOptions)
	require.Equal(t, 2, clusterCount, "the step's two templates send the same request, so they cluster")
	require.Len(t, clustered, 1)

	using, usingOptions := parse("share-cluster-using", usingStepSource)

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
