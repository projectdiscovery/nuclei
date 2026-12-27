package workflow

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/disk"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
)

const stepPathTemplateSource = `id: step-path-leaf

info:
  name: step path leaf
  author: pdteam
  severity: info

http:
  - method: GET
    path:
      - "{{BaseURL}}"

    matchers:
      - type: word
        words:
          - "leaf"
`

const stepPathWorkflowSource = `id: step-path-workflow

info:
  name: step path workflow
  author: pdteam
  severity: info

workflows:
  - template: tpl/leaf.yaml
`

// A step names its template relative to the workflow that holds it, and a
// workflow and its subtemplates usually sit in one directory. The path used to
// resolve against the process working directory, so the same workflow run from
// anywhere else loaded no subtemplates and the scan reported nothing.
//
//nolint:paralleltest // it changes the working directory
func TestWorkflowStepPathsResolveAgainstTheWorkflowFile(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(root, "tpl"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(root, "tpl", "leaf.yaml"), []byte(stepPathTemplateSource), 0o600))
	workflowPath := filepath.Join(root, "workflow.yaml")
	require.NoError(t, os.WriteFile(workflowPath, []byte(stepPathWorkflowSource), 0o600))

	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	catalog := disk.NewCatalog("")
	parser := templates.NewParser()

	executerOptions := &protocols.ExecutorOptions{
		Options: options,
		Parser:  parser,
		Catalog: catalog,
	}
	workflowLoader, err := NewLoader(executerOptions)
	require.NoError(t, err, "could not create the workflow loader")
	executerOptions.WorkflowLoader = workflowLoader

	// a directory that holds neither the workflow nor its subtemplates
	t.Chdir(t.TempDir())

	template, err := templates.Parse(workflowPath, nil, executerOptions)
	require.NoError(t, err, "could not parse the workflow")
	require.NotNil(t, template)
	require.Len(t, template.CompiledWorkflow.Workflows, 1, "the workflow has one step")
	require.NotEmpty(t, template.CompiledWorkflow.Workflows[0].Executers,
		"the step's subtemplate is loaded when the path is relative to the workflow")
}

const stepPathHighSeverityTemplateSource = `id: step-path-leaf

info:
  name: step path leaf
  author: pdteam
  severity: high

http:
  - method: GET
    path:
      - "{{BaseURL}}"

    matchers:
      - type: word
        words:
          - "leaf"
`

// A step that the severity filter drops is still a step the catalog found, so it
// is not looked up again under the workflow directory. Doing that loaded a
// template the filter had excluded, and logged an error for a path that never
// existed.
//
//nolint:paralleltest // it changes the working directory
func TestWorkflowStepFilteredOutIsNotResolvedAgainstTheWorkflow(t *testing.T) {
	// the working directory holds the template the workflow names
	cwd := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(cwd, "tpl"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(cwd, "tpl", "leaf.yaml"), []byte(stepPathTemplateSource), 0o600))

	// the workflow directory holds a different template under the same name,
	// which the fallback would load even though the filters dropped the step
	root := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(root, "tpl"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(root, "tpl", "leaf.yaml"), []byte(stepPathHighSeverityTemplateSource), 0o600))
	workflowPath := filepath.Join(root, "workflow.yaml")
	require.NoError(t, os.WriteFile(workflowPath, []byte(stepPathWorkflowSource), 0o600))

	options := testutils.DefaultOptions.Copy()
	options.Severities = severity.Severities{severity.High}
	testutils.Init(options)
	catalog := disk.NewCatalog("")
	parser := templates.NewParser()

	executerOptions := &protocols.ExecutorOptions{
		Options: options,
		Parser:  parser,
		Catalog: catalog,
	}
	workflowLoader, err := NewLoader(executerOptions)
	require.NoError(t, err, "could not create the workflow loader")
	executerOptions.WorkflowLoader = workflowLoader

	t.Chdir(cwd)

	template, err := templates.Parse(workflowPath, nil, executerOptions)
	require.NoError(t, err, "could not parse the workflow")
	require.NotNil(t, template)
	require.Len(t, template.CompiledWorkflow.Workflows, 1, "the workflow has one step")
	require.Empty(t, template.CompiledWorkflow.Workflows[0].Executers,
		"a step the severity filter drops is not reloaded from the workflow directory")
}

const stepPathURLWorkflowSource = `id: step-path-url-workflow

info:
  name: step path url workflow
  author: pdteam
  severity: info

workflows:
  - template: %s
`

// A step can name its template by URL, which the parser fetches. Resolving that
// path against the workflow's directory turned it into a local path that does
// not exist, so a step that loaded before loaded nothing.
//
//nolint:paralleltest // it changes the working directory
func TestWorkflowStepURLIsNotJoinedOntoTheWorkflowDirectory(t *testing.T) {
	template := parseWorkflowWithURLStep(t, true)
	require.Len(t, template.CompiledWorkflow.Workflows, 1, "the workflow has one step")
	require.NotEmpty(t, template.CompiledWorkflow.Workflows[0].Executers,
		"a step that names a template URL is loaded from the URL")
}

// The step path resolution leaves a URL step to the remote-template-domain
// allowlist: a host that is not listed is refused, as it is for any step URL.
//
//nolint:paralleltest // it changes the working directory
func TestWorkflowStepURLOutsideTheAllowlistIsRefused(t *testing.T) {
	template := parseWorkflowWithURLStep(t, false)
	require.Len(t, template.CompiledWorkflow.Workflows, 1, "the workflow has one step")
	require.Empty(t, template.CompiledWorkflow.Workflows[0].Executers,
		"a step URL whose host is not in the allowlist is not loaded")
}

// parseWorkflowWithURLStep parses a workflow whose only step names a template
// served by a local test server, which the allowlist admits when allowHost is
// set.
func parseWorkflowWithURLStep(t *testing.T, allowHost bool) *templates.Template {
	t.Helper()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(stepPathTemplateSource))
	}))
	t.Cleanup(server.Close)

	root := t.TempDir()
	workflowPath := filepath.Join(root, "workflow.yaml")
	require.NoError(t, os.WriteFile(workflowPath, []byte(fmt.Sprintf(stepPathURLWorkflowSource, server.URL+"/leaf.yaml")), 0o600))

	options := testutils.DefaultOptions.Copy()
	if allowHost {
		options.RemoteTemplateDomainList = []string{strings.TrimPrefix(server.URL, "http://")}
	}
	testutils.Init(options)
	catalog := disk.NewCatalog("")
	parser := templates.NewParser()

	executerOptions := &protocols.ExecutorOptions{
		Options: options,
		Parser:  parser,
		Catalog: catalog,
	}
	workflowLoader, err := NewLoader(executerOptions)
	require.NoError(t, err, "could not create the workflow loader")
	executerOptions.WorkflowLoader = workflowLoader

	t.Chdir(t.TempDir())

	template, err := templates.Parse(workflowPath, nil, executerOptions)
	require.NoError(t, err, "could not parse the workflow")
	require.NotNil(t, template)
	return template
}
