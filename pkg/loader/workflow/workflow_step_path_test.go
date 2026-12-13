package workflow

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/disk"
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
	require.Len(t, template.Workflows, 1, "the workflow has one step")
	require.NotEmpty(t, template.Workflows[0].Executers,
		"the step's subtemplate is loaded when the path is relative to the workflow")
}
