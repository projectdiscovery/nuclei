package templates

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/disk"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/workflows"
	"github.com/stretchr/testify/require"
)

type recordingWorkflowLoader struct {
	calls    [][]string
	resolved map[string]string
}

func (l *recordingWorkflowLoader) GetTemplatePathsByTags([]string, bool) []string { return nil }

func (l *recordingWorkflowLoader) GetTemplatePaths(templatesList []string, _ bool) []string {
	l.calls = append(l.calls, append([]string(nil), templatesList...))
	var out []string
	for _, item := range templatesList {
		if target, ok := l.resolved[item]; ok {
			out = append(out, target)
		}
	}
	return out
}

func TestParseWorkflowTemplateResolvesRelativeToWorkflowDir(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	rootDir := t.TempDir()
	tplDir := filepath.Join(rootDir, "tpl")
	require.NoError(t, os.MkdirAll(tplDir, 0o755))

	leafPath := filepath.Join(tplDir, "leaf.yaml")
	require.NoError(t, os.WriteFile(leafPath, []byte(`id: leaf-template
info:
  name: Leaf Template
  author: pdteam
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}"
`), 0o600))

	workflowPath := filepath.Join(rootDir, "inner.yaml")

	t.Run("retries relative to workflow dir when CWD has no match", func(t *testing.T) {
		t.Chdir(t.TempDir())
		execOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
			ID:   "rel-workflow",
			Info: model.Info{Name: "Rel Workflow"},
		})
		execOpts.Catalog = disk.NewCatalog(rootDir)
		execOpts.Parser = NewParser()

		loader := &recordingWorkflowLoader{
			resolved: map[string]string{
				leafPath: leafPath,
			},
		}
		step := &workflows.WorkflowTemplate{Template: filepath.Join("tpl", "leaf.yaml")}
		require.NoError(t, parseWorkflowTemplate(workflowPath, step, nil, execOpts, loader, false))
		require.Equal(t, [][]string{
			{filepath.Join("tpl", "leaf.yaml")},
			{leafPath},
		}, loader.calls)
		require.Len(t, step.Executers, 1)
	})

	t.Run("leaves already-resolving path untouched", func(t *testing.T) {
		cwdDir := t.TempDir()
		t.Chdir(cwdDir)
		execOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
			ID:   "cwd-workflow",
			Info: model.Info{Name: "CWD Workflow"},
		})
		execOpts.Catalog = disk.NewCatalog(cwdDir)
		execOpts.Parser = NewParser()

		cwdLeaf := filepath.Join(cwdDir, "leaf.yaml")
		require.NoError(t, os.WriteFile(cwdLeaf, []byte(`id: cwd-leaf
info:
  name: CWD Leaf
  author: pdteam
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}"
`), 0o600))

		loader := &recordingWorkflowLoader{
			resolved: map[string]string{
				"leaf.yaml": cwdLeaf,
			},
		}
		step := &workflows.WorkflowTemplate{Template: "leaf.yaml"}
		require.NoError(t, parseWorkflowTemplate(workflowPath, step, nil, execOpts, loader, false))
		require.Equal(t, [][]string{{"leaf.yaml"}}, loader.calls)
		require.Len(t, step.Executers, 1)
	})

	t.Run("does not retry for absolute, remote, or reader-loaded workflows", func(t *testing.T) {
		execOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
			ID:   "unchanged-workflow",
			Info: model.Info{Name: "Unchanged Workflow"},
		})
		execOpts.Catalog = disk.NewCatalog(rootDir)
		execOpts.Parser = NewParser()

		cases := []struct {
			name         string
			workflowPath string
			stepTemplate string
		}{
			{name: "absolute step path", workflowPath: workflowPath, stepTemplate: filepath.Join(rootDir, "missing.yaml")},
			{name: "remote workflow", workflowPath: "https://example.com/workflows/inner.yaml", stepTemplate: "tpl/leaf.yaml"},
			{name: "remote step template", workflowPath: workflowPath, stepTemplate: "https://example.com/tpl/leaf.yaml"},
			{name: "reader workflow", workflowPath: "", stepTemplate: "tpl/leaf.yaml"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				loader := &recordingWorkflowLoader{}
				step := &workflows.WorkflowTemplate{Template: tc.stepTemplate}
				require.NoError(t, parseWorkflowTemplate(tc.workflowPath, step, nil, execOpts, loader, false))
				require.Equal(t, [][]string{{tc.stepTemplate}}, loader.calls)
			})
		}
	})
}
