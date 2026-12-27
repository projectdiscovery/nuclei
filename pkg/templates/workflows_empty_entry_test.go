package templates

import (
	"testing"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/disk"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/stringslice"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/workflows"
	"github.com/stretchr/testify/require"
)

type noopWorkflowLoader struct{}

func (noopWorkflowLoader) GetTemplatePathsByTags([]string, bool) []string { return nil }
func (noopWorkflowLoader) GetTemplatePaths([]string, bool) []string       { return nil }

func TestCompileWorkflowDropsEmptyEntriesAndContinues(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	execOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   "empty-entry-workflow",
		Info: model.Info{Name: "Empty Entry Workflow"},
	})
	execOpts.Catalog = disk.NewCatalog(t.TempDir())
	execOpts.Parser = NewParser()

	wf := &workflows.Workflow{
		Options: execOpts,
		Workflows: []*workflows.WorkflowTemplate{
			nil,
			{
				Template: "missing-root.yaml",
				Subtemplates: []*workflows.WorkflowTemplate{
					nil,
					{
						Template: "nested-with-nil-matcher.yaml",
						Matchers: []*workflows.Matcher{
							nil,
							{
								Name: stringslice.StringSlice{Value: "nested-valid"},
								Subtemplates: []*workflows.WorkflowTemplate{
									nil,
									{Template: "nested-matcher-sub.yaml"},
								},
							},
						},
					},
				},
				Matchers: []*workflows.Matcher{
					nil,
					{
						Name: stringslice.StringSlice{Value: "valid-matcher"},
						Subtemplates: []*workflows.WorkflowTemplate{
							nil,
							{Template: "missing-matcher-sub.yaml"},
						},
					},
				},
			},
			{
				Template:     "only-nil-matcher.yaml",
				Matchers:     []*workflows.Matcher{nil},
				Subtemplates: []*workflows.WorkflowTemplate{{Template: "direct-sub.yaml"}},
			},
		},
	}

	require.NotPanics(t, func() {
		compileWorkflow("empty-entry.yaml", nil, execOpts, wf, noopWorkflowLoader{})
	})

	require.Len(t, wf.Workflows, 2)
	step := wf.Workflows[0]
	require.NotNil(t, step)
	require.True(t, step.ConfiguredMatchers)
	require.Len(t, step.Subtemplates, 1)
	nested := step.Subtemplates[0]
	require.Equal(t, "nested-with-nil-matcher.yaml", nested.Template)
	require.Len(t, nested.Matchers, 1)
	require.Equal(t, []string{"nested-valid"}, nested.Matchers[0].Name.ToSlice())
	require.Len(t, nested.Matchers[0].Subtemplates, 1)
	require.Equal(t, "nested-matcher-sub.yaml", nested.Matchers[0].Subtemplates[0].Template)

	require.Len(t, step.Matchers, 1)
	require.Equal(t, []string{"valid-matcher"}, step.Matchers[0].Name.ToSlice())
	require.Len(t, step.Matchers[0].Subtemplates, 1)
	require.Equal(t, "missing-matcher-sub.yaml", step.Matchers[0].Subtemplates[0].Template)

	onlyNil := wf.Workflows[1]
	require.True(t, onlyNil.ConfiguredMatchers)
	require.Empty(t, onlyNil.Matchers)

	var nilMatcher *workflows.Matcher
	require.False(t, nilMatcher.Match(&operators.Result{}))
}

func TestCompileWorkflowPreservesNestedStepOnMatcherCompileError(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	execOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   "matcher-compile-err-workflow",
		Info: model.Info{Name: "Matcher Compile Error Workflow"},
	})
	execOpts.Catalog = disk.NewCatalog(t.TempDir())
	execOpts.Parser = NewParser()

	wf := &workflows.Workflow{
		Options: execOpts,
		Workflows: []*workflows.WorkflowTemplate{
			{
				Template: "root.yaml",
				Subtemplates: []*workflows.WorkflowTemplate{
					{
						Template: "nested.yaml",
						Matchers: []*workflows.Matcher{
							{
								Name:      stringslice.StringSlice{Value: "valid-matcher"},
								Condition: "or",
								Subtemplates: []*workflows.WorkflowTemplate{
									{Template: "nested-sub.yaml"},
								},
							},
							{
								Name:      stringslice.StringSlice{Value: "invalid-matcher"},
								Condition: "xor",
							},
						},
					},
				},
			},
		},
	}

	compileWorkflow("matcher-err.yaml", nil, execOpts, wf, noopWorkflowLoader{})

	require.Len(t, wf.Workflows, 1)
	require.Len(t, wf.Workflows[0].Subtemplates, 1)
	nested := wf.Workflows[0].Subtemplates[0]
	require.Equal(t, "nested.yaml", nested.Template)
	require.True(t, nested.ConfiguredMatchers)
	require.Len(t, nested.Matchers, 1)
	require.Equal(t, []string{"valid-matcher"}, nested.Matchers[0].Name.ToSlice())
	require.Len(t, nested.Matchers[0].Subtemplates, 1)
}

func TestCompileWorkflowDropsStepWithoutTemplateOrTags(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	execOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   "rejected-root-workflow",
		Info: model.Info{Name: "Rejected Root Workflow"},
	})
	execOpts.Catalog = disk.NewCatalog(t.TempDir())
	execOpts.Parser = NewParser()

	wf := &workflows.Workflow{
		Options: execOpts,
		Workflows: []*workflows.WorkflowTemplate{
			{
				Matchers:     []*workflows.Matcher{nil},
				Subtemplates: []*workflows.WorkflowTemplate{nil},
			},
			{Template: "kept-root.yaml"},
		},
	}

	require.NotPanics(t, func() {
		compileWorkflow("rejected-root.yaml", nil, execOpts, wf, noopWorkflowLoader{})
	})

	require.Len(t, wf.Workflows, 1)
	require.Equal(t, "kept-root.yaml", wf.Workflows[0].Template)
}
