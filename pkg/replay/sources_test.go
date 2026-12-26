package replay

import (
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/variables"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/http"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils"
	"github.com/projectdiscovery/nuclei/v3/pkg/workflows"
	"github.com/stretchr/testify/require"
)

type stubRequestLister struct {
	protocols.Executer
	reqs []protocols.Request
}

func (s stubRequestLister) ProtocolRequests() []protocols.Request {
	return s.reqs
}

func TestSourcesMatchesTemplateClusterEligibility(t *testing.T) {
	req := &http.Request{Path: []string{"{{BaseURL}}"}}
	exec := stubRequestLister{reqs: []protocols.Request{req}}

	vars := variables.Variable{InsertionOrderedStringMap: *utils.NewEmptyInsertionOrderedStringMap(1)}
	vars.Set("p", "one")

	list := []*templates.Template{
		{ID: "plain", Executer: exec},
		{ID: "with-vars", Variables: vars, Executer: exec},
		{ID: "with-opts-vars", Options: &protocols.ExecutorOptions{Variables: vars}, Executer: exec},
		{ID: "with-const", Constants: map[string]any{"c": "one"}, Executer: exec},
		{ID: "self-contained", SelfContained: true, Executer: exec},
		{ID: "signed", Signature: http.SignatureTypeHolder{Value: http.AWSSignature}, Executer: exec},
	}

	got := make(map[string]bool)
	for _, s := range sources(list) {
		got[s.id] = s.clustered
	}

	require.True(t, got["plain"])
	require.False(t, got["with-vars"])
	require.False(t, got["with-opts-vars"])
	require.False(t, got["with-const"])
	require.False(t, got["self-contained"])
	require.False(t, got["signed"])
}

func TestSourcesSkipsNilWorkflowEntries(t *testing.T) {
	tests := []struct {
		name  string
		steps []*workflows.WorkflowTemplate
	}{
		{name: "nil step", steps: []*workflows.WorkflowTemplate{nil}},
		{name: "nil executer pair", steps: []*workflows.WorkflowTemplate{{
			Executers: []*workflows.ProtocolExecuterPair{nil},
		}}},
		{name: "nil matcher", steps: []*workflows.WorkflowTemplate{{
			Matchers: []*workflows.Matcher{nil},
		}}},
		{name: "nil subtemplate", steps: []*workflows.WorkflowTemplate{{
			Subtemplates: []*workflows.WorkflowTemplate{nil},
		}}},
		{name: "nil matcher subtemplate", steps: []*workflows.WorkflowTemplate{{
			Matchers: []*workflows.Matcher{{
				Subtemplates: []*workflows.WorkflowTemplate{nil},
			}},
		}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			template := &templates.Template{
				ID: "workflow",
				CompiledWorkflow: &workflows.Workflow{
					Workflows: tc.steps,
				},
			}
			var got []source
			require.NotPanics(t, func() {
				got = sources([]*templates.Template{template})
			})
			require.Empty(t, got)
		})
	}
}
