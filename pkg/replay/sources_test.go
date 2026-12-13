package replay

import (
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/variables"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/http"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils"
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
