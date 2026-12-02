package flow_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/projectdiscovery/nuclei/v3/pkg/tmplexec"
)

// parsePassive parses path with -passive enabled and compiles its executer.
func parsePassive(t *testing.T, path string) *templates.Template {
	t.Helper()
	setup()

	previous := executerOpts.Options.OfflineHTTP
	executerOpts.Options.OfflineHTTP = true
	t.Cleanup(func() {
		executerOpts.Options.OfflineHTTP = previous
	})

	template, err := templates.Parse(path, nil, executerOpts)
	require.NoError(t, err, "could not parse template")
	require.NoError(t, template.Executer.Compile(), "could not compile template")
	return template
}

// In passive mode every http step of a flow template is its own request, so
// http(1) and http(2) each evaluate only their own operators.
func TestOfflineFlowStepsEvaluateOwnOperators(t *testing.T) {
	template := parsePassive(t, "testcases/offline-flow-steps.yaml")

	requests := template.Executer.(*tmplexec.TemplateExecuter).ProtocolRequests()
	require.Len(t, requests, 2)
	for i, req := range requests {
		ops := req.GetCompiledOperators()
		require.Len(t, ops, 1, "request %d", i+1)
		require.Equal(t, template.RequestsHTTP[i].Matchers[0].Words, ops[0].Matchers[0].Words, "request %d", i+1)
	}

	cases := []struct {
		name string
		body string
		want bool
	}{
		{name: "both markers", body: "first-marker second-marker", want: true},
		{name: "first marker only", body: "first-marker", want: false},
		{name: "second marker only", body: "second-marker", want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "response.txt")
			raw := "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n" + tc.body + "\n"
			require.NoError(t, os.WriteFile(path, []byte(raw), 0o600))

			input := contextargs.NewWithInput(context.Background(), path)
			ctx := scan.NewScanContext(context.Background(), input)
			got, err := template.Executer.Execute(ctx)
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}

// Without a flow the passive request keeps every step's operators together.
func TestOfflineNoFlowKeepsAggregateRequest(t *testing.T) {
	template := parsePassive(t, "testcases/offline-noflow-steps.yaml")

	requests := template.Executer.(*tmplexec.TemplateExecuter).ProtocolRequests()
	require.Len(t, requests, 1)
	require.Len(t, requests[0].GetCompiledOperators(), 2)
}
