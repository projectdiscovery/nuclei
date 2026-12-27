package templates

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/disk"
	"github.com/projectdiscovery/nuclei/v3/pkg/workflows"
	"github.com/stretchr/testify/require"
)

type remoteTestWorkflowLoader struct {
	paths []string
}

func (remoteTestWorkflowLoader) GetTemplatePathsByTags([]string, bool) []string {
	return nil
}

func (l remoteTestWorkflowLoader) GetTemplatePaths([]string, bool) []string {
	return l.paths
}

func TestParseWorkflowTemplateDisabledTemplateCacheFetchesFreshRemoteTemplate(t *testing.T) {
	const firstTemplate = `id: workflow-compile-fresh-one
info:
  name: Workflow Compile Fresh One
  author: tester
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}"
`
	const secondTemplate = `id: workflow-compile-fresh-two
info:
  name: Workflow Compile Fresh Two
  author: tester
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}"
`
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) == 1 {
			_, _ = w.Write([]byte(firstTemplate))
			return
		}
		_, _ = w.Write([]byte(secondTemplate))
	}))
	defer srv.Close()

	srvURL, err := url.Parse(srv.URL)
	require.NoError(t, err)

	options := testutils.DefaultOptions.Copy()
	options.ExecutionId = "workflow-compile-fresh-test"
	options.RemoteTemplateDomainList = []string{srvURL.Host}
	options.DoNotCacheTemplates = true
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	execOpts := testutils.NewMockExecuterOptions(options, nil)
	execOpts.Parser = NewParser()
	execOpts.Catalog = disk.NewCatalog("")
	execOpts.DoNotCache = true

	stepURL := srv.URL + "/step.yaml"
	loader := remoteTestWorkflowLoader{paths: []string{stepURL}}

	firstStep := &workflows.WorkflowTemplate{Template: stepURL}
	require.NoError(t, parseWorkflowTemplate("", firstStep, nil, execOpts, loader, false))
	require.Len(t, firstStep.Executers, 1)
	require.Equal(t, int32(1), hits.Load())

	secondStep := &workflows.WorkflowTemplate{Template: stepURL}
	require.NoError(t, parseWorkflowTemplate("", secondStep, nil, execOpts, loader, false))
	require.Len(t, secondStep.Executers, 1)
	require.Equal(t, int32(2), hits.Load())
}
