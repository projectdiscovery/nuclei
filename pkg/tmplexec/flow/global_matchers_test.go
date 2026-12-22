package flow_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/globalmatchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/stretchr/testify/require"
)

const globalMatcherTemplate = `id: global-server
info:
  name: global-server
  author: test
  severity: info
http:
  - global-matchers: true
    matchers:
      - type: word
        words:
          - "common-page"
`

const globalMatcherFlowTemplate = `id: flow-with-precondition
info:
  name: flow-with-precondition
  author: test
  severity: critical
flow: http(1) && http(2)
http:
  - method: GET
    path:
      - "{{BaseURL}}/check"
    matchers:
      - type: word
        words:
          - "plugin-installed"
  - method: GET
    path:
      - "{{BaseURL}}/exploit"
    matchers:
      - type: word
        words:
          - "common-page"
`

// TestFlowIgnoresGlobalMatches: a global matcher that matches the response of a
// flow step reports its own result, but the step itself did not match, so the
// flow must not go on to the next step.
func TestFlowIgnoresGlobalMatches(t *testing.T) {
	setup()

	var hitsExploit atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/exploit" {
			hitsExploit.Add(1)
		}
		_, _ = fmt.Fprint(w, "common-page")
	}))
	defer server.Close()

	executerOpts.GlobalMatchers = globalmatchers.New()
	executerOpts.Options.EnableGlobalMatchersTemplates = true
	defer func() { executerOpts.Options.EnableGlobalMatchersTemplates = false }()

	dir := t.TempDir()
	globalPath := filepath.Join(dir, "global.yaml")
	flowPath := filepath.Join(dir, "flow.yaml")
	require.NoError(t, os.WriteFile(globalPath, []byte(globalMatcherTemplate), 0o644))
	require.NoError(t, os.WriteFile(flowPath, []byte(globalMatcherFlowTemplate), 0o644))

	_, err := templates.Parse(globalPath, nil, executerOpts)
	require.NoError(t, err, "could not parse global matchers template")
	require.True(t, executerOpts.GlobalMatchers.HasMatchers())

	tmpl, err := templates.Parse(flowPath, nil, executerOpts)
	require.NoError(t, err, "could not parse flow template")
	require.NoError(t, tmpl.Executer.Compile())

	ctx := scan.NewScanContext(context.Background(), contextargs.NewWithInput(context.Background(), server.URL))
	var matchedIDs []string
	ctx.OnResult = func(event *output.InternalWrappedEvent) {
		for _, result := range event.Results {
			matchedIDs = append(matchedIDs, result.TemplateID)
		}
	}
	_, err = tmpl.Executer.ExecuteWithResults(ctx)
	require.NoError(t, err, "could not execute template")

	require.Equal(t, []string{"global-server"}, matchedIDs)
	require.Zero(t, hitsExploit.Load(), "a global match must not satisfy the precondition of the flow")
}
