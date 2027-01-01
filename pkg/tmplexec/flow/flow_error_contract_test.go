package flow_test

//nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/gologger/writer"
	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/interactsh"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	tmplexecutils "github.com/projectdiscovery/nuclei/v3/pkg/tmplexec/utils"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/stats"
)

// flowOneRequestFailsTemplate runs a request that cannot connect and then a
// request that matches.
const flowOneRequestFailsTemplate = `id: flow-one-request-fails

info:
  name: flow one request fails
  author: test
  severity: info

flow: |
  http(1);
  http(2);

http:
  - id: dead
    method: GET
    path:
      - "http://127.0.0.1:1/a"
    matchers:
      - type: status
        status:
          - 200
  - id: live
    method: GET
    path:
      - "%s/hit"
    matchers:
      - type: status
        status:
          - 200
`

// A flow reports a failed request once for the whole flow: the error comes back
// from the execution and the engine warns about it there, not per request, which
// is what the generic and multiprotocol engines do. The requests after the
// failed one still run and their results stand.
//
//nolint:paralleltest // setup() fills a package-level executerOpts and the logger is process global
func TestFlowReportsFailedRequestOnce(t *testing.T) {
	setup()

	var logged bytes.Buffer

	gologger.DefaultLogger.SetWriter(&utils.CaptureWriter{Buffer: &logged})
	gologger.DefaultLogger.SetMaxLevel(levels.LevelWarning)
	t.Cleanup(func() {
		// gologger's own defaults: it has no getter to save the previous ones
		gologger.DefaultLogger.SetWriter(writer.NewCLI())
		gologger.DefaultLogger.SetMaxLevel(levels.LevelInfo)
	})

	var hits atomic.Int32

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
	}))
	t.Cleanup(server.Close)

	path := filepath.Join(t.TempDir(), "flow-one-request-fails.yaml")
	require.NoError(t, os.WriteFile(path, fmt.Appendf(nil, flowOneRequestFailsTemplate, server.URL), 0o600))

	template, err := templates.Parse(path, nil, executerOpts)
	require.NoError(t, err)
	require.NoError(t, template.Executer.Compile())

	input := contextargs.NewWithInput(context.Background(), server.URL)
	ctx := scan.NewScanContext(context.Background(), input)
	matched, err := template.Executer.Execute(ctx)

	require.Equal(t, int32(1), hits.Load(), "the request after the failed one still runs")
	require.True(t, matched, "the match of the request after the failed one stands")
	require.Error(t, err, "the flow reports the failed request once, as its own error")
	require.Contains(t, err.Error(), "got following errors while executing flow")
	require.NotContains(t, logged.String(), "Could not execute request", "a flow does not warn per request")
}

// flowNeedsInteractshTemplate sends one request that needs an interaction URL.
const flowNeedsInteractshTemplate = `id: flow-needs-interactsh

info:
  name: flow needs interactsh
  author: test
  severity: info

flow: |
  http(1);

http:
  - method: GET
    path:
      - "%s/hit?cb={{interactsh-url}}"
    matchers:
      - type: status
        status:
          - 200
`

// A flow template whose request needs an interaction URL is counted as one that
// could not run, unless the user turned interactsh off with -ni: then it is what
// they asked for and the summary must not tell them to check -iserver.
//
//nolint:paralleltest // setup() fills a package-level executerOpts and the stats are process global
func TestFlowCountsInteractshUnavailableUnlessDisabled(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(server.Close)

	// http() runs every request of the protocol, http(1) the one with that id
	for _, call := range []string{"http()", "http(1)"} {
		for _, disabled := range []bool{true, false} {
			setup()
			tmplexecutils.ResetInteractshUnavailable()

			opts := interactsh.DefaultOptions(nil, nil, nil)
			opts.NoInteractsh = true
			client, err := interactsh.New(opts)
			require.NoError(t, err)
			executerOpts.Interactsh = client
			executerOpts.Options.NoInteractsh = disabled

			body := strings.Replace(flowNeedsInteractshTemplate, "http(1);", call+";", 1)
			path := filepath.Join(t.TempDir(), "flow-needs-interactsh.yaml")
			require.NoError(t, os.WriteFile(path, fmt.Appendf(nil, body, server.URL), 0o600))

			template, err := templates.Parse(path, nil, executerOpts)
			require.NoError(t, err)
			require.NoError(t, template.Executer.Compile())

			ctx := scan.NewScanContext(context.Background(), contextargs.NewWithInput(context.Background(), server.URL))
			_, _ = template.Executer.Execute(ctx)

			want := int64(1)
			if disabled {
				want = 0
			}
			require.Equal(t, want, stats.GetValue(templates.InteractshUnavailableStats), "%s NoInteractsh=%v", call, disabled)
			require.Equal(t, disabled, tmplexecutils.InteractshUnavailableCause() == "",
				"the cause is recorded only when interactsh was not turned off, %s NoInteractsh=%v", call, disabled)
		}
	}

	executerOpts.Options.NoInteractsh = false
}
