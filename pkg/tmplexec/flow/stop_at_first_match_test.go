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

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/stretchr/testify/require"
)

const safmFlowTemplate = `id: safm-flow-repro
info:
  name: safm-flow-repro
  author: test
  severity: info
flow: %s
http:
  - method: GET
    path:
      - "{{BaseURL}}/one"
    id: one
    matchers:
      - type: word
        words:
          - "hello-one"
  - method: GET
    path:
      - "{{BaseURL}}/two"
    id: two
    matchers:
      - type: word
        words:
          - "hello-two"
`

func runSAFMFlowTemplate(t *testing.T, flow string, safm bool) (hitsOne, hitsTwo *atomic.Int32) {
	t.Helper()
	setup()

	hitsOne, hitsTwo = &atomic.Int32{}, &atomic.Int32{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/one":
			hitsOne.Add(1)
			_, _ = fmt.Fprint(w, "hello-one")
		case "/two":
			hitsTwo.Add(1)
			_, _ = fmt.Fprint(w, "hello-two")
		}
	}))
	defer server.Close()

	dir := t.TempDir()
	templatePath := filepath.Join(dir, "safm-flow.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte(fmt.Sprintf(safmFlowTemplate, flow)), 0o644))

	executerOpts.Options.StopAtFirstMatch = safm
	defer func() { executerOpts.Options.StopAtFirstMatch = false }()

	tmpl, err := templates.Parse(templatePath, nil, executerOpts)
	require.NoError(t, err, "could not parse template")
	require.NoError(t, tmpl.Executer.Compile())

	input := contextargs.NewWithInput(context.Background(), server.URL)
	ctx := scan.NewScanContext(context.Background(), input)
	_, err = tmpl.Executer.Execute(ctx)
	require.NoError(t, err, "could not execute template")
	return hitsOne, hitsTwo
}

// TestStopAtFirstMatchFlowSequential: with `flow: http()` the engine executes
// all http requests in sequence; with -spm the second request must not fire
// after the first one matched.
func TestStopAtFirstMatchFlowSequential(t *testing.T) {
	hitsOne, hitsTwo := runSAFMFlowTemplate(t, "http()", true)
	require.Equal(t, int32(1), hitsOne.Load())
	require.Equal(t, int32(0), hitsTwo.Load(), "second request must not fire after the first matched with -spm")
}

// TestStopAtFirstMatchFlowExplicitIDs: with -spm, protocol calls after the
// first match become no-ops for this target, including explicit-id calls.
func TestStopAtFirstMatchFlowExplicitIDs(t *testing.T) {
	hitsOne, hitsTwo := runSAFMFlowTemplate(t, `http("one"); http("two")`, true)
	require.Equal(t, int32(1), hitsOne.Load())
	require.Equal(t, int32(0), hitsTwo.Load(), "explicit-id call after a match must not send traffic with -spm")
}

// TestStopAtFirstMatchFlowDisabled: without -spm the flow executes every
// request as before.
func TestStopAtFirstMatchFlowDisabled(t *testing.T) {
	hitsOne, hitsTwo := runSAFMFlowTemplate(t, "http()", false)
	require.Equal(t, int32(1), hitsOne.Load())
	require.Equal(t, int32(1), hitsTwo.Load())
}
