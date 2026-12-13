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

const safmInternalFlowTemplate = `id: safm-flow-internal
info:
  name: safm-flow-internal
  author: test
  severity: info
flow: http(1) && http(2)
http:
  - method: GET
    path:
      - "{{BaseURL}}/check"
    matchers:
      - type: word
        internal: true
        words:
          - "check-ok"
  - method: GET
    path:
      - "{{BaseURL}}/exploit"
    matchers:
      - type: word
        words:
          - "exploit-ok"
`

// TestStopAtFirstMatchFlowInternalPrecondition: a match of an internal matcher
// is not a result, so with -spm it must not stop the flow before the request
// that gives the result.
func TestStopAtFirstMatchFlowInternalPrecondition(t *testing.T) {
	setup()
	var hitsExploit atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/check":
			_, _ = fmt.Fprint(w, "check-ok")
		case "/exploit":
			hitsExploit.Add(1)
			_, _ = fmt.Fprint(w, "exploit-ok")
		}
	}))
	defer server.Close()

	templatePath := filepath.Join(t.TempDir(), "safm-internal.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte(safmInternalFlowTemplate), 0o644))
	executerOpts.Options.StopAtFirstMatch = true
	defer func() { executerOpts.Options.StopAtFirstMatch = false }()

	tmpl, err := templates.Parse(templatePath, nil, executerOpts)
	require.NoError(t, err)
	require.NoError(t, tmpl.Executer.Compile())

	ctx := scan.NewScanContext(context.Background(), contextargs.NewWithInput(context.Background(), server.URL))
	matched, err := tmpl.Executer.Execute(ctx)
	require.NoError(t, err)
	require.EqualValues(t, 1, hitsExploit.Load(), "the request after the internal precondition must be sent")
	require.True(t, matched, "the exploit match must be reported")
}

// TestStopAtFirstMatchFlowExplicitIDBatch: a single call with several ids must
// stop after the first id matched.
func TestStopAtFirstMatchFlowExplicitIDBatch(t *testing.T) {
	hitsOne, hitsTwo := runSAFMFlowTemplate(t, `http("one", "two")`, true)
	require.Equal(t, int32(1), hitsOne.Load())
	require.Equal(t, int32(0), hitsTwo.Load(), "second id in the same call must not fire after a match with -spm")
}
