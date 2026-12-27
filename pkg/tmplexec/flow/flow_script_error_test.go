package flow_test

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/gologger/writer"
	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils"
)

// flowThrowsTemplate is a flow that throws before it runs a request. The request
// is never sent, so the target it names does not have to be reachable.
const flowThrowsTemplate = `id: flow-throws

info:
  name: flow throws
  author: test
  severity: info

flow: |
  %s

http:
  - method: GET
    path:
      - "http://127.0.0.1:1/a"
    matchers:
      - type: status
        status:
          - 200
`

// executeThrowingFlow runs a flow whose body is flowBody and returns what it
// logged and the error it reported. A flow that does not return is a failure:
// the error of a script is rendered by the executor, and a value whose text
// throws would otherwise leave the scan context locked and its worker waiting
// forever.
func executeThrowingFlow(t *testing.T, flowBody string) (string, error) {
	t.Helper()
	setup()

	var logged bytes.Buffer
	gologger.DefaultLogger.SetWriter(&utils.CaptureWriter{Buffer: &logged})
	gologger.DefaultLogger.SetMaxLevel(levels.LevelWarning)
	t.Cleanup(func() {
		// gologger's own defaults: it has no getter to save the previous ones
		gologger.DefaultLogger.SetWriter(writer.NewCLI())
		gologger.DefaultLogger.SetMaxLevel(levels.LevelInfo)
	})

	path := filepath.Join(t.TempDir(), "flow-throws.yaml")
	require.NoError(t, os.WriteFile(path, fmt.Appendf(nil, flowThrowsTemplate, flowBody), 0o600))

	template, err := templates.Parse(path, nil, executerOpts)
	require.NoError(t, err)
	require.NoError(t, template.Executer.Compile())

	input := contextargs.NewWithInput(context.Background(), "http://127.0.0.1:1")
	ctx := scan.NewScanContext(context.Background(), input)

	done := make(chan error, 1)
	go func() {
		_, execErr := template.Executer.Execute(ctx)
		done <- execErr
	}()

	select {
	case execErr := <-done:
		return logged.String(), execErr
	case <-time.After(10 * time.Second):
		t.Fatal("the flow did not return: its error was rendered while the scan context was locked")
		return "", nil
	}
}

// a flow that throws a value with no readable text ends with an error instead of
// hanging its worker: the value is turned into text before anything logs it,
// because logging renders it while holding the scan context's locks
//
//nolint:paralleltest // setup() fills a package-level executerOpts and the logger is process global
func TestFlowReportsAThrownValueWithNoText(t *testing.T) {
	logged, execErr := executeThrowingFlow(t, "throw Object.create(null);")

	require.Error(t, execErr)
	require.Contains(t, logged+execErr.Error(), "failed to execute flow")
}

// the bound a flow hit is named in what the flow reports: the runtime's own
// position text alone does not tell a template author what stopped the run
//
//nolint:paralleltest // setup() fills a package-level executerOpts and the logger is process global
func TestFlowReportsTheCallDepthOfARecursion(t *testing.T) {
	logged, execErr := executeThrowingFlow(t, "function f(){ return f() + 1 } f();")

	require.Error(t, execErr)
	require.Contains(t, logged+execErr.Error(), "javascript call depth exceeded 4096 frames")
}
