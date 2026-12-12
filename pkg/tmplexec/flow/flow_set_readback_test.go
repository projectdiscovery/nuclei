package flow_test

//nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
)

// flowSetThenReadTemplate sets a value and reads it back from the template
// object in the same flow, before any request runs.
const flowSetThenReadTemplate = `id: flow-set-then-read

info:
  name: flow set then read
  author: test
  severity: info

flow: |
  set("marker", "present");
  if (template["marker"] === "present") {
    http(1);
  }

http:
  - method: GET
    path:
      - "{{BaseURL}}/hit"
    matchers:
      - type: status
        status:
          - 200
`

// A flow reads back a value it just set: the template object mirrors the
// template context, so setting a value has to be visible in it at once, not
// only from the next request on. On dev the object was refreshed after protocol
// calls only, so the condition never held and the request never ran.
//
//nolint:paralleltest // setup() fills a package-level executerOpts
func TestFlowReadsBackValueItJustSet(t *testing.T) {
	setup()

	var hits atomic.Int32

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
	}))
	t.Cleanup(server.Close)

	path := filepath.Join(t.TempDir(), "flow-set-then-read.yaml")
	require.NoError(t, os.WriteFile(path, fmt.Appendf(nil, flowSetThenReadTemplate), 0o600))

	template, err := templates.Parse(path, nil, executerOpts)
	require.NoError(t, err)
	require.NoError(t, template.Executer.Compile())

	input := contextargs.NewWithInput(context.Background(), server.URL)
	ctx := scan.NewScanContext(context.Background(), input)
	matched, err := template.Executer.Execute(ctx)

	require.NoError(t, err)
	require.True(t, matched, "the request the condition guards must run and match")
	require.Equal(t, int32(1), hits.Load(), "the request ran")
}
