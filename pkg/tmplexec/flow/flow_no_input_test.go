package flow_test

//nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/input"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	templateTypes "github.com/projectdiscovery/nuclei/v3/pkg/templates/types"
)

// flowBlockWithoutInputTemplate has a single file block, which has nothing to
// send for a URL target.
const flowBlockWithoutInputTemplate = `id: flow-block-without-input

info:
  name: flow block without input
  author: test
  severity: info

flow: |
  file(1);

file:
  - extensions:
      - all
    matchers:
      - type: word
        words:
          - "root:"
`

// A flow block with no input for this target is reported on the scan, as it was
// when the block ended the flow, and the runner is what skips it now. Without
// the record a matcher-status run of such a template carries no error at all.
//
//nolint:paralleltest // setup() fills a package-level executerOpts
func TestFlowRecordsBlockWithoutInput(t *testing.T) {
	setup()
	// the shared options carry no input helper, and without one no block has its
	// input transformed at all
	executerOpts.InputHelper = input.NewHelper()
	t.Cleanup(func() { executerOpts.InputHelper = nil })

	// the premise of this test, asserted rather than assumed: the file protocol
	// has no input to send for a URL target
	const target = "https://example.com:8443/path"
	require.Empty(t, input.NewHelper().Transform(target, templateTypes.FileProtocol))

	path := filepath.Join(t.TempDir(), "flow-block-without-input.yaml")
	require.NoError(t, os.WriteFile(path, []byte(flowBlockWithoutInputTemplate), 0o600))

	template, err := templates.Parse(path, nil, executerOpts)
	require.NoError(t, err)
	require.NoError(t, template.Executer.Compile())

	ctx := scan.NewScanContext(context.Background(), contextargs.NewWithInput(context.Background(), target))
	matched, err := template.Executer.Execute(ctx)

	require.NoError(t, err, "a block with no input is not a request failure")
	require.False(t, matched)
	require.ErrorContains(t, ctx.GenerateErrorMessage(), "failed to transform input for protocol file",
		"the scan reports the block the flow could not run")
}
