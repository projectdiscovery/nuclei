package tmplexec_test

//nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/disk"
	"github.com/projectdiscovery/nuclei/v3/pkg/progress"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/projectdiscovery/ratelimit"

	"context"
	"time"
)

// duplicateIDsTemplate has two http blocks of one protocol sharing a request id,
// and no flow.
const duplicateIDsTemplate = `id: multiproto-dup-request-id

info:
  name: multiproto dup request id
  author: test
  severity: info

http:
  - id: login
    method: GET
    path:
      - "{{BaseURL}}/a"
  - id: login
    method: GET
    path:
      - "{{BaseURL}}/b"
`

// Two blocks of a protocol cannot share a request id in any template: the id
// names the values a block hands to the blocks after it, so the second block
// silently loses to the first. The flow engine rejected it already; a
// multiprotocol template used to parse and run with one block's values lost.
//
//nolint:paralleltest // protocolstate is initialized through the global options
func TestDuplicateRequestIDRejectedWithoutFlow(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	progressImpl, err := progress.NewStatsTicker(0, false, false, false, 0)
	require.NoError(t, err)

	executerOpts := &protocols.ExecutorOptions{
		Output:      testutils.NewMockOutputWriter(options.OmitTemplate),
		Options:     options,
		Progress:    progressImpl,
		Catalog:     disk.NewCatalog(config.DefaultConfig.TemplatesDirectory),
		RateLimiter: ratelimit.New(context.Background(), uint(options.RateLimit), time.Second),
		Parser:      templates.NewParser(),
	}

	path := filepath.Join(t.TempDir(), "template.yaml")
	require.NoError(t, os.WriteFile(path, []byte(duplicateIDsTemplate), 0o600))

	_, err = templates.Parse(path, nil, executerOpts)
	require.Error(t, err, "a duplicate request id must be rejected at parse time")
	require.Contains(t, err.Error(), `duplicate http request id "login" at blocks 1 and 2`)
}
