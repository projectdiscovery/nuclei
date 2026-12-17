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

func parseDuplicateIDTemplate(t *testing.T, content string, offline bool) error {
	t.Helper()
	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	options.OfflineHTTP = offline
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
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))

	_, err = templates.Parse(path, nil, executerOpts)
	return err
}

// Two blocks of a protocol cannot share a request id in any template: the id
// names the values a block hands to the blocks after it, so the second block
// silently replaces the first. The flow engine rejected it already; a
// multiprotocol template used to parse and run with one block's values lost.
//
//nolint:paralleltest // protocolstate is initialized through the global options
func TestDuplicateRequestIDRejectedWithoutFlow(t *testing.T) {
	err := parseDuplicateIDTemplate(t, duplicateIDsTemplate, false)
	require.Error(t, err, "a duplicate request id must be rejected at parse time")
	require.Contains(t, err.Error(), `duplicate http request id "login" at blocks 1 and 2`)
}

const crossProtocolDuplicateIDTemplate = `id: multiproto-cross-proto-duplicate-id

info:
  name: multiproto cross protocol duplicate request id
  author: test
  severity: info

http:
  - id: auth
    method: GET
    path:
      - "{{BaseURL}}/a"

dns:
  - id: auth
    name: "{{FQDN}}"
    type: A
`

// A request id shared by two protocols names the same template context prefix
// for both blocks outside flow, so the later block replaces the earlier one.
//
//nolint:paralleltest // protocolstate is initialized through the global options
func TestDuplicateRequestIDRejectedAcrossProtocolsWithoutFlow(t *testing.T) {
	err := parseDuplicateIDTemplate(t, crossProtocolDuplicateIDTemplate, false)
	require.Error(t, err, "an id shared across protocols must be rejected without flow")
	require.Contains(t, err.Error(), `duplicate request id "auth" at http block 1 and dns block 1`)
}

const numericIDWithoutFlowTemplate = `id: multiproto-numeric-id-without-flow

info:
  name: multiproto numeric request id without flow
  author: test
  severity: info

http:
  - id: "2"
    method: GET
    path:
      - "{{BaseURL}}/a"
  - id: login
    method: GET
    path:
      - "{{BaseURL}}/b"
`

// Without flow the executor does not fall back to request positions, so a
// numeric id that happens to equal another block's position is not ambiguous.
//
//nolint:paralleltest // protocolstate is initialized through the global options
func TestNumericRequestIDAllowedWithoutFlow(t *testing.T) {
	err := parseDuplicateIDTemplate(t, numericIDWithoutFlowTemplate, false)
	require.NoError(t, err, "a numeric request id must not collide with a position without flow")
}

const crossProtocolDuplicateIDFlowTemplate = `id: flow-cross-proto-duplicate-id

info:
  name: flow cross protocol duplicate request id
  author: test
  severity: info

flow: http("auth") && dns("auth")

http:
  - id: auth
    method: GET
    path:
      - "{{BaseURL}}/a"

dns:
  - id: auth
    name: "{{FQDN}}"
    type: A
`

// Flow stores a block's values under the same id-only prefix, so an id shared
// by two protocols replaces one block's values with the other's there too.
//
//nolint:paralleltest // protocolstate is initialized through the global options
func TestDuplicateRequestIDRejectedAcrossProtocolsWithFlow(t *testing.T) {
	err := parseDuplicateIDTemplate(t, crossProtocolDuplicateIDFlowTemplate, false)
	require.Error(t, err, "an id shared across protocols must be rejected in a flow template")
	require.Contains(t, err.Error(), `duplicate request id "auth" at http block 1 and dns block 1`)
}

const offlineDuplicateIDTemplate = `id: offline-dup-request-id

info:
  name: offline dup request id
  author: test
  severity: info

http:
  - id: login
    method: GET
    path:
      - "{{BaseURL}}"
  - id: login
    method: GET
    path:
      - "{{BaseURL}}"
`

// Offline HTTP replaces the original blocks with one request that has no id,
// so the duplicate must be rejected before that conversion.
//
//nolint:paralleltest // protocolstate is initialized through the global options
func TestDuplicateRequestIDRejectedWithOfflineHTTP(t *testing.T) {
	err := parseDuplicateIDTemplate(t, offlineDuplicateIDTemplate, true)
	require.Error(t, err, "a duplicate request id must be rejected in passive mode")
	require.Contains(t, err.Error(), `duplicate http request id "login" at blocks 1 and 2`)
}
