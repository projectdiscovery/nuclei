package tmplexec_test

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
	"time"

	"github.com/projectdiscovery/ratelimit"
	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/disk"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/progress"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
)

// extractOnlyTemplate extracts a token internally and matches nothing, so the
// scan writes no result. Run without a flow it goes through the generic engine.
const extractOnlyTemplate = `id: extract-only

info:
  name: extract only
  author: test
  severity: info

http:
  - method: GET
    path:
      - "{{BaseURL}}/token"
    extractors:
      - type: regex
        name: token
        internal: true
        part: body
        regex:
          - "token=([a-z]+)"
`

// flowExtractOnlyTemplate is the same request driven by a flow.
const flowExtractOnlyTemplate = `id: flow-extract-only

info:
  name: flow extract only
  author: test
  severity: info

flow: http(1)

http:
  - method: GET
    path:
      - "{{BaseURL}}/token"
    extractors:
      - type: regex
        name: token
        internal: true
        part: body
        regex:
          - "token=([a-z]+)"
`

// flowMatchingTemplate is a flow template that matches the response and writes output.
const flowMatchingTemplate = `id: flow-matching

info:
  name: flow matching
  author: test
  severity: info

flow: http(1)

http:
  - method: GET
    path:
      - "{{BaseURL}}/token"
    matchers:
      - type: word
        words:
          - "token=abc"
`

// A flow that only extracts an internal value writes no result, exactly like
// the same request run without a flow. Execute reports whether the template
// produced a result, and the CLI and the SDK read it that way, so a flow
// template that extracted but did not match must report false. On dev the flow
// branch of Execute hands its "any operator result" flag to the executer's
// result flag, so an internal extraction alone reports a match with no output.
//
//nolint:paralleltest // protocolstate is initialized per subtest through the global options
func TestFlowWithoutOutputReportsNoMatch(t *testing.T) {
	tests := []struct {
		name        string
		template    string
		wantMatched bool
	}{
		{name: "generic engine", template: extractOnlyTemplate, wantMatched: false},
		{name: "flow engine", template: flowExtractOnlyTemplate, wantMatched: false},
		{name: "flow engine matching", template: flowMatchingTemplate, wantMatched: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = fmt.Fprint(w, "token=abc")
			}))
			t.Cleanup(server.Close)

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
			t.Cleanup(executerOpts.RateLimiter.Stop)

			var writes atomic.Int32

			mock, ok := executerOpts.Output.(*testutils.MockOutputWriter)
			require.True(t, ok)

			mock.WriteCallback = func(*output.ResultEvent) { writes.Add(1) }

			path := filepath.Join(t.TempDir(), "template.yaml")
			require.NoError(t, os.WriteFile(path, []byte(test.template), 0o600))

			template, err := templates.Parse(path, nil, executerOpts)
			require.NoError(t, err)
			require.NoError(t, template.Executer.Compile())

			input := contextargs.NewWithInput(context.Background(), server.URL)
			matched, err := template.Executer.Execute(scan.NewScanContext(context.Background(), input))
			require.NoError(t, err)

			if test.wantMatched {
				require.Equal(t, int32(1), writes.Load(), "a matching flow must write a result")
				require.True(t, matched, "a matching flow that wrote a result must report a match")
			} else {
				require.Zero(t, writes.Load(), "an internal extraction is not a result")
				require.False(t, matched, "a template that wrote no result must not report a match")
			}
		})
	}
}
