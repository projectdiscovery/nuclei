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

// flowAllRequestsErrorTemplate runs both of its requests with a single http()
// call. The first one fails at the connection, the second goes to a live
// server formatted into it.
const flowAllRequestsErrorTemplate = `id: flow-all-requests-error

info:
  name: flow all requests after an error
  author: test
  severity: info

flow: http()

http:
  - method: GET
    path:
      - "http://127.0.0.1:1/a"
    matchers:
      - type: status
        status:
          - 200
  - method: GET
    path:
      - "%s/b"
    matchers:
      - type: status
        status:
          - 200
`

// A failed request in an http() group is logged and the group still sends its
// remaining requests, as the id form http("1", "2") and the multiprotocol and
// generic engines do: the next request may go elsewhere and emit its events
// (#5995). On dev the no-id path of the flow request executor returns on the
// first error, so the requests after it are never sent.
//
//nolint:paralleltest // setup() fills a package-level executerOpts
func TestFlowSendsRequestsAfterRequestError(t *testing.T) {
	setup()

	var hits atomic.Int32

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = fmt.Fprint(w, "ok")
	}))
	t.Cleanup(server.Close)

	path := filepath.Join(t.TempDir(), "flow-all-requests-error.yaml")
	require.NoError(t, os.WriteFile(path, fmt.Appendf(nil, flowAllRequestsErrorTemplate, server.URL), 0o600))

	template, err := templates.Parse(path, nil, executerOpts)
	require.NoError(t, err)
	require.NoError(t, template.Executer.Compile())

	input := contextargs.NewWithInput(context.Background(), server.URL)
	matched, err := template.Executer.Execute(scan.NewScanContext(context.Background(), input))
	require.Error(t, err, "the failed first request must be retained in the flow error")
	require.ErrorContains(t, err, "http:http_1")
	require.True(t, matched, "the second request matched and must report matched=true")
	require.Equal(t, int32(1), hits.Load(), "the request after the failed one must be sent")
}

const flowCancelTemplate = `id: flow-cancel-stops-group

info:
  name: flow cancel stops group
  author: test
  severity: info

flow: http()

http:
  - method: GET
    path:
      - "%s/a"
    matchers:
      - type: status
        status:
          - 200
  - method: GET
    path:
      - "%s/b"
    matchers:
      - type: status
        status:
          - 200
`

//nolint:paralleltest // setup() fills a package-level executerOpts
func TestFlowStopsRemainingRequestsOnContextCancel(t *testing.T) {
	setup()

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	var firstHits, secondHits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/a":
			firstHits.Add(1)
			cancel()
			w.WriteHeader(http.StatusInternalServerError)
		case "/b":
			secondHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}
	}))
	t.Cleanup(server.Close)

	path := filepath.Join(t.TempDir(), "flow-cancel-stops-group.yaml")
	require.NoError(t, os.WriteFile(path, fmt.Appendf(nil, flowCancelTemplate, server.URL, server.URL), 0o600))

	template, err := templates.Parse(path, nil, executerOpts)
	require.NoError(t, err)
	require.NoError(t, template.Executer.Compile())

	input := contextargs.NewWithInput(ctx, server.URL)
	_, _ = template.Executer.Execute(scan.NewScanContext(ctx, input))

	require.Equal(t, int32(1), firstHits.Load(), "first request should have run")
	require.Zero(t, secondHits.Load(), "remaining requests must not run after context cancellation")
}
