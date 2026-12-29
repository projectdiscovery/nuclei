package multiproto_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
)

// A later block reads an earlier block's values under the earlier block's id.
// The curl command is a reporting field the earlier block only builds for its
// own readers, so a command the later block matches on has to be built there
// too, even though the earlier block matches nothing.
const previousCurlCommandTemplate = `id: curl-command-previous-block
info:
  name: curl-command-previous-block
  author: test
  severity: info
http:
  - id: first
    method: GET
    path:
      - "{{BaseURL}}/first"
    headers:
      X-First: one
    matchers:
      - type: status
        status:
          - 200
  - id: second
    method: GET
    path:
      - "{{BaseURL}}/second"
    matchers:
      - type: word
        part: first_curl-command
        words:
          - "X-First: one"
`

func TestLaterBlockMatchesOnAnEarlierBlocksCurlCommand(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/first":
			// The first block expects 200 and gets 404, so it matches nothing
			// and only its event carries the command.
			w.WriteHeader(http.StatusNotFound)
		default:
			_, _ = fmt.Fprint(w, "second")
		}
	}))
	defer server.Close()

	var mu sync.Mutex
	var results []*output.ResultEvent
	writer := testutils.NewMockOutputWriter(executerOpts.Options.OmitTemplate)
	writer.WriteCallback = func(event *output.ResultEvent) {
		mu.Lock()
		results = append(results, event)
		mu.Unlock()
	}
	previousOutput := executerOpts.Output
	executerOpts.Output = writer
	defer func() { executerOpts.Output = previousOutput }()

	dir := t.TempDir()
	templatePath := filepath.Join(dir, "curl-command-previous.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte(previousCurlCommandTemplate), 0o644))

	tmpl, err := templates.Parse(templatePath, nil, executerOpts)
	require.NoError(t, err, "could not parse template")
	require.Equal(t, 2, len(tmpl.RequestsQueue))
	require.NoError(t, tmpl.Executer.Compile())

	input := contextargs.NewWithInput(context.Background(), server.URL)
	matched, err := tmpl.Executer.Execute(scan.NewScanContext(context.Background(), input))
	require.NoError(t, err, "could not execute template")
	require.True(t, matched, "the second block matches on the first block's curl command")

	mu.Lock()
	defer mu.Unlock()
	require.Len(t, results, 1, "only the second block matches")
	require.Contains(t, results[0].Matched, "/second")
}
