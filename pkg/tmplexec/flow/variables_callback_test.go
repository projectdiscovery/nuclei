package flow_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/interactsh"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
)

const flowCallbackVariableTemplate = `id: flow-callback-variable
info:
  name: flow-callback-variable
  author: test
  severity: info

variables:
  callback: "{{interactsh-url}}"

flow: |
  http(1);
  http(2);

http:
  - method: GET
    path:
      - "{{BaseURL}}/first"
    headers:
      X-Callback: "{{callback}}"
    matchers:
      - type: status
        status:
          - 200
  - method: GET
    path:
      - "{{BaseURL}}/second"
    headers:
      X-Callback: "{{callback}}"
    matchers:
      - type: status
        status:
          - 200
`

// A callback variable is resolved for every flow block, so each request
// registers and uses its own Interactsh URL even after an earlier block
// resolved the variable into the template context.
//
//nolint:paralleltest // setup() fills a package-level executerOpts
func TestFlowCallbackVariableAllocatesPerBlock(t *testing.T) {
	setup()

	var (
		mu        sync.Mutex
		callbacks = make(map[string]string)
	)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		callbacks[r.URL.Path] = r.Header.Get("X-Callback")
		mu.Unlock()
		_, _ = fmt.Fprint(w, "ok")
	}))
	t.Cleanup(server.Close)

	serverURL, httpClient := testutils.NewInteractshServer(t)
	client, err := interactsh.New(&interactsh.Options{
		ServerURL:           serverURL,
		HTTPClient:          httpClient,
		CacheSize:           executerOpts.Options.InteractionsCacheSize,
		Eviction:            time.Duration(executerOpts.Options.InteractionsEviction) * time.Second,
		CooldownPeriod:      time.Duration(executerOpts.Options.InteractionsCoolDownPeriod) * time.Second,
		PollDuration:        time.Duration(executerOpts.Options.InteractionsPollDuration) * time.Second,
		DisableHttpFallback: true,
	})
	require.NoError(t, err)
	t.Cleanup(func() { client.Close() })
	executerOpts.Interactsh = client

	path := filepath.Join(t.TempDir(), "flow-callback-variable.yaml")
	require.NoError(t, os.WriteFile(path, []byte(flowCallbackVariableTemplate), 0o600))

	tmpl, err := templates.Parse(path, nil, executerOpts)
	require.NoError(t, err)
	require.NoError(t, tmpl.Executer.Compile())

	input := contextargs.NewWithInput(context.Background(), server.URL)
	_, err = tmpl.Executer.Execute(scan.NewScanContext(context.Background(), input))
	require.NoError(t, err)

	mu.Lock()
	defer mu.Unlock()
	firstCallback := callbacks["/first"]
	secondCallback := callbacks["/second"]
	require.NotEmpty(t, firstCallback)
	require.NotEmpty(t, secondCallback)
	require.Contains(t, firstCallback, "oast.test")
	require.Contains(t, secondCallback, "oast.test")
	require.NotContains(t, firstCallback, "{{")
	require.NotContains(t, secondCallback, "{{")
	require.NotEqual(t, firstCallback, secondCallback, "each flow block must register its own callback URL")
}
