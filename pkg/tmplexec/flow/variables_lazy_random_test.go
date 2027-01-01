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

const lazyFlowRandomVariableTemplate = `id: lazy-flow-random-variable
info:
  name: lazy-flow-random-variable
  author: test
  severity: info

variables:
  fname: "{{rand_text_alpha(8)}}"
  callback: "{{interactsh-url}}"

flow: |
  http(1);

http:
  - raw:
      - |
        GET /raw-one HTTP/1.1
        Host: {{Hostname}}
        X-Name: {{fname}}

      - |
        GET /raw-two HTTP/1.1
        Host: {{Hostname}}
        X-Name: {{fname}}
    matchers:
      - type: status
        status:
          - 200
`

//nolint:paralleltest // setup() fills a package-level executerOpts
func TestLazyFlowRandomVariableStaysEqual(t *testing.T) {
	setup()

	var (
		mu    sync.Mutex
		names = make(map[string]string)
	)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		names[r.URL.Path] = r.Header.Get("X-Name")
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

	path := filepath.Join(t.TempDir(), "lazy-flow-random-variable.yaml")
	require.NoError(t, os.WriteFile(path, []byte(lazyFlowRandomVariableTemplate), 0o600))

	tmpl, err := templates.Parse(path, nil, executerOpts)
	require.NoError(t, err)
	require.NoError(t, tmpl.Executer.Compile())

	input := contextargs.NewWithInput(context.Background(), server.URL)
	_, err = tmpl.Executer.Execute(scan.NewScanContext(context.Background(), input))
	require.NoError(t, err)

	mu.Lock()
	defer mu.Unlock()
	require.Len(t, names, 2)
	require.Len(t, names["/raw-one"], 8)
	require.NotContains(t, names["/raw-one"], "{{")
	require.Equal(t, names["/raw-one"], names["/raw-two"], "both raw requests of the block must use the same name")
}
