package headless_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/interactsh"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/headless/engine"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
)

type flowRecordingInteractsh struct {
	interactsh.IClient
	mu   sync.Mutex
	urls []string
}

func (r *flowRecordingInteractsh) RequestEvent(urls []string, data *interactsh.RequestData) {
	r.mu.Lock()
	r.urls = append(r.urls, urls...)
	r.mu.Unlock()
	r.IClient.RequestEvent(urls, data)
}

const headlessUnusedOastTemplate = `id: flow-headless-unused-oast
info:
  name: flow headless unused oast
  author: test
  severity: info

variables:
  oast: "{{interactsh-url}}"

flow: headless(1) && http(1)

headless:
  - steps:
      - action: navigate
        args:
          url: "{{BaseURL}}/"
      - action: waitload
    matchers:
      - type: word
        words:
          - "headless-ok"

http:
  - method: GET
    path:
      - "{{BaseURL}}/http"
    headers:
      X-Oast: "{{oast}}"
    matchers:
      - type: status
        status:
          - 200
`

func TestFlowHeadlessUnusedInteractshVariableReachesHTTP(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	options.Headless = true
	options.PageTimeout = 10
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	browser, err := engine.New(options)
	if err != nil {
		t.Skipf("headless browser unavailable: %v", err)
	}
	t.Cleanup(browser.Close)

	var httpHits atomic.Int32
	var seenOast string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/http":
			httpHits.Add(1)
			seenOast = r.Header.Get("X-Oast")
			w.WriteHeader(http.StatusOK)
		default:
			_, _ = fmt.Fprint(w, "<html><body>headless-ok</body></html>")
		}
	}))
	t.Cleanup(server.Close)

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "flow-headless-unused-oast"})
	executerOpts.Parser = templates.NewParser()
	executerOpts.Browser = browser

	serverURL, httpClient := testutils.NewInteractshServer(t)
	client, err := interactsh.New(&interactsh.Options{
		ServerURL:           serverURL,
		HTTPClient:          httpClient,
		CacheSize:           options.InteractionsCacheSize,
		Eviction:            time.Duration(options.InteractionsEviction) * time.Second,
		CooldownPeriod:      time.Duration(options.InteractionsCoolDownPeriod) * time.Second,
		PollDuration:        time.Duration(options.InteractionsPollDuration) * time.Second,
		DisableHttpFallback: true,
	})
	require.NoError(t, err)
	t.Cleanup(func() { client.Close() })
	recorder := &flowRecordingInteractsh{IClient: client}
	executerOpts.Interactsh = recorder

	tmpl, err := templates.ParseTemplateFromReader(strings.NewReader(headlessUnusedOastTemplate), nil, executerOpts)
	require.NoError(t, err)
	require.NoError(t, tmpl.Executer.Compile())

	input := contextargs.NewWithInput(context.Background(), server.URL)
	matched, err := tmpl.Executer.Execute(scan.NewScanContext(context.Background(), input))
	require.NoError(t, err)
	require.True(t, matched)
	require.Equal(t, int32(1), httpHits.Load(), "the headless block must finish so the http block runs")

	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	require.Len(t, recorder.urls, 1)
	require.Equal(t, recorder.urls[0], seenOast)
}
