package network_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/interactsh"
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

const networkUnusedOastTemplate = `id: flow-network-unused-oast
info:
  name: flow network unused oast
  author: test
  severity: info

variables:
  oast: "{{interactsh-url}}"

flow: tcp(1) && http(1)

tcp:
  - host:
      - "{{Hostname}}"
    inputs:
      - data: "GET /tcp HTTP/1.1\r\nHost: {{Hostname}}\r\nConnection: close\r\n\r\n"
    read-size: 1024
    matchers:
      - type: word
        words:
          - "200 OK"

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

func TestFlowNetworkUnusedInteractshVariableReachesHTTP(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	var httpHits atomic.Int32
	var seenOast string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/http":
			httpHits.Add(1)
			seenOast = r.Header.Get("X-Oast")
		}
		_, _ = fmt.Fprint(w, "ok")
	}))
	t.Cleanup(server.Close)

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "flow-network-unused-oast"})
	executerOpts.Parser = templates.NewParser()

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

	tmpl, err := templates.ParseTemplateFromReader(strings.NewReader(networkUnusedOastTemplate), nil, executerOpts)
	require.NoError(t, err)
	require.NoError(t, tmpl.Executer.Compile())

	input := contextargs.NewWithInput(context.Background(), server.URL)
	matched, err := tmpl.Executer.Execute(scan.NewScanContext(context.Background(), input))
	require.NoError(t, err)
	require.True(t, matched)
	require.Equal(t, int32(1), httpHits.Load(), "the network block must finish so the http block runs")

	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	require.Len(t, recorder.urls, 1)
	require.Equal(t, recorder.urls[0], seenOast)
}

const networkPlainUnusedOastTemplate = `id: plain-network-unused-oast
info:
  name: plain network unused oast
  author: test
  severity: info

variables:
  oast: "{{interactsh-url}}"

tcp:
  - host:
      - "{{Hostname}}"
    inputs:
      - data: "GET /tcp HTTP/1.1\r\nHost: {{Hostname}}\r\nConnection: close\r\n\r\n"
    read-size: 1024
    matchers:
      - type: word
        words:
          - "200 OK"
`

// A plain template with one protocol and no flow keeps every URL a template
// variable allocated, as on dev, since a use may not show in the text.
func TestPlainNetworkUnusedInteractshVariableStillRegistered(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, "ok")
	}))
	t.Cleanup(server.Close)

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "plain-network-unused-oast"})
	executerOpts.Parser = templates.NewParser()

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

	tmpl, err := templates.ParseTemplateFromReader(strings.NewReader(networkPlainUnusedOastTemplate), nil, executerOpts)
	require.NoError(t, err)
	require.NoError(t, tmpl.Executer.Compile())

	input := contextargs.NewWithInput(context.Background(), server.URL)
	_, err = tmpl.Executer.Execute(scan.NewScanContext(context.Background(), input))
	require.NoError(t, err)

	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	require.Len(t, recorder.urls, 1, "a plain template registers the allocated URL as on dev")
}

const networkFilePayloadCallbackTemplate = `id: flow-network-file-payload-oast
info:
  name: flow network file payload oast
  author: test
  severity: info

variables:
  oast: "{{interactsh-url}}"

flow: tcp(1)

tcp:
  - host:
      - "{{Hostname}}"
    payloads:
      p: payloads.txt
    inputs:
      - data: "GET /{{p}} HTTP/1.1\r\nHost: {{Hostname}}\r\nConnection: close\r\n\r\n"
    read-size: 1024
    matchers:
      - type: word
        part: interactsh_protocol
        words:
          - "dns"
`

func TestFlowNetworkFilePayloadCallbackVariableKeepsInteractshURL(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	options.AllowLocalFileAccess = true
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "payloads.txt"), []byte("{{oast}}\n"), 0o600))

	var mu sync.Mutex
	var seenOast string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenOast = strings.TrimPrefix(r.URL.Path, "/")
		mu.Unlock()
		_, _ = fmt.Fprint(w, "ok")
	}))
	t.Cleanup(server.Close)

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "flow-network-file-payload-oast"})
	executerOpts.TemplatePath = filepath.Join(dir, "template.yaml")
	executerOpts.Parser = templates.NewParser()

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

	tmpl, err := templates.ParseTemplateFromReader(strings.NewReader(networkFilePayloadCallbackTemplate), nil, executerOpts)
	require.NoError(t, err)
	require.NoError(t, tmpl.Executer.Compile())

	input := contextargs.NewWithInput(context.Background(), server.URL)
	_, err = tmpl.Executer.Execute(scan.NewScanContext(context.Background(), input))
	require.NoError(t, err)

	mu.Lock()
	gotOast := seenOast
	mu.Unlock()
	require.NotEmpty(t, gotOast)
	require.NotContains(t, gotOast, "{{oast}}")

	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	require.Len(t, recorder.urls, 1, "a file payload referencing oast must keep its Interactsh registration")
	require.Equal(t, gotOast, recorder.urls[0])
}

const networkFilePayloadUnusedOastTemplate = `id: flow-network-file-payload-unused-oast
info:
  name: flow network file payload unused oast
  author: test
  severity: info

variables:
  oast: "{{interactsh-url}}"

flow: tcp(1) && http(1)

tcp:
  - host:
      - "{{Hostname}}"
    payloads:
      p: payloads.txt
    inputs:
      - data: "GET /{{p}} HTTP/1.1\r\nHost: {{Hostname}}\r\nConnection: close\r\n\r\n"
    read-size: 1024
    matchers:
      - type: word
        words:
          - "200 OK"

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

func TestFlowNetworkFilePayloadWithoutCallbackReachesHTTP(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	options.AllowLocalFileAccess = true
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "payloads.txt"), []byte("probe\n"), 0o600))

	var httpHits atomic.Int32
	var mu sync.Mutex
	var seenOast string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/http" {
			httpHits.Add(1)
			mu.Lock()
			seenOast = r.Header.Get("X-Oast")
			mu.Unlock()
		}
		_, _ = fmt.Fprint(w, "ok")
	}))
	t.Cleanup(server.Close)

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "flow-network-file-payload-unused-oast"})
	executerOpts.TemplatePath = filepath.Join(dir, "template.yaml")
	executerOpts.Parser = templates.NewParser()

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

	tmpl, err := templates.ParseTemplateFromReader(strings.NewReader(networkFilePayloadUnusedOastTemplate), nil, executerOpts)
	require.NoError(t, err)
	require.NoError(t, tmpl.Executer.Compile())

	input := contextargs.NewWithInput(context.Background(), server.URL)
	matched, err := tmpl.Executer.Execute(scan.NewScanContext(context.Background(), input))
	require.NoError(t, err)
	require.True(t, matched)
	require.Equal(t, int32(1), httpHits.Load(), "a file payload without oast must let the tcp block finish so http runs")

	mu.Lock()
	gotOast := seenOast
	mu.Unlock()

	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	require.Len(t, recorder.urls, 1)
	require.Equal(t, gotOast, recorder.urls[0])
}
