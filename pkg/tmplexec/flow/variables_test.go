package flow_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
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

const flowTargetVarsTemplate = `id: flow-target-vars
info:
  name: flow-target-vars
  author: test
  severity: info

variables:
  first_url: "{{BaseURL}}/first"
  second_url: "{{BaseURL}}/second"
  expected_host: "{{Host}}"

flow: |
  http(1);
  http(2);

http:
  - method: GET
    path:
      - "{{first_url}}"
    extractors:
      - type: regex
        name: echoed
        part: body
        internal: true
        regex:
          - "literal=.+"
  - method: GET
    skip-variables-check: true
    path:
      - "{{second_url}}"
    headers:
      X-Echoed: "{{echoed}}"
    matchers:
      - type: dsl
        dsl:
          - 'contains(body, expected_host)'
`

//nolint:paralleltest // setup() fills a package-level executerOpts
func TestFlowEvaluatesTargetVariablesAndPreservesRuntimeBoundary(t *testing.T) {
	setup()

	var (
		mu       sync.Mutex
		paths    []string
		echoedIn string
	)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		if r.URL.Path == "/second" {
			echoedIn = r.Header.Get("X-Echoed")
		}
		mu.Unlock()

		switch r.URL.Path {
		case "/first":
			_, _ = fmt.Fprint(w, "literal={{BaseURL}}")
		case "/second":
			_, _ = fmt.Fprint(w, "host="+r.Host)
		}
	}))
	t.Cleanup(server.Close)

	templatePath := filepath.Join(t.TempDir(), "flow-vars.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte(flowTargetVarsTemplate), 0o600))

	tmpl, err := templates.Parse(templatePath, nil, executerOpts)
	require.NoError(t, err)
	require.NoError(t, tmpl.Executer.Compile())

	input := contextargs.NewWithInput(context.Background(), server.URL)
	matched, err := tmpl.Executer.Execute(scan.NewScanContext(context.Background(), input))
	require.NoError(t, err)
	require.True(t, matched, "expected evaluated template variables to resolve in request and DSL matcher")

	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, []string{"/first", "/second"}, paths)
	require.Equal(t, "literal={{BaseURL}}", echoedIn, "extracted runtime marker must stay literal")
}

//nolint:paralleltest // setup() fills a package-level executerOpts
func TestFlowFileLoadedVariableStaysDataAcrossSteps(t *testing.T) {
	setup()

	var (
		mu    sync.Mutex
		paths []string
	)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		_, _ = fmt.Fprint(w, "ok")
	}))
	t.Cleanup(server.Close)

	dir := t.TempDir()
	wordlistPath := filepath.Join(dir, "words.txt")
	require.NoError(t, os.WriteFile(wordlistPath, []byte("alpha\nbeta\n"), 0o600))

	tmplText := fmt.Sprintf(`id: flow-file-loaded-var
info:
  name: flow-file-loaded-var
  author: test
  severity: info

variables:
  words: %q

flow: |
  for (let w of iterate(template.words)) {
    set("item", w);
    http();
    if (!Array.isArray(template.words) || template.words.length !== 2 || template.words[0] !== "alpha" || template.words[1] !== "beta") {
      throw new Error("template.words changed after http(): " + JSON.stringify(template.words));
    }
  }

http:
  - method: GET
    path:
      - "{{BaseURL}}/{{item}}"
    matchers:
      - type: status
        status:
          - 200
`, wordlistPath)

	templatePath := filepath.Join(dir, "flow-file-var.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte(tmplText), 0o600))

	executerOpts.Options.AllowLocalFileAccess = true
	t.Cleanup(func() { executerOpts.Options.AllowLocalFileAccess = false })

	tmpl, err := templates.Parse(templatePath, nil, executerOpts)
	require.NoError(t, err)
	require.NoError(t, tmpl.Executer.Compile())

	input := contextargs.NewWithInput(context.Background(), server.URL)
	matched, err := tmpl.Executer.Execute(scan.NewScanContext(context.Background(), input))
	require.NoError(t, err)
	require.True(t, matched)

	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, []string{"/alpha", "/beta"}, paths, "file-loaded variable lines must stay data across protocol steps")
}

const flowFuzzTemplateVarsTemplate = `id: flow-fuzz-template-vars
info:
  name: flow-fuzz-template-vars
  author: test
  severity: info

variables:
  oast: "{{interactsh-url}}"
  expected_host: "{{Host}}"
  fname: "{{rand_text_alpha(8)}}"

flow: |
  http(1) && http(2);

http:
  - method: GET
    path:
      - "{{BaseURL}}/seed"
    headers:
      X-Name: "{{fname}}"
    extractors:
      - type: regex
        name: token
        part: body
        internal: true
        regex:
          - "token=([a-z0-9]+)"
        group: 1
    matchers:
      - type: status
        status:
          - 200
  - method: GET
    fuzzing:
      - part: query
        type: replace
        mode: single
        fuzz:
          - "{{oast}}|{{expected_host}}|{{fname}}|{{token}}"
    matchers:
      - type: word
        words:
          - "fuzzed-ok"
`

//nolint:paralleltest // setup() fills a package-level executerOpts
func TestFlowHTTPFuzzingEvaluatesTemplateVariables(t *testing.T) {
	setup()

	var (
		mu         sync.Mutex
		seedName   string
		fuzzedVals []string
	)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		if r.URL.Path == "/seed" {
			seedName = r.Header.Get("X-Name")
		} else {
			fuzzedVals = append(fuzzedVals, r.URL.Query().Get("q"))
		}
		mu.Unlock()

		if r.URL.Path == "/seed" {
			_, _ = fmt.Fprint(w, "token=abc123")
			return
		}
		_, _ = fmt.Fprint(w, "fuzzed-ok")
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

	prevInteractsh := executerOpts.Interactsh
	executerOpts.Interactsh = client
	t.Cleanup(func() { executerOpts.Interactsh = prevInteractsh })

	templatePath := filepath.Join(t.TempDir(), "flow-fuzz-vars.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte(flowFuzzTemplateVarsTemplate), 0o600))

	tmpl, err := templates.Parse(templatePath, nil, executerOpts)
	require.NoError(t, err)
	require.NoError(t, tmpl.Executer.Compile())

	input := contextargs.NewWithInput(context.Background(), server.URL+"/?q=init")
	matched, err := tmpl.Executer.Execute(scan.NewScanContext(context.Background(), input))
	require.NoError(t, err)
	require.True(t, matched)

	mu.Lock()
	defer mu.Unlock()
	require.Len(t, seedName, 8)
	require.Len(t, fuzzedVals, 1)
	parts := strings.Split(fuzzedVals[0], "|")
	require.Len(t, parts, 4)
	require.Contains(t, parts[0], "oast.test")
	require.NotContains(t, parts[0], "{{")
	require.Equal(t, "127.0.0.1", parts[1])
	require.Equal(t, seedName, parts[2], "random variable must stay equal between http(1) and fuzzing http(2)")
	require.Equal(t, "abc123", parts[3], "extracted runtime token must reach fuzzing rule")
}

const flowUnsafeRawMatcherTemplate = `id: flow-unsafe-raw-matcher
info:
  name: flow-unsafe-raw-matcher
  author: test
  severity: info

variables:
  expected_host: "{{Host}}"

flow: |
  http(1);

http:
  - raw:
      - |+
        GET /check HTTP/1.1
        Host: {{Hostname}}
        Connection: close

    unsafe: true
    matchers:
      - type: dsl
        dsl:
          - 'contains(body, expected_host) && !contains(expected_host, "{{")'
`

//nolint:paralleltest // setup() fills a package-level executerOpts
func TestFlowUnsafeRawRequestMatcherSeesEvaluatedTemplateVariable(t *testing.T) {
	setup()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, "host="+r.Host)
	}))
	t.Cleanup(server.Close)

	templatePath := filepath.Join(t.TempDir(), "flow-unsafe-raw.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte(flowUnsafeRawMatcherTemplate), 0o600))

	tmpl, err := templates.Parse(templatePath, nil, executerOpts)
	require.NoError(t, err)
	require.NoError(t, tmpl.Executer.Compile())

	input := contextargs.NewWithInput(context.Background(), server.URL)
	matched, err := tmpl.Executer.Execute(scan.NewScanContext(context.Background(), input))
	require.NoError(t, err)
	require.True(t, matched, "unsafe raw request matcher must see evaluated template variable instead of stale context")
}
