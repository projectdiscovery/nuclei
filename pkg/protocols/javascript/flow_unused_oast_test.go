package javascript_test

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
	"github.com/projectdiscovery/nuclei/v3/pkg/templates/signer"
)

type flowRecordingInteractsh struct {
	interactsh.IClient
	mu        sync.Mutex
	urls      []string
	responses []string
}

func (r *flowRecordingInteractsh) RequestEvent(urls []string, data *interactsh.RequestData) {
	r.mu.Lock()
	r.urls = append(r.urls, urls...)
	if data != nil && data.Event != nil {
		if resp, ok := data.Event.InternalEvent["response"].(string); ok {
			r.responses = append(r.responses, resp)
		}
	}
	r.mu.Unlock()
	r.IClient.RequestEvent(urls, data)
}

const javascriptUnusedOastTemplate = `id: flow-javascript-unused-oast
info:
  name: flow javascript unused oast
  author: test
  severity: info

variables:
  oast: "{{interactsh-url}}"

flow: javascript(1) && http(1)

javascript:
  - code: |
      function run() {
        return { success: true, response: "javascript-block" };
      }
      run();
    matchers:
      - type: dsl
        dsl:
          - "success == true"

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

func TestFlowJavascriptUnusedInteractshVariableReachesHTTP(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	var httpHits atomic.Int32
	var seenOast string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/http" {
			httpHits.Add(1)
			seenOast = r.Header.Get("X-Oast")
		}
		_, _ = fmt.Fprint(w, "ok")
	}))
	t.Cleanup(server.Close)

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "flow-javascript-unused-oast"})
	executerOpts.Parser = templates.NewParser()

	sourceSigner, err := signer.NewTemplateSignerFromFiles("../../templates/signer/testdata/ci.crt", "../../templates/signer/testdata/ci-private-key.pem")
	require.NoError(t, err)
	originalVerifiers := signer.DefaultTemplateVerifiers
	signer.DefaultTemplateVerifiers = append([]*signer.TemplateSigner{sourceSigner}, originalVerifiers...)
	t.Cleanup(func() { signer.DefaultTemplateVerifiers = originalVerifiers })

	signature, err := sourceSigner.Sign([]byte(javascriptUnusedOastTemplate), &templates.Template{})
	require.NoError(t, err)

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

	signed := javascriptUnusedOastTemplate + "\n" + signature
	tmpl, err := templates.ParseTemplateFromReader(strings.NewReader(signed), nil, executerOpts)
	require.NoError(t, err)
	require.NoError(t, tmpl.Executer.Compile())

	input := contextargs.NewWithInput(context.Background(), server.URL)
	matched, err := tmpl.Executer.Execute(scan.NewScanContext(context.Background(), input))
	require.NoError(t, err)
	require.Equal(t, int32(1), httpHits.Load(), "the javascript block must finish so the http block runs")
	require.True(t, matched)

	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	require.Len(t, recorder.urls, 1)
	require.Equal(t, recorder.urls[0], seenOast)
}

const javascriptEscapedTemplateIdentifierTemplate = `id: flow-javascript-escaped-identifier
info:
  name: flow javascript escaped identifier
  author: test
  severity: info

variables:
  oast: "{{interactsh-url}}"

flow: javascript(1)

javascript:
  - code: |
      function run() {
        return { success: \u0074emplate.oast !== "", response: "javascript-block" };
      }
      run();
    matchers:
      - type: dsl
        dsl:
          - "success == true"
`

func TestFlowJavascriptEscapedTemplateIdentifierKeepsInteractshURL(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, "ok")
	}))
	t.Cleanup(server.Close)

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "flow-javascript-escaped-identifier"})
	executerOpts.Parser = templates.NewParser()

	sourceSigner, err := signer.NewTemplateSignerFromFiles("../../templates/signer/testdata/ci.crt", "../../templates/signer/testdata/ci-private-key.pem")
	require.NoError(t, err)
	originalVerifiers := signer.DefaultTemplateVerifiers
	signer.DefaultTemplateVerifiers = append([]*signer.TemplateSigner{sourceSigner}, originalVerifiers...)
	t.Cleanup(func() { signer.DefaultTemplateVerifiers = originalVerifiers })

	signature, err := sourceSigner.Sign([]byte(javascriptEscapedTemplateIdentifierTemplate), &templates.Template{})
	require.NoError(t, err)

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

	signed := javascriptEscapedTemplateIdentifierTemplate + "\n" + signature
	tmpl, err := templates.ParseTemplateFromReader(strings.NewReader(signed), nil, executerOpts)
	require.NoError(t, err)
	require.NoError(t, tmpl.Executer.Compile())

	input := contextargs.NewWithInput(context.Background(), server.URL)
	_, err = tmpl.Executer.Execute(scan.NewScanContext(context.Background(), input))
	require.NoError(t, err)

	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	require.Len(t, recorder.urls, 1, "the javascript block keeps the URL of the escaped oast variable it reads")
}

const javascriptCallbackArgTemplate = `id: flow-javascript-callback-arg
info:
  name: flow javascript callback arg
  author: test
  severity: info

variables:
  oast: "{{interactsh-url}}"

flow: javascript(1)

javascript:
  - args:
      cb: "{{oast}}"
    code: |
      function run(cb) {
        return { success: cb !== "", response: "javascript-block" };
      }
      run(cb);
    matchers:
      - type: dsl
        dsl:
          - "success == true"
`

func TestFlowJavascriptCallbackArgKeepsInteractshURL(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, "ok")
	}))
	t.Cleanup(server.Close)

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "flow-javascript-callback-arg"})
	executerOpts.Parser = templates.NewParser()

	sourceSigner, err := signer.NewTemplateSignerFromFiles("../../templates/signer/testdata/ci.crt", "../../templates/signer/testdata/ci-private-key.pem")
	require.NoError(t, err)
	originalVerifiers := signer.DefaultTemplateVerifiers
	signer.DefaultTemplateVerifiers = append([]*signer.TemplateSigner{sourceSigner}, originalVerifiers...)
	t.Cleanup(func() { signer.DefaultTemplateVerifiers = originalVerifiers })

	signature, err := sourceSigner.Sign([]byte(javascriptCallbackArgTemplate), &templates.Template{})
	require.NoError(t, err)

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

	signed := javascriptCallbackArgTemplate + "\n" + signature
	tmpl, err := templates.ParseTemplateFromReader(strings.NewReader(signed), nil, executerOpts)
	require.NoError(t, err)
	require.NoError(t, tmpl.Executer.Compile())

	input := contextargs.NewWithInput(context.Background(), server.URL)
	_, err = tmpl.Executer.Execute(scan.NewScanContext(context.Background(), input))
	require.NoError(t, err)

	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	require.Len(t, recorder.urls, 1, "the javascript block keeps the URL its callback argument reads")
}

const javascriptWholeTemplateObjectTemplate = `id: flow-javascript-template-object
info:
  name: flow javascript template object
  author: test
  severity: info

variables:
  oast: "{{interactsh-url}}"

flow: javascript(1)

javascript:
  - code: |
      function run(vars) {
        return { success: vars !== undefined, response: "javascript-block" };
      }
      run(template);
    matchers:
      - type: dsl
        dsl:
          - "success == true"
`

// A block that passes the whole template object to a function may read any
// variable, so it keeps every allocated URL.
func TestFlowJavascriptWholeTemplateObjectKeepsInteractshURL(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, "ok")
	}))
	t.Cleanup(server.Close)

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "flow-javascript-template-object"})
	executerOpts.Parser = templates.NewParser()

	sourceSigner, err := signer.NewTemplateSignerFromFiles("../../templates/signer/testdata/ci.crt", "../../templates/signer/testdata/ci-private-key.pem")
	require.NoError(t, err)
	originalVerifiers := signer.DefaultTemplateVerifiers
	signer.DefaultTemplateVerifiers = append([]*signer.TemplateSigner{sourceSigner}, originalVerifiers...)
	t.Cleanup(func() { signer.DefaultTemplateVerifiers = originalVerifiers })

	signature, err := sourceSigner.Sign([]byte(javascriptWholeTemplateObjectTemplate), &templates.Template{})
	require.NoError(t, err)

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

	signed := javascriptWholeTemplateObjectTemplate + "\n" + signature
	tmpl, err := templates.ParseTemplateFromReader(strings.NewReader(signed), nil, executerOpts)
	require.NoError(t, err)
	require.NoError(t, tmpl.Executer.Compile())

	input := contextargs.NewWithInput(context.Background(), server.URL)
	_, err = tmpl.Executer.Execute(scan.NewScanContext(context.Background(), input))
	require.NoError(t, err)

	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	require.Len(t, recorder.urls, 1, "the javascript block keeps the URL of the template object it passes on")
}

const javascriptFilePayloadCallbackTemplate = `id: flow-javascript-file-payload-oast
info:
  name: flow javascript file payload oast
  author: test
  severity: info

variables:
  oast: "{{interactsh-url}}"

flow: javascript(1)

javascript:
  - payloads:
      p: payloads.txt
    args:
      cb: "{{p}}"
    code: |
      function run(cb) {
        return cb;
      }
      run(cb);
    matchers:
      - type: word
        part: interactsh_protocol
        words:
          - "dns"
`

func TestFlowJavascriptFilePayloadCallbackVariableKeepsInteractshURL(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.SetExecutionID(t.Name())
	options.AllowLocalFileAccess = true
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "payloads.txt"), []byte("{{oast}}\n"), 0o600))

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, "ok")
	}))
	t.Cleanup(server.Close)

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "flow-javascript-file-payload-oast"})
	executerOpts.TemplatePath = filepath.Join(dir, "template.yaml")
	executerOpts.Parser = templates.NewParser()

	sourceSigner, err := signer.NewTemplateSignerFromFiles("../../templates/signer/testdata/ci.crt", "../../templates/signer/testdata/ci-private-key.pem")
	require.NoError(t, err)
	originalVerifiers := signer.DefaultTemplateVerifiers
	signer.DefaultTemplateVerifiers = append([]*signer.TemplateSigner{sourceSigner}, originalVerifiers...)
	t.Cleanup(func() { signer.DefaultTemplateVerifiers = originalVerifiers })

	signature, err := sourceSigner.Sign([]byte(javascriptFilePayloadCallbackTemplate), &templates.Template{})
	require.NoError(t, err)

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

	signed := javascriptFilePayloadCallbackTemplate + "\n" + signature
	tmpl, err := templates.ParseTemplateFromReader(strings.NewReader(signed), nil, executerOpts)
	require.NoError(t, err)
	require.NoError(t, tmpl.Executer.Compile())

	input := contextargs.NewWithInput(context.Background(), server.URL)
	_, err = tmpl.Executer.Execute(scan.NewScanContext(context.Background(), input))
	require.NoError(t, err)

	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	require.Len(t, recorder.urls, 1, "a file payload referencing oast must keep its Interactsh registration")
	require.Len(t, recorder.responses, 1)
	require.Equal(t, recorder.urls[0], recorder.responses[0])
}

const javascriptFilePayloadUnusedOastTemplate = `id: flow-javascript-file-payload-unused-oast
info:
  name: flow javascript file payload unused oast
  author: test
  severity: info

variables:
  oast: "{{interactsh-url}}"

flow: javascript(1) && http(1)

javascript:
  - payloads:
      p: payloads.txt
    args:
      v: "{{p}}"
    code: |
      function run(v) {
        return { success: v === "probe", response: v };
      }
      run(v);
    matchers:
      - type: dsl
        dsl:
          - "success == true"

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

func TestFlowJavascriptFilePayloadWithoutCallbackReachesHTTP(t *testing.T) {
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

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "flow-javascript-file-payload-unused-oast"})
	executerOpts.TemplatePath = filepath.Join(dir, "template.yaml")
	executerOpts.Parser = templates.NewParser()

	sourceSigner, err := signer.NewTemplateSignerFromFiles("../../templates/signer/testdata/ci.crt", "../../templates/signer/testdata/ci-private-key.pem")
	require.NoError(t, err)
	originalVerifiers := signer.DefaultTemplateVerifiers
	signer.DefaultTemplateVerifiers = append([]*signer.TemplateSigner{sourceSigner}, originalVerifiers...)
	t.Cleanup(func() { signer.DefaultTemplateVerifiers = originalVerifiers })

	signature, err := sourceSigner.Sign([]byte(javascriptFilePayloadUnusedOastTemplate), &templates.Template{})
	require.NoError(t, err)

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

	signed := javascriptFilePayloadUnusedOastTemplate + "\n" + signature
	tmpl, err := templates.ParseTemplateFromReader(strings.NewReader(signed), nil, executerOpts)
	require.NoError(t, err)
	require.NoError(t, tmpl.Executer.Compile())

	input := contextargs.NewWithInput(context.Background(), server.URL)
	matched, err := tmpl.Executer.Execute(scan.NewScanContext(context.Background(), input))
	require.NoError(t, err)
	require.Equal(t, int32(1), httpHits.Load(), "a file payload without oast must let the javascript block finish so http runs")
	require.True(t, matched)

	mu.Lock()
	gotOast := seenOast
	mu.Unlock()

	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	require.Len(t, recorder.urls, 1)
	require.Equal(t, gotOast, recorder.urls[0])
}
