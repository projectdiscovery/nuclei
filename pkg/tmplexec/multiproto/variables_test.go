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

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
)

const multiProtoTargetVarsTemplate = `id: multiproto-target-vars
info:
  name: multiproto-target-vars
  author: test
  severity: info

variables:
  first_url: "{{BaseURL}}/first"
  second_url: "{{BaseURL}}/second"
  expected_host: "{{Host}}"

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

//nolint:paralleltest // uses package-level executerOpts initialized in TestMain
func TestMultiProtoEvaluatesTargetVariablesAndPreservesRuntimeBoundary(t *testing.T) {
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

	templatePath := filepath.Join(t.TempDir(), "multiproto-vars.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte(multiProtoTargetVarsTemplate), 0o600))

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

const multiProtoIterateAllSliceVarTemplate = `id: multiproto-iterate-all-slice-var
info:
  name: multiproto-iterate-all-slice-var
  author: test
  severity: info

variables:
  paths:
    - "/admin"
    - "/login"
  target_url: "{{BaseURL}}{{paths}}"

http:
  - method: GET
    iterate-all: true
    path:
      - "{{target_url}}"
    matchers:
      - type: status
        status:
          - 200
  - method: GET
    path:
      - "{{BaseURL}}/done"
`

//nolint:paralleltest // uses package-level executerOpts initialized in TestMain
func TestMultiProtoIterateAllSliceTemplateVariable(t *testing.T) {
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

	templatePath := filepath.Join(t.TempDir(), "multiproto-iterate-all.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte(multiProtoIterateAllSliceVarTemplate), 0o600))

	tmpl, err := templates.Parse(templatePath, nil, executerOpts)
	require.NoError(t, err)
	require.NoError(t, tmpl.Executer.Compile())

	input := contextargs.NewWithInput(context.Background(), server.URL)
	matched, err := tmpl.Executer.Execute(scan.NewScanContext(context.Background(), input))
	require.NoError(t, err)
	require.True(t, matched)

	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, []string{"/admin", "/login", "/done"}, paths, "iterate-all must expand slice template variable without clobbering it back to the full slice")
}

const multiProtoReqConditionVarHistoryTemplate = `id: multiproto-req-condition-var-history
info:
  name: multiproto-req-condition-var-history
  author: test
  severity: info

variables:
  expected_host: "{{Host}}"

http:
  - method: GET
    req-condition: true
    path:
      - "{{BaseURL}}/one"
      - "{{BaseURL}}/two"
    matchers:
      - type: dsl
        dsl:
          - 'expected_host_1 == expected_host && !contains(expected_host_1, "{{") && status_code_2 == 200'
  - method: GET
    path:
      - "{{BaseURL}}/three"
`

//nolint:paralleltest // uses package-level executerOpts initialized in TestMain
func TestMultiProtoReqConditionKeepsNumberedTemplateVariableHistory(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, "ok")
	}))
	t.Cleanup(server.Close)

	templatePath := filepath.Join(t.TempDir(), "multiproto-req-condition.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte(multiProtoReqConditionVarHistoryTemplate), 0o600))

	tmpl, err := templates.Parse(templatePath, nil, executerOpts)
	require.NoError(t, err)
	require.NoError(t, tmpl.Executer.Compile())

	input := contextargs.NewWithInput(context.Background(), server.URL)
	matched, err := tmpl.Executer.Execute(scan.NewScanContext(context.Background(), input))
	require.NoError(t, err)
	require.True(t, matched, "numbered history (expected_host_1) must receive evaluated template variable")
}

const multiProtoExtractedVarInSameBlockTemplate = `id: multiproto-extracted-var-same-block
info:
  name: multiproto-extracted-var-same-block
  author: test
  severity: info

variables:
  auth: "Bearer {{token}}"

http:
  - raw:
      - |
        GET /login HTTP/1.1
        Host: {{Hostname}}

      - |
        GET /secret HTTP/1.1
        Host: {{Hostname}}
        Authorization: {{auth}}

    extractors:
      - type: regex
        name: token
        part: body
        internal: true
        group: 1
        regex:
          - "token=([a-z0-9]+)"
    matchers:
      - type: word
        words:
          - "authorized"
  - method: GET
    path:
      - "{{BaseURL}}/done"
`

//nolint:paralleltest // uses package-level executerOpts initialized in TestMain
func TestMultiProtoHTTPUsesExtractedTokenInTemplateVariable(t *testing.T) {
	var (
		mu       sync.Mutex
		gotAuth  string
		gotPaths []string
	)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotPaths = append(gotPaths, r.URL.Path)
		if r.URL.Path == "/secret" {
			gotAuth = r.Header.Get("Authorization")
		}
		mu.Unlock()

		switch r.URL.Path {
		case "/login":
			_, _ = fmt.Fprint(w, "token=abc123")
		case "/secret":
			if r.Header.Get("Authorization") == "Bearer abc123" {
				_, _ = fmt.Fprint(w, "authorized")
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
		default:
			_, _ = fmt.Fprint(w, "ok")
		}
	}))
	t.Cleanup(server.Close)

	templatePath := filepath.Join(t.TempDir(), "multiproto-extracted-var.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte(multiProtoExtractedVarInSameBlockTemplate), 0o600))

	tmpl, err := templates.Parse(templatePath, nil, executerOpts)
	require.NoError(t, err)
	require.NoError(t, tmpl.Executer.Compile())

	input := contextargs.NewWithInput(context.Background(), server.URL)
	matched, err := tmpl.Executer.Execute(scan.NewScanContext(context.Background(), input))
	require.NoError(t, err)
	require.True(t, matched)

	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, "Bearer abc123", gotAuth, "second request must evaluate template variable using extracted token")
	require.Equal(t, []string{"/login", "/secret", "/done"}, gotPaths)
}
