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

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
)

const flowRandomVariableSameBlockTemplate = `id: flow-random-variable-same-block
info:
  name: flow-random-variable-same-block
  author: test
  severity: info

variables:
  fname: "{{rand_text_alpha(8)}}"
  token: ""

flow: |
  http(1);
  http(2);

http:
  - method: GET
    path:
      - "{{BaseURL}}/token"
    extractors:
      - type: regex
        name: token
        part: body
        internal: true
        regex:
          - "token=([a-z0-9]+)"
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

const flowRandomVariableAcrossBlocksTemplate = `id: flow-random-variable-across-blocks
info:
  name: flow-random-variable-across-blocks
  author: test
  severity: info

variables:
  filename: "{{rand_text_alpha(8)}}"
  token: ""

flow: |
  http(1);
  set("ts_guess", "1700000000");
  http(2);
  http(3);

http:
  - method: GET
    path:
      - "{{BaseURL}}/token"
    extractors:
      - type: regex
        name: token
        part: body
        internal: true
        regex:
          - "token=([a-z0-9]+)"
  - raw:
      - |
        PUT /upload/{{filename}} HTTP/1.1
        Host: {{Hostname}}
        X-Name: {{filename}}

    matchers:
      - type: status
        status:
          - 200
  - raw:
      - |
        GET /check/{{filename}} HTTP/1.1
        Host: {{Hostname}}
        X-Name: {{filename}}

    matchers:
      - type: status
        status:
          - 200
`

// two raw requests of one flow http block must render the same random template
// variable value.
//
//nolint:paralleltest // setup() fills a package-level executerOpts
func TestFlowRandomVariableStaysEqualInSameBlock(t *testing.T) {
	setup()

	var (
		mu    sync.Mutex
		names map[string]string
	)
	names = make(map[string]string)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		names[r.URL.Path] = r.Header.Get("X-Name")
		mu.Unlock()
		if r.URL.Path == "/token" {
			_, _ = fmt.Fprint(w, "token=abc123")
			return
		}
		_, _ = fmt.Fprint(w, "ok")
	}))
	t.Cleanup(server.Close)

	path := filepath.Join(t.TempDir(), "flow-random-same-block.yaml")
	require.NoError(t, os.WriteFile(path, []byte(flowRandomVariableSameBlockTemplate), 0o600))

	tmpl, err := templates.Parse(path, nil, executerOpts)
	require.NoError(t, err)
	require.NoError(t, tmpl.Executer.Compile())

	input := contextargs.NewWithInput(context.Background(), server.URL)
	_, err = tmpl.Executer.Execute(scan.NewScanContext(context.Background(), input))
	require.NoError(t, err)

	mu.Lock()
	defer mu.Unlock()
	require.Len(t, names, 3)
	require.Len(t, names["/raw-one"], 8)
	require.NotContains(t, names["/raw-one"], "{{")
	require.Equal(t, names["/raw-one"], names["/raw-two"], "both raw requests of the block must use the same name")
}

// upload in one flow block and its check in the next must render the same
// random template variable value.
//
//nolint:paralleltest // setup() fills a package-level executerOpts
func TestFlowRandomVariableStaysEqualAcrossBlocks(t *testing.T) {
	setup()

	var (
		mu         sync.Mutex
		uploadPath string
		upload     string
		checkPath  string
		checked    string
	)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		switch {
		case r.URL.Path == "/token":
		case len(r.URL.Path) > len("/upload/") && r.URL.Path[:len("/upload/")] == "/upload/":
			uploadPath = r.URL.Path
			upload = r.Header.Get("X-Name")
		case len(r.URL.Path) > len("/check/") && r.URL.Path[:len("/check/")] == "/check/":
			checkPath = r.URL.Path
			checked = r.Header.Get("X-Name")
		}
		mu.Unlock()
		if r.URL.Path == "/token" {
			_, _ = fmt.Fprint(w, "token=abc123")
			return
		}
		_, _ = fmt.Fprint(w, "ok")
	}))
	t.Cleanup(server.Close)

	path := filepath.Join(t.TempDir(), "flow-random-across-blocks.yaml")
	require.NoError(t, os.WriteFile(path, []byte(flowRandomVariableAcrossBlocksTemplate), 0o600))

	tmpl, err := templates.Parse(path, nil, executerOpts)
	require.NoError(t, err)
	require.NoError(t, tmpl.Executer.Compile())

	input := contextargs.NewWithInput(context.Background(), server.URL)
	_, err = tmpl.Executer.Execute(scan.NewScanContext(context.Background(), input))
	require.NoError(t, err)

	mu.Lock()
	defer mu.Unlock()
	require.Len(t, upload, 8)
	require.NotContains(t, upload, "{{")
	require.Equal(t, "/upload/"+upload, uploadPath)
	require.Equal(t, upload, checked, "upload and check must use the same name")
	require.Equal(t, "/check/"+checked, checkPath)
}
