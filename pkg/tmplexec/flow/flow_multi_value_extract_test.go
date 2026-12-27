package flow_test

//nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
)

// flowMultiValueExtractTemplate extracts two values internally and uses the
// name in the next request's path, which is what a request can render.
const flowMultiValueExtractTemplate = `id: flow-multi-value-extract

info:
  name: flow multi value extract
  author: test
  severity: info

flow: |
  http(1);
  http(2);

http:
  - id: first
    method: GET
    path:
      - "{{BaseURL}}/list"
    extractors:
      - type: regex
        name: token
        internal: true
        part: body
        regex:
          - "token=([a-z]+)"
  - id: second
    method: GET
    path:
      - "{{BaseURL}}/{{token}}"
    matchers:
      - type: status
        status:
          - 200
`

// flowIteratesExtractTemplate is the published shape: a flow reads a multi-value
// internal extractor as an array and runs one request per value.
const flowIteratesExtractTemplate = `id: flow-iterates-extract

info:
  name: flow iterates extract
  author: test
  severity: info

flow: |
  http(1);
  for (let root of iterate(template["imports"])) {
    set("target", root);
    http(2);
  }

http:
  - id: first
    method: GET
    path:
      - "{{BaseURL}}/list"
    extractors:
      - type: regex
        name: imports
        internal: true
        part: body
        regex:
          - "root=([a-z]+)"
  - id: second
    method: GET
    path:
      - "{{BaseURL}}/{{target}}"
    matchers:
      - type: status
        status:
          - 200
`

// flowIterateAllTemplate extracts three values and sends them to a request that
// iterates all of them: the request runs once per value.
const flowIterateAllTemplate = `id: flow-iterate-all

info:
  name: flow iterate all
  author: test
  severity: info

flow: |
  http(1);
  http(2);

http:
  - id: first
    method: GET
    path:
      - "{{BaseURL}}/list"
    extractors:
      - type: regex
        name: token
        internal: true
        part: body
        regex:
          - "token=([a-z]+)"
  - id: second
    method: GET
    path:
      - "{{BaseURL}}/{{token}}"
    iterate-all: true
    matchers:
      - type: status
        status:
          - 200
`

// requestLog records the paths a test server was asked for.
type requestLog struct {
	mu    sync.Mutex
	paths []string
}

func (l *requestLog) add(path string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.paths = append(l.paths, path)
}

func (l *requestLog) all() []string {
	l.mu.Lock()
	defer l.mu.Unlock()

	return append([]string(nil), l.paths...)
}

// A request renders a name an extractor produced more than once as its first
// match, the way the multiprotocol engine hands it over. Handed the whole
// list, the second request would go to a path holding
// "[token=alpha token=beta]".
//
//nolint:paralleltest // setup() fills a package-level executerOpts
func TestFlowRendersFirstValueOfMultiValueExtract(t *testing.T) {
	setup()

	requests := &requestLog{}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.add(r.URL.Path)
		if r.URL.Path == "/list" {
			_, _ = fmt.Fprint(w, "token=alpha token=beta")
		}
	}))
	t.Cleanup(server.Close)

	path := filepath.Join(t.TempDir(), "flow-multi-value-extract.yaml")
	require.NoError(t, os.WriteFile(path, []byte(flowMultiValueExtractTemplate), 0o600))

	template, err := templates.Parse(path, nil, executerOpts)
	require.NoError(t, err)
	require.NoError(t, template.Executer.Compile())

	input := contextargs.NewWithInput(context.Background(), server.URL)
	_, err = template.Executer.Execute(scan.NewScanContext(context.Background(), input))
	require.NoError(t, err)

	require.Equal(t, []string{"/list", "/token=alpha"}, requests.all(),
		"the request renders the first match of the extractor, not the whole list")
}

// The published pattern keeps working: the template context still holds every
// value an extractor produced, so a flow can iterate it and run a request per
// value.
//
//nolint:paralleltest // setup() fills a package-level executerOpts
func TestFlowIteratesMultiValueExtract(t *testing.T) {
	setup()

	var hits atomic.Int32

	requests := &requestLog{}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.add(r.URL.Path)
		if r.URL.Path == "/list" {
			_, _ = fmt.Fprint(w, "root=alpha root=beta root=gamma")

			return
		}
		hits.Add(1)
	}))
	t.Cleanup(server.Close)

	path := filepath.Join(t.TempDir(), "flow-iterates-extract.yaml")
	require.NoError(t, os.WriteFile(path, []byte(flowIteratesExtractTemplate), 0o600))

	template, err := templates.Parse(path, nil, executerOpts)
	require.NoError(t, err)
	require.NoError(t, template.Executer.Compile())

	input := contextargs.NewWithInput(context.Background(), server.URL)
	_, err = template.Executer.Execute(scan.NewScanContext(context.Background(), input))
	require.NoError(t, err)

	require.Equal(t, int32(3), hits.Load(), "the flow ran one request per extracted value")
	require.Equal(t, []string{"/list", "/root=alpha", "/root=beta", "/root=gamma"}, requests.all())
}

// A request with iterate-all sends one request per value of a multi-value
// extract, so the flow hands it the whole list: the list is what the request
// iterates, and its first match alone would send one request.
//
//nolint:paralleltest // setup() fills a package-level executerOpts
func TestFlowIterateAllSendsOneRequestPerValue(t *testing.T) {
	setup()

	requests := &requestLog{}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.add(r.URL.Path)
		if r.URL.Path == "/list" {
			_, _ = fmt.Fprint(w, "token=alpha token=beta token=gamma")
		}
	}))
	t.Cleanup(server.Close)

	path := filepath.Join(t.TempDir(), "flow-iterate-all.yaml")
	require.NoError(t, os.WriteFile(path, []byte(flowIterateAllTemplate), 0o600))

	template, err := templates.Parse(path, nil, executerOpts)
	require.NoError(t, err)
	require.NoError(t, template.Executer.Compile())

	input := contextargs.NewWithInput(context.Background(), server.URL)
	_, err = template.Executer.Execute(scan.NewScanContext(context.Background(), input))
	require.NoError(t, err)

	require.Equal(t, []string{"/list", "/token=alpha", "/token=beta", "/token=gamma"}, requests.all(),
		"the iterating request runs once per value of the extract")
}
