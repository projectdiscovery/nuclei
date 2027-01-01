package multiproto_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/globalmatchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/projectdiscovery/nuclei/v3/pkg/tmplexec"
	"github.com/stretchr/testify/require"
)

const globalMatcherTemplate = `id: global-server
info:
  name: global-server
  author: test
  severity: info
http:
  - global-matchers: true
    matchers:
      - type: word
        words:
          - "common-page"
`

const globalMatcherExtractTemplate = `id: global-server
info:
  name: global-server
  author: test
  severity: info
http:
  - global-matchers: true
    matchers:
      - type: word
        words:
          - "common-page"
    extractors:
      - type: regex
        name: leaked
        internal: true
        regex:
          - "common-page"
`

const globalMatcherMultiProtoTemplate = `id: multi-with-precondition
info:
  name: multi-with-precondition
  author: test
  severity: critical
http:
  - method: GET
    path:
      - "{{BaseURL}}/check"
    matchers:
      - type: word
        words:
          - "plugin-installed"
  - method: GET
    path:
      - "{{BaseURL}}/exploit"
    matchers:
      - type: word
        words:
          - "common-page"
`

func compileGlobalMatcherTemplates(t *testing.T, globalTemplate string, handler http.HandlerFunc) (*templates.Template, *httptest.Server) {
	t.Helper()

	executerOpts.GlobalMatchers = globalmatchers.New()
	executerOpts.Options.EnableGlobalMatchersTemplates = true
	t.Cleanup(func() {
		executerOpts.Options.EnableGlobalMatchersTemplates = false
		executerOpts.Options.StopAtFirstMatch = false
		executerOpts.GlobalMatchers = nil
	})

	dir := t.TempDir()
	globalPath := filepath.Join(dir, "global.yaml")
	flowPath := filepath.Join(dir, "multi.yaml")
	require.NoError(t, os.WriteFile(globalPath, []byte(globalTemplate), 0o644))
	require.NoError(t, os.WriteFile(flowPath, []byte(globalMatcherMultiProtoTemplate), 0o644))

	_, err := templates.Parse(globalPath, nil, executerOpts)
	require.NoError(t, err, "could not parse global matchers template")
	require.True(t, executerOpts.GlobalMatchers.HasMatchers())

	tmpl, err := templates.Parse(flowPath, nil, executerOpts)
	require.NoError(t, err, "could not parse multiproto template")
	require.NoError(t, tmpl.Executer.Compile())

	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	return tmpl, server
}

// A global matcher that matches the response of one block reports its own
// result, but the block itself did not match, so stop-at-first-match must not
// skip the remaining blocks of the template.
func TestMultiProtoIgnoresGlobalMatches(t *testing.T) {
	var hitsExploit atomic.Int32
	tmpl, server := compileGlobalMatcherTemplates(t, globalMatcherTemplate, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/exploit" {
			hitsExploit.Add(1)
		}
		_, _ = fmt.Fprint(w, "common-page")
	})
	executerOpts.Options.StopAtFirstMatch = true

	input := contextargs.NewWithInput(context.Background(), server.URL)
	ctx := scan.NewScanContext(context.Background(), input)
	var matchedIDs []string
	ctx.OnResult = func(event *output.InternalWrappedEvent) {
		for _, result := range event.Results {
			matchedIDs = append(matchedIDs, result.TemplateID)
		}
	}
	_, err := tmpl.Executer.ExecuteWithResults(ctx)
	require.NoError(t, err, "could not execute template")

	require.Contains(t, matchedIDs, "multi-with-precondition")
	require.EqualValues(t, 1, hitsExploit.Load(), "a global match must not satisfy the precondition of the first request")
}

// Values extracted by a global matcher belong to the global matcher template,
// not to the template whose response it matched.
func TestMultiProtoIgnoresGlobalMatcherDynamicValues(t *testing.T) {
	tmpl, server := compileGlobalMatcherTemplates(t, globalMatcherExtractTemplate, func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, "common-page")
	})

	input := contextargs.NewWithInput(context.Background(), server.URL)
	ctx := scan.NewScanContext(context.Background(), input)
	var leaked []interface{}
	var secondBlockRan atomic.Bool
	opts := tmpl.Executer.(*tmplexec.TemplateExecuter).TemplateOptions()
	ctx.OnResult = func(event *output.InternalWrappedEvent) {
		for _, result := range event.Results {
			if result.TemplateID == "multi-with-precondition" {
				secondBlockRan.Store(true)
				value, ok := opts.GetTemplateCtx(input.MetaInput).Get("leaked")
				if ok {
					leaked = append(leaked, value)
				}
			}
		}
	}
	_, err := tmpl.Executer.ExecuteWithResults(ctx)
	require.NoError(t, err, "could not execute template")

	require.True(t, secondBlockRan.Load(), "the second block of the template must run")
	require.Empty(t, leaked, "a global matcher extractor must not set values in the origin template context")
}
