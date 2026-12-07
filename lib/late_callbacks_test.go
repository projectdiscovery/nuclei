package nuclei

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
	"github.com/stretchr/testify/require"
)

// Late OOB matches arrive through the engine writer after
// ExecuteCallbackWithCtx returns and before Close. The callbacks of the latest
// call must still receive them, until the next call replaces them.
func TestExecuteCallbackWithCtxKeepsCallbackForLateMatches(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, "ok")
	}))
	defer srv.Close()

	tplDir := t.TempDir()
	tpl := `id: late-callback
info:
  name: Late callback
  author: test
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}/"
    matchers:
      - type: word
        words:
          - "ok"
`
	require.NoError(t, os.WriteFile(filepath.Join(tplDir, "tpl.yaml"), []byte(tpl), 0o600))

	ne, err := NewNucleiEngineCtx(context.Background(), DisableUpdateCheck(),
		WithTemplatesOrWorkflows(TemplateSources{Templates: []string{tplDir}}))
	require.NoError(t, err)
	defer ne.Close()
	ne.Options().RestrictLocalNetworkAccess = false
	ne.LoadTargets([]string{srv.URL}, false)

	var first, second atomic.Int32
	require.NoError(t, ne.ExecuteCallbackWithCtx(context.Background(), func(*output.ResultEvent) { first.Add(1) }))
	require.Equal(t, int32(1), first.Load())

	late := &output.ResultEvent{TemplateID: "late", MatcherStatus: true}
	require.NoError(t, ne.customWriter.Write(late))
	require.Equal(t, int32(2), first.Load(), "a late match must reach the callback of the finished call")

	require.NoError(t, ne.ExecuteCallbackWithCtx(context.Background(), func(*output.ResultEvent) { second.Add(1) }))
	require.Equal(t, int32(2), first.Load(), "the next call replaces the earlier callback")
	require.Equal(t, int32(1), second.Load())
	require.NoError(t, ne.customWriter.Write(late))
	require.Equal(t, int32(2), second.Load())
	require.Equal(t, int32(2), first.Load())
}
