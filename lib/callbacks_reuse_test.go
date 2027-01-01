package nuclei_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	nuclei "github.com/projectdiscovery/nuclei/v3/lib"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/stretchr/testify/require"
)

// Each ExecuteCallbackWithCtx call must deliver results only to the callbacks
// passed to that call.
func TestExecuteCallbackWithCtxDoesNotReplayEarlierCallbacks(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, "ok")
	}))
	defer srv.Close()

	tplDir := t.TempDir()
	tpl := `id: callback-reuse
info:
  name: Callback reuse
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

	ne, err := nuclei.NewNucleiEngineCtx(
		context.Background(),
		nuclei.DisableUpdateCheck(),
		nuclei.WithTemplatesOrWorkflows(nuclei.TemplateSources{Templates: []string{tplDir}}),
	)
	require.NoError(t, err)
	defer ne.Close()
	ne.Options().RestrictLocalNetworkAccess = false
	ne.LoadTargets([]string{srv.URL}, false)

	var first, second atomic.Int32
	require.NoError(t, ne.ExecuteCallbackWithCtx(context.Background(), func(*output.ResultEvent) { first.Add(1) }))
	require.Equal(t, int32(1), first.Load(), "first run result")
	require.NoError(t, ne.ExecuteCallbackWithCtx(context.Background(), func(*output.ResultEvent) { second.Add(1) }))
	require.Equal(t, int32(1), second.Load(), "second run result")
	require.Equal(t, int32(1), first.Load(), "the first run's callback must not receive the second run's results")
}

// A callback registered on the engine with WithResultCallback keeps receiving
// the results of every execution.
func TestExecuteCallbackWithCtxKeepsEngineCallback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, "ok")
	}))
	defer srv.Close()

	tplDir := t.TempDir()
	tpl := `id: callback-engine
info:
  name: Callback engine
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

	var engineCalls, runCalls atomic.Int32
	ne, err := nuclei.NewNucleiEngineCtx(
		context.Background(),
		nuclei.DisableUpdateCheck(),
		nuclei.WithTemplatesOrWorkflows(nuclei.TemplateSources{Templates: []string{tplDir}}),
		nuclei.WithResultCallback(func(*output.ResultEvent) { engineCalls.Add(1) }),
	)
	require.NoError(t, err)
	defer ne.Close()
	ne.Options().RestrictLocalNetworkAccess = false
	ne.LoadTargets([]string{srv.URL}, false)

	for i := 1; i <= 2; i++ {
		require.NoError(t, ne.ExecuteCallbackWithCtx(context.Background(), func(*output.ResultEvent) { runCalls.Add(1) }))
		require.Equal(t, int32(i), engineCalls.Load(), "engine callback after run %d", i)
		require.Equal(t, int32(i), runCalls.Load(), "per-run callback after run %d", i)
	}
}
