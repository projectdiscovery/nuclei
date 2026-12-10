package nuclei_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	nuclei "github.com/projectdiscovery/nuclei/v3/lib"
	"github.com/stretchr/testify/require"
)

// A per-execution option that logs must not crash the caller. WithNetworkConfig
// logs when MaxHostError is below the template concurrency (25 by default).
func TestThreadSafeExecutePerCallOptionCanLog(t *testing.T) {
	var reached atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached.Store(true)
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(srv.Close)

	tpl := `id: sdk-per-call-option
info:
  name: SDK per-call option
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
	tplPath := filepath.Join(t.TempDir(), "sdk-per-call-option.yaml")
	require.NoError(t, os.WriteFile(tplPath, []byte(tpl), 0o600))

	ne, err := nuclei.NewThreadSafeNucleiEngineCtx(context.Background(), nuclei.DisableUpdateCheck())
	require.NoError(t, err)
	t.Cleanup(ne.Close)

	require.NotPanics(t, func() {
		err = ne.ExecuteNucleiWithOptsCtx(context.Background(), []string{srv.URL},
			nuclei.WithTemplatesOrWorkflows(nuclei.TemplateSources{Templates: []string{tplPath}}),
			nuclei.WithNetworkConfig(nuclei.NetworkConfig{MaxHostError: 10, Timeout: 5}),
		)
	})
	require.NoError(t, err)
	require.True(t, reached.Load(), "the execution must run")
}
