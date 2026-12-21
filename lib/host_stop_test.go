package nuclei_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	nuclei "github.com/projectdiscovery/nuclei/v3/lib"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	pkgtypes "github.com/projectdiscovery/nuclei/v3/pkg/types"
)

// hostStopSetup is a server that answers every request with a challenge, a
// template of three GETs that matches the challenge's 403, and options whose
// host stop rules match the challenge.
func hostStopSetup(t *testing.T) (target string, hits *atomic.Int32, templatePath string, opts *pkgtypes.Options) {
	t.Helper()
	hits = &atomic.Int32{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("Cf-Mitigated", "challenge")
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	templatePath = filepath.Join(dir, "three-gets.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte(`id: sdk-host-stop
info:
  name: SDK host stop
  author: test
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}/a"
      - "{{BaseURL}}/b"
      - "{{BaseURL}}/c"
    matchers:
      - type: status
        status: [403]
`), 0o600))
	rulesPath := filepath.Join(dir, "rules.yaml")
	require.NoError(t, os.WriteFile(rulesPath, []byte(`
- name: challenge
  matchers:
    - type: word
      part: header
      words: ["cf-mitigated: challenge"]
      case-insensitive: true
`), 0o600))

	opts = pkgtypes.DefaultOptions()
	opts.HostStopMatchersFile = rulesPath
	return srv.URL, hits, templatePath, opts
}

func TestSDKEngineAppliesHostStopRules(t *testing.T) {
	target, hits, templatePath, opts := hostStopSetup(t)

	ne, err := nuclei.NewNucleiEngineCtx(context.Background(),
		nuclei.WithOptions(opts),
		nuclei.DisableUpdateCheck(),
		nuclei.WithTemplatesOrWorkflows(nuclei.TemplateSources{Templates: []string{templatePath}}),
	)
	require.NoError(t, err)
	t.Cleanup(ne.Close)

	ne.LoadTargets([]string{target}, false)
	var matched atomic.Int32
	require.NoError(t, ne.ExecuteWithCallback(func(event *output.ResultEvent) {
		if event.MatcherStatus {
			matched.Add(1)
		}
	}))
	require.Equal(t, int32(1), hits.Load(), "nothing is sent after the block")
	require.Zero(t, matched.Load(), "nothing is matched on the block page")
}

// Rules given to one execution of a thread-safe engine apply to it.
func TestThreadSafeEngineAppliesPerCallHostStopRules(t *testing.T) {
	target, hits, templatePath, opts := hostStopSetup(t)

	ne, err := nuclei.NewThreadSafeNucleiEngineCtx(context.Background(), nuclei.DisableUpdateCheck())
	require.NoError(t, err)
	t.Cleanup(ne.Close)

	withRules := func(e *nuclei.NucleiEngine) error {
		e.Options().HostStopMatchersFile = opts.HostStopMatchersFile
		return nil
	}
	require.NoError(t, ne.ExecuteNucleiWithOptsCtx(context.Background(), []string{target},
		withRules,
		nuclei.WithTemplatesOrWorkflows(nuclei.TemplateSources{Templates: []string{templatePath}}),
	))
	require.Equal(t, int32(1), hits.Load(), "nothing is sent after the block")
}
