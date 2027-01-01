package nuclei

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

// The SDK must hand its runtime options to auto-login secrets too, so the
// login request follows nuclei's dialer and network policy (-lna here) instead
// of going out over the default transport.
func TestSDKAutoLoginUsesRuntimeOptions(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(`<form method="post" action="/session"><input name="username"><input type="password" name="password"></form>`))
	}))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	require.NoError(t, err)

	secrets := fmt.Sprintf(`id: sdk-auto-login
info:
  name: sdk-auto-login
dynamic:
  - domains:
      - "%s"
    auto-login:
      login-url: "%s/login"
      username: "alice"
      password: "s3cr3t"
`, u.Host, srv.URL)
	secretsPath := filepath.Join(t.TempDir(), "auth.yaml")
	require.NoError(t, os.WriteFile(secretsPath, []byte(secrets), 0o600))

	opts := types.DefaultOptions()
	opts.SecretsFile = []string{secretsPath}
	opts.RestrictLocalNetworkAccess = true
	_, err = NewNucleiEngineCtx(context.Background(), WithOptions(opts), DisableUpdateCheck())
	require.Error(t, err, "the prefetch must refuse the loopback login page under -lna")
	require.Contains(t, err.Error(), "could not prefetch secrets")
	require.Zero(t, hits.Load(), "the login request must go through the policy-bound dialer")
}
