package nuclei_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"

	nuclei "github.com/projectdiscovery/nuclei/v3/lib"
	"github.com/projectdiscovery/nuclei/v3/pkg/authprovider/authx"
	urlutil "github.com/projectdiscovery/utils/url"
	"github.com/stretchr/testify/require"
)

type staticBearerProvider struct{ token string }

func (p staticBearerProvider) strategies() []authx.AuthStrategy {
	return []authx.AuthStrategy{authx.NewBearerTokenAuthStrategy(&authx.Secret{Token: p.token})}
}
func (p staticBearerProvider) LookupAddr(string) []authx.AuthStrategy       { return p.strategies() }
func (p staticBearerProvider) LookupURL(*url.URL) []authx.AuthStrategy      { return p.strategies() }
func (p staticBearerProvider) LookupURLX(*urlutil.URL) []authx.AuthStrategy { return p.strategies() }
func (p staticBearerProvider) GetTemplatePaths() []string                   { return nil }
func (p staticBearerProvider) PreFetchSecrets() error                       { return nil }

const sdkAuthCheckTemplate = `id: sdk-auth-check
info:
  name: SDK auth check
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

// TestThreadSafeExecuteAppliesAuth checks that ExecuteNucleiWithOptsCtx sends
// the secrets the thread-safe engine was created with, as NucleiEngine does.
func TestThreadSafeExecuteAppliesAuth(t *testing.T) {
	tests := []struct {
		name   string
		option func(t *testing.T, addr string) nuclei.NucleiSDKOptions
		want   string
	}{
		{
			name: "WithAuthProvider",
			option: func(*testing.T, string) nuclei.NucleiSDKOptions {
				return nuclei.WithAuthProvider(staticBearerProvider{token: "provider-token"})
			},
			want: "Bearer provider-token",
		},
		{
			name: "LoadSecretsFromFile",
			option: func(t *testing.T, addr string) nuclei.NucleiSDKOptions {
				secrets := "id: sdk-thread-safe-secrets\n" +
					"info:\n  name: test\n  author: test\n" +
					"static:\n  - type: BearerToken\n    domains:\n      - " + addr + "\n    token: file-token\n"
				path := filepath.Join(t.TempDir(), "secrets.yaml")
				require.NoError(t, os.WriteFile(path, []byte(secrets), 0o600))
				return nuclei.LoadSecretsFromFile([]string{path}, false)
			},
			want: "Bearer file-token",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var mu sync.Mutex
			var seen []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				seen = append(seen, r.Header.Get("Authorization"))
				mu.Unlock()
				_, _ = w.Write([]byte("ok"))
			}))
			t.Cleanup(srv.Close)

			tplPath := filepath.Join(t.TempDir(), "sdk-auth-check.yaml")
			require.NoError(t, os.WriteFile(tplPath, []byte(sdkAuthCheckTemplate), 0o600))

			ne, err := nuclei.NewThreadSafeNucleiEngineCtx(context.Background(),
				nuclei.DisableUpdateCheck(),
				tt.option(t, srv.Listener.Addr().String()),
			)
			require.NoError(t, err)
			t.Cleanup(ne.Close)

			// the second call runs the compiled templates the engine cached
			for range 2 {
				err = ne.ExecuteNucleiWithOptsCtx(context.Background(), []string{srv.URL},
					nuclei.WithTemplatesOrWorkflows(nuclei.TemplateSources{Templates: []string{tplPath}}),
				)
				require.NoError(t, err)
			}

			mu.Lock()
			defer mu.Unlock()
			require.Len(t, seen, 2, "each call must reach the target")
			for _, got := range seen {
				require.Equal(t, tt.want, got)
			}
		})
	}
}
