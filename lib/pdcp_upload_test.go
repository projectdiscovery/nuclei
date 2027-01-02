package nuclei

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	pdcpauth "github.com/projectdiscovery/utils/auth/pdcp"
	"github.com/stretchr/testify/require"
)

// startUploadServer is both the scan target and the PDCP server. It answers
// uploads with uploadStatus.
func startUploadServer(t *testing.T, uploadStatus int) (string, NucleiSDKOptions) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/v1/scans") {
			w.WriteHeader(uploadStatus)
			_, _ = w.Write([]byte(`{"id":"abcdefghij0123456789"}`))
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(srv.Close)
	t.Setenv("PDCP_API_KEY", "test-key")
	t.Setenv("PDCP_API_SERVER", srv.URL)

	tpl := filepath.Join(t.TempDir(), "tpl.yaml")
	require.NoError(t, os.WriteFile(tpl, []byte(`id: upload-error
info:
  name: Upload error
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
`), 0o600))
	return srv.URL, WithTemplatesOrWorkflows(TemplateSources{Templates: []string{tpl}})
}

func TestUploadError(t *testing.T) {
	const scanID = "abcdefghij0123456789"

	t.Run("rejected upload", func(t *testing.T) {
		target, templates := startUploadServer(t, http.StatusUnauthorized)
		ne, err := NewNucleiEngineCtx(context.Background(), DisableUpdateCheck(), templates, WithPDCPUpload(scanID, ""))
		require.NoError(t, err)
		ne.LoadTargets([]string{target}, false)
		require.NoError(t, ne.ExecuteCallbackWithCtx(context.Background()))
		ne.Close()

		var uploadErr *PDCPUploadError
		require.ErrorAs(t, ne.UploadError(), &uploadErr)
		require.Equal(t, 1, uploadErr.Failed)
		require.Equal(t, http.StatusUnauthorized, uploadErr.StatusCode)
	})

	t.Run("rejected upload in thread safe mode", func(t *testing.T) {
		target, templates := startUploadServer(t, http.StatusUnauthorized)
		ne, err := NewThreadSafeNucleiEngineCtx(context.Background(), DisableUpdateCheck(), WithPDCPUpload(scanID, ""))
		require.NoError(t, err)
		require.NoError(t, ne.ExecuteNucleiWithOptsCtx(context.Background(), []string{target}, templates))
		ne.Close()

		var uploadErr *PDCPUploadError
		require.ErrorAs(t, ne.UploadError(), &uploadErr)
		require.Equal(t, 1, uploadErr.Failed)
	})

	t.Run("accepted upload", func(t *testing.T) {
		target, templates := startUploadServer(t, http.StatusOK)
		ne, err := NewNucleiEngineCtx(context.Background(), DisableUpdateCheck(), templates, WithPDCPUpload(scanID, ""))
		require.NoError(t, err)
		ne.LoadTargets([]string{target}, false)
		require.NoError(t, ne.ExecuteCallbackWithCtx(context.Background()))
		ne.Close()
		require.NoError(t, ne.UploadError())
	})

	t.Run("no credentials", func(t *testing.T) {
		dir, file := pdcpauth.PDCPDir, pdcpauth.PDCPCredFile
		t.Cleanup(func() { pdcpauth.PDCPDir, pdcpauth.PDCPCredFile = dir, file })
		pdcpauth.PDCPDir = t.TempDir()
		pdcpauth.PDCPCredFile = filepath.Join(pdcpauth.PDCPDir, "credentials.yaml")
		t.Setenv("PDCP_API_KEY", "")

		ne, err := NewNucleiEngineCtx(context.Background(), DisableUpdateCheck(), WithPDCPUpload(scanID, ""))
		require.NoError(t, err)
		ne.Close()
		require.ErrorIs(t, ne.UploadError(), pdcpauth.ErrNoCreds)
	})
}
