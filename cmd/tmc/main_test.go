package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestProcessLintsReadableTemplateWhenDiscoveryIsPartial(t *testing.T) {
	root := t.TempDir()
	locked := filepath.Join(root, "locked")
	require.NoError(t, os.Mkdir(locked, 0o700))
	require.NoError(t, os.Chmod(locked, 0))
	t.Cleanup(func() { _ = os.Chmod(locked, 0o700) })
	if _, err := os.ReadDir(locked); err == nil {
		t.Skip("directory permissions are not enforced for this user")
	}
	require.NoError(t, os.WriteFile(filepath.Join(root, "readable.yaml"), []byte("id: readable\n"), 0o600))

	var lintRequests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/lint" {
			lintRequests.Add(1)
		}
		_, _ = fmt.Fprint(w, `{"template_lint":true}`)
	}))
	t.Cleanup(server.Close)
	previousURL := tmBaseUrl
	tmBaseUrl = server.URL
	t.Cleanup(func() { tmBaseUrl = previousURL })

	require.NoError(t, process(options{input: root, lint: true}))
	require.Equal(t, int32(1), lintRequests.Load())
	require.Error(t, process(options{input: locked, lint: true}))
	require.Equal(t, int32(1), lintRequests.Load())
}
