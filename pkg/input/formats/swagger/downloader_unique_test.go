package swagger

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSwaggerDownloaderKeepsEverySpecDownloadedInTheSameSecond(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"swagger":"2.0","info":{"title":"t","version":"1"},"paths":{}}`))
	}))
	defer server.Close()

	dir := t.TempDir()
	seen := map[string]struct{}{}
	for _, name := range []string{"a.json", "b.json", "c.json"} {
		filePath, err := (&SwaggerDownloader{}).Download(server.URL+"/"+name, dir, nil)
		require.NoError(t, err)
		seen[filePath] = struct{}{}
	}
	require.Len(t, seen, 3)
}
