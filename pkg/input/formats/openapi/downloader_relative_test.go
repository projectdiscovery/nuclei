package openapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

func serveSpec(t *testing.T, spec map[string]interface{}) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(spec)
	}))
	t.Cleanup(server.Close)
	return server
}

func downloadedServers(t *testing.T, path string) []interface{} {
	t.Helper()
	content, err := os.ReadFile(path)
	require.NoError(t, err)
	var spec map[string]interface{}
	require.NoError(t, json.Unmarshal(content, &spec))
	return spec["servers"].([]interface{})
}

func TestOpenAPIDownloaderResolvesRelativeServers(t *testing.T) {
	server := serveSpec(t, map[string]interface{}{
		"openapi": "3.0.0",
		"info":    map[string]interface{}{"title": "t", "version": "1"},
		"servers": []interface{}{
			map[string]interface{}{"url": "/v1"},
			map[string]interface{}{"url": "https://api.example.com/v2"},
			map[string]interface{}{"url": "/{env}/api", "variables": map[string]interface{}{"env": map[string]interface{}{"default": "prod"}}},
		},
		"paths": map[string]interface{}{},
	})

	filePath, err := (&OpenAPIDownloader{}).Download(server.URL+"/docs/openapi.json", t.TempDir(), nil)
	require.NoError(t, err)

	servers := downloadedServers(t, filePath)
	require.Equal(t, server.URL+"/v1", servers[0].(map[string]interface{})["url"])
	require.Equal(t, "https://api.example.com/v2", servers[1].(map[string]interface{})["url"])
	require.Contains(t, servers[2].(map[string]interface{})["url"], server.URL+"/")
	require.Contains(t, servers[2].(map[string]interface{})["url"], "api")
}

func TestOpenAPIDownloaderKeepsEverySpecDownloadedInTheSameSecond(t *testing.T) {
	server := serveSpec(t, map[string]interface{}{
		"openapi": "3.0.0",
		"info":    map[string]interface{}{"title": "t", "version": "1"},
		"paths":   map[string]interface{}{},
	})
	dir := t.TempDir()
	seen := map[string]struct{}{}
	for _, name := range []string{"a.json", "b.json", "c.json"} {
		filePath, err := (&OpenAPIDownloader{}).Download(server.URL+"/"+name, dir, nil)
		require.NoError(t, err)
		seen[filePath] = struct{}{}
	}
	require.Len(t, seen, 3)
}

func TestOpenAPIDownloaderResolvesServersAgainstTheFinalURL(t *testing.T) {
	spec := map[string]interface{}{
		"openapi": "3.0.0",
		"info":    map[string]interface{}{"title": "t", "version": "1"},
		"servers": []interface{}{map[string]interface{}{"url": "/v1"}},
		"paths":   map[string]interface{}{},
	}
	final := serveSpec(t, spec)
	noServers := serveSpec(t, map[string]interface{}{
		"openapi": "3.0.0",
		"info":    map[string]interface{}{"title": "t", "version": "1"},
		"paths":   map[string]interface{}{},
	})
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target := final.URL
		if r.URL.Path == "/bare.json" {
			target = noServers.URL
		}
		http.Redirect(w, r, target+"/spec/openapi.json", http.StatusFound)
	}))
	t.Cleanup(redirect.Close)

	filePath, err := (&OpenAPIDownloader{}).Download(redirect.URL+"/openapi.json", t.TempDir(), nil)
	require.NoError(t, err)
	require.Equal(t, final.URL+"/v1", downloadedServers(t, filePath)[0].(map[string]interface{})["url"])

	filePath, err = (&OpenAPIDownloader{}).Download(redirect.URL+"/bare.json", t.TempDir(), nil)
	require.NoError(t, err)
	require.Equal(t, noServers.URL, downloadedServers(t, filePath)[0].(map[string]interface{})["url"])
}
