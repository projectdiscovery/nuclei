package jsonexporter

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/stretchr/testify/require"
)

func TestOmitRawDropsTheCurlCommand(t *testing.T) {
	event := &output.ResultEvent{TemplateID: "x", Request: "GET /", Response: "r", CURLCommand: "curl -H 'Authorization: Bearer SECRET' http://h/"}
	for _, omit := range []bool{true, false} {
		path := filepath.Join(t.TempDir(), "out.json")
		exporter, err := New(&Options{File: path, OmitRaw: omit})
		require.NoError(t, err)
		require.NoError(t, exporter.Export(event))
		require.NoError(t, exporter.Close())
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		if omit {
			require.NotContains(t, string(data), "SECRET")
		} else {
			require.Contains(t, string(data), "SECRET")
		}
	}
	require.Contains(t, event.CURLCommand, "SECRET", "the shared event must stay untouched")
}
