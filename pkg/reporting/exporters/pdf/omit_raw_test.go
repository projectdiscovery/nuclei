package pdf

import (
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/stretchr/testify/require"
)

func TestOmitRawDropsTheCurlCommand(t *testing.T) {
	event := &output.ResultEvent{TemplateID: "x", Request: "GET /", Response: "r", CURLCommand: "curl -H 'Authorization: Bearer SECRET' http://h/"}
	exporter, err := New(&Options{File: t.TempDir() + "/out.pdf", OmitRaw: true})
	require.NoError(t, err)
	require.NoError(t, exporter.Export(event))
	require.Len(t, exporter.results, 1)
	require.Empty(t, exporter.results[0].CURLCommand)
	require.Contains(t, event.CURLCommand, "SECRET", "the shared event must stay untouched")
}
