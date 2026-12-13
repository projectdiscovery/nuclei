package mongo

import (
	"sync"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/stretchr/testify/require"
)

func TestOmitRawDropsTheCurlCommand(t *testing.T) {
	event := &output.ResultEvent{TemplateID: "x", Request: "GET /", Response: "r", CURLCommand: "curl -H 'Authorization: Bearer SECRET' http://h/"}
	exporter := &Exporter{mutex: &sync.Mutex{}, options: &Options{OmitRaw: true}}
	require.NoError(t, exporter.Export(event))
	require.Len(t, exporter.rows, 1)
	require.Empty(t, exporter.rows[0].Request)
	require.Empty(t, exporter.rows[0].CURLCommand)
	require.Contains(t, event.CURLCommand, "SECRET", "the shared event must stay untouched")
}
