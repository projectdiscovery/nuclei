package output

import (
	"testing"

	"github.com/stretchr/testify/require"
)

const secretCurl = "curl -H 'Authorization: Bearer SECRET' http://h/"

func TestFormatJSONOmitRawDropsTheCurlCommand(t *testing.T) {
	event := &ResultEvent{TemplateID: "x", Request: "GET / HTTP/1.1\r\nAuthorization: Bearer SECRET", Response: "r", CURLCommand: secretCurl}

	w := &StandardWriter{json: true, jsonReqResp: false}
	data, err := w.formatJSON(event)
	require.NoError(t, err)
	require.NotContains(t, string(data), "SECRET")
	require.NotContains(t, string(data), "curl-command")
	// the event is shared with the exporters that run after the writer
	require.Equal(t, secretCurl, event.CURLCommand)
	require.NotEmpty(t, event.Request)

	w = &StandardWriter{json: true, jsonReqResp: true}
	data, err = w.formatJSON(event)
	require.NoError(t, err)
	require.Contains(t, string(data), "curl-command")
}
