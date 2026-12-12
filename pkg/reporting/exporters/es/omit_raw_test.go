package es

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// omit-raw is the switch that keeps the raw request and response out of the
// destination. Every exporter that sends the event to a remote system has to
// honour it, or the switch is silently ignored and the raw traffic is shipped.
func TestExportOmitRawDropsRequestAndResponse(t *testing.T) {
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	host, portString, err := net.SplitHostPort(srv.Listener.Addr().String())
	require.NoError(t, err)
	port, err := strconv.Atoi(portString)
	require.NoError(t, err)

	opts := types.DefaultOptions()
	opts.SetExecutionID("es-omit-raw")
	require.NoError(t, protocolstate.Init(opts))
	defer protocolstate.Close(opts.ExecutionId)

	newExporter := func(t *testing.T, config string) *Exporter {
		t.Helper()
		var options Options
		require.NoError(t, yaml.Unmarshal([]byte(config), &options))
		options.Host, options.Port = host, port
		options.Username, options.Password, options.IndexName = "user", "pass", "main"
		options.ExecutionId = opts.ExecutionId
		exporter, err := New(&options)
		require.NoError(t, err)
		return exporter
	}

	event := &output.ResultEvent{
		TemplateID:  "t",
		Request:     "GET /admin HTTP/1.1",
		Response:    "HTTP/1.1 200 OK",
		CURLCommand: "curl -H 'Cookie: session=secret' https://example.com/admin",
	}

	body = nil
	require.NoError(t, newExporter(t, "omit-raw: true\n").Export(event))
	require.NotContains(t, string(body), "GET /admin HTTP/1.1", "the raw request is sent although omit-raw is set")
	require.NotContains(t, string(body), "HTTP/1.1 200 OK", "the raw response is sent although omit-raw is set")
	require.NotContains(t, string(body), "session=secret", "the curl command is sent although omit-raw is set")

	// the same event is still sent in full when the switch is off, and the
	// exporter is handed the same event as every other exporter, so the copy
	// must not clear it
	body = nil
	require.NoError(t, newExporter(t, "omit-raw: false\n").Export(event))
	require.Contains(t, string(body), "GET /admin HTTP/1.1")
	require.Equal(t, "GET /admin HTTP/1.1", event.Request, "the caller's event is left untouched")
}
