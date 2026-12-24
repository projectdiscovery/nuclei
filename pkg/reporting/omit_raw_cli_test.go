package reporting

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting/exporters/es"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting/exporters/splunk"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

// -or is a command line flag, and the splunk and elasticsearch exporters are
// configured in the report config file, so the flag has to reach them through
// the reporting options or the command line route keeps sending raw traffic.
func TestCommandLineOmitRawReachesSplunkExporter(t *testing.T) {
	var posted []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		posted, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	host, port := hostPort(t, server.URL)

	client, err := New(&Options{
		OmitRaw:     true,
		ExecutionId: executionID(t),
		SplunkExporter: &splunk.Options{
			Host:      host,
			Port:      port,
			Token:     "token",
			IndexName: "nuclei",
		},
	}, "", true)
	require.NoError(t, err)
	require.NoError(t, client.CreateIssue(rawEvent()))
	_ = client.Close()

	require.NotEmpty(t, posted, "the exporter must have sent the event")
	require.NotContains(t, string(posted), "GET / HTTP/1.1", "the raw request must not reach the endpoint with -or")
	require.NotContains(t, string(posted), "HTTP/1.1 200 OK", "the raw response must not reach the endpoint with -or")
}

func TestCommandLineOmitRawReachesElasticsearchExporter(t *testing.T) {
	var posted []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		posted, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	host, port := hostPort(t, server.URL)

	client, err := New(&Options{
		OmitRaw:     true,
		ExecutionId: executionID(t),
		ElasticsearchExporter: &es.Options{
			Host:      host,
			Port:      port,
			Username:  "user",
			Password:  "pass",
			IndexName: "nuclei",
		},
	}, "", true)
	require.NoError(t, err)
	require.NoError(t, client.CreateIssue(rawEvent()))
	_ = client.Close()

	require.NotEmpty(t, posted, "the exporter must have sent the event")
	require.NotContains(t, string(posted), "GET / HTTP/1.1", "the raw request must not reach the endpoint with -or")
	require.NotContains(t, string(posted), "HTTP/1.1 200 OK", "the raw response must not reach the endpoint with -or")
}

// executionID initialises the dialers the exporters dial through, the way the
// runner does before it builds the reporting client.
func executionID(t *testing.T) string {
	t.Helper()
	options := types.DefaultOptions()
	options.SetExecutionID(t.Name())
	require.NoError(t, protocolstate.Init(options))
	t.Cleanup(func() { protocolstate.Close(options.ExecutionId) })
	return options.ExecutionId
}

func rawEvent() *output.ResultEvent {
	return &output.ResultEvent{
		TemplateID:  "test-template",
		Matched:     "https://example.com/admin",
		Host:        "example.com",
		Type:        "http",
		Request:     "GET / HTTP/1.1\r\nHost: example.com\r\nCookie: session=secret\r\n\r\n",
		Response:    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nhello",
		CURLCommand: "curl -H 'Cookie: session=secret' https://example.com/",
	}
}

func hostPort(t *testing.T, rawURL string) (string, int) {
	t.Helper()
	host, portString, err := net.SplitHostPort(strings.TrimPrefix(rawURL, "http://"))
	require.NoError(t, err)
	port, err := strconv.Atoi(portString)
	require.NoError(t, err)
	return host, port
}
