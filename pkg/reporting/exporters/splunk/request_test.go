package splunk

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
)

func TestExportSendsContentLengthAndEscapedQuery(t *testing.T) {
	var contentLength int64
	var chunked bool
	var body []byte
	var query map[string][]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		contentLength = r.ContentLength
		chunked = len(r.TransferEncoding) > 0
		body, _ = io.ReadAll(r.Body)
		query = r.URL.Query()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	host, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	require.NoError(t, err)
	p, err := strconv.Atoi(port)
	require.NoError(t, err)

	opts := types.DefaultOptions()
	opts.SetExecutionID("splunk-request")
	require.NoError(t, protocolstate.Init(opts))
	defer protocolstate.Close(opts.ExecutionId)

	e, err := New(&Options{Host: host, Port: p, Token: "tok", IndexName: "main&sourcetype=evil index", ExecutionId: opts.ExecutionId})
	require.NoError(t, err)
	require.NoError(t, e.Export(&output.ResultEvent{TemplateID: "t"}))

	require.False(t, chunked, "the event was sent with chunked transfer encoding")
	require.Equal(t, int64(len(body)), contentLength)
	require.Positive(t, contentLength)

	require.Equal(t, []string{"main&sourcetype=evil index"}, query["index"], "the index name must stay one query value")
	require.Equal(t, []string{"nuclei:splunk-hec:exporter:json"}, query["sourcetype"])
}
