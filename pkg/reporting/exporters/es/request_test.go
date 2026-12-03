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
)

func TestExporterURLBracketsIPv6(t *testing.T) {
	opts := types.DefaultOptions()
	opts.SetExecutionID("es-ipv6-url")
	require.NoError(t, protocolstate.Init(opts))
	defer protocolstate.Close(opts.ExecutionId)

	base := Options{Username: "elastic", Password: "secret", IndexName: "nuclei", ExecutionId: opts.ExecutionId}

	withPort := base
	withPort.IP, withPort.Port = "::1", 9200
	e, err := New(&withPort)
	require.NoError(t, err)
	require.Equal(t, "http://[::1]:9200/nuclei/_doc", e.url)

	noPort := base
	noPort.IP = "2001:db8::1"
	e, err = New(&noPort)
	require.NoError(t, err)
	require.Equal(t, "http://[2001:db8::1]/nuclei/_doc", e.url)

	bracketed := base
	bracketed.Host, bracketed.Port = "[::1]", 9200
	e, err = New(&bracketed)
	require.NoError(t, err)
	require.Equal(t, "http://[::1]:9200/nuclei/_doc", e.url, "an already bracketed host must not be bracketed twice")

	bracketedNoPort := base
	bracketedNoPort.Host = "[::1]"
	e, err = New(&bracketedNoPort)
	require.NoError(t, err)
	require.Equal(t, "http://[::1]/nuclei/_doc", e.url, "brackets are kept when there is no separate port")

	zone := base
	zone.Host = "[fe80::1%25eth0]"
	e, err = New(&zone)
	require.NoError(t, err)
	require.Equal(t, "http://[fe80::1%25eth0]/nuclei/_doc", e.url, "a bracketed host with a zone identifier is kept as is")

	mapped := base
	mapped.IP = "::ffff:127.0.0.1"
	e, err = New(&mapped)
	require.NoError(t, err)
	require.Equal(t, "http://[::ffff:127.0.0.1]/nuclei/_doc", e.url)

	hostPort := base
	hostPort.Host = "es.local:9200"
	e, err = New(&hostPort)
	require.NoError(t, err)
	require.Equal(t, "http://es.local:9200/nuclei/_doc", e.url, "a host that carries its own port is left alone")

	v4 := base
	v4.IP, v4.Port = "192.0.2.1", 9200
	e, err = New(&v4)
	require.NoError(t, err)
	require.Equal(t, "http://192.0.2.1:9200/nuclei/_doc", e.url)
}

func TestExportSendsContentLength(t *testing.T) {
	var contentLength int64
	var chunked bool
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		contentLength = r.ContentLength
		chunked = len(r.TransferEncoding) > 0
		body, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()
	host, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	require.NoError(t, err)
	p, err := strconv.Atoi(port)
	require.NoError(t, err)

	opts := types.DefaultOptions()
	opts.SetExecutionID("es-content-length")
	require.NoError(t, protocolstate.Init(opts))
	defer protocolstate.Close(opts.ExecutionId)

	e, err := New(&Options{IP: host, Port: p, Username: "elastic", Password: "secret", IndexName: "nuclei", ExecutionId: opts.ExecutionId})
	require.NoError(t, err)
	require.NoError(t, e.Export(&output.ResultEvent{TemplateID: "t"}))

	require.False(t, chunked, "the event was sent with chunked transfer encoding")
	require.Equal(t, int64(len(body)), contentLength)
	require.Positive(t, contentLength)
}
