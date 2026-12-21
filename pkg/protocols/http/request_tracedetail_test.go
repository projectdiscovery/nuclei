package http

import (
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
)

// detailWriter records the trace log lines of every request: with detail, and plain.
type detailWriter struct {
	*testutils.MockOutputWriter
	mu      sync.Mutex
	details []output.RequestDetail
	plain   int
}

func (w *detailWriter) Request(string, string, string, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.plain++
}

func (w *detailWriter) RequestWithDetail(_, _, _ string, detail *output.RequestDetail, _ error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.details = append(w.details, *detail)
}

// runThreeGets runs a template of three GETs against target and returns its
// trace log lines. Requests that get no response end with an error, which the
// trace log records and the test does not need.
func runThreeGets(t *testing.T, target string, detail bool) *detailWriter {
	t.Helper()
	options := testutils.DefaultOptions
	testutils.Init(options)
	previousDetail := options.TraceLogDetail
	options.TraceLogDetail = detail
	t.Cleanup(func() { options.TraceLogDetail = previousDetail })

	templateID := "three-gets"
	req := &Request{
		ID:     templateID,
		Method: HTTPMethodTypeHolder{MethodType: HTTPGet},
		Path:   []string{"{{BaseURL}}/a", "{{BaseURL}}/b", "{{BaseURL}}/c"},
	}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   templateID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	writer := &detailWriter{MockOutputWriter: testutils.NewMockOutputWriter(false)}
	executerOpts.Output = writer
	require.NoError(t, req.Compile(executerOpts))

	ctxArgs := contextargs.NewWithInput(context.Background(), target)
	_ = req.ExecuteWithResults(ctxArgs, make(output.InternalEvent), make(output.InternalEvent), func(*output.InternalWrappedEvent) {})
	return writer
}

func serve(t *testing.T, handler http.HandlerFunc) string {
	t.Helper()
	ts := httptest.NewServer(handler)
	t.Cleanup(ts.Close)
	return ts.URL
}

func TestTraceDetail(t *testing.T) {
	writer := runThreeGets(t, serve(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTeapot)
		_, _ = w.Write([]byte("12345"))
	}), true)

	require.Len(t, writer.details, 3, "one detail per request")
	require.Zero(t, writer.plain, "no plain line besides the detail")
	for _, detail := range writer.details {
		require.Equal(t, "GET", detail.Method)
		require.Equal(t, http.StatusTeapot, detail.StatusCode)
		require.Equal(t, 5, detail.ResponseBytes)
		require.False(t, detail.SentAt.IsZero())
	}
}

// A request that gets no response is logged with its detail: method and send
// time, no status, no size.
func TestTraceDetailWithoutResponse(t *testing.T) {
	ts := httptest.NewServer(http.NotFoundHandler())
	target := ts.URL
	ts.Close() // nothing listens: every request fails to connect

	writer := runThreeGets(t, target, true)

	require.Len(t, writer.details, 3, "one detail per request")
	require.Zero(t, writer.plain, "no plain line besides the detail")
	for _, detail := range writer.details {
		require.Equal(t, "GET", detail.Method)
		require.Zero(t, detail.StatusCode)
		require.Equal(t, -1, detail.ResponseBytes)
		require.False(t, detail.SentAt.IsZero())
		require.Positive(t, detail.Duration)
	}
}

// A response whose body cannot be read, here gzip with a wrong checksum, is
// logged with its status and no size.
func TestTraceDetailOnUnreadableBody(t *testing.T) {
	var compressed bytes.Buffer
	zw := gzip.NewWriter(&compressed)
	_, err := zw.Write([]byte("hello"))
	require.NoError(t, err)
	require.NoError(t, zw.Close())
	body := compressed.Bytes()
	body[len(body)-8] ^= 0xff // the CRC-32 in the trailer no longer matches

	var hits atomic.Int32
	writer := runThreeGets(t, serve(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Encoding", "gzip")
		w.WriteHeader(http.StatusTeapot)
		_, _ = w.Write(body)
	}), true)

	require.Positive(t, hits.Load())
	require.Len(t, writer.details, int(hits.Load()), "one detail per request")
	require.Zero(t, writer.plain, "no plain line besides the detail")
	for _, detail := range writer.details {
		require.Equal(t, "GET", detail.Method)
		require.Equal(t, http.StatusTeapot, detail.StatusCode)
		require.Equal(t, -1, detail.ResponseBytes)
		require.False(t, detail.SentAt.IsZero())
		require.Positive(t, detail.Duration)
	}
}

func TestTraceWithoutDetailIsUnchanged(t *testing.T) {
	writer := runThreeGets(t, serve(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}), false)

	require.Empty(t, writer.details)
	require.Equal(t, 3, writer.plain)
}
