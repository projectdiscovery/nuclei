package http

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/utils/httpbody"
	"github.com/stretchr/testify/require"
)

// A fuzzed request gets its own client with its own cookie protection, and that
// protection runs from the client's request log hook. The pooled client's hook
// is the one that rewinds the body before a retry, so the fuzz hook has to chain
// it: replacing it left a retried cookie-fuzzed POST sending only the part of
// the body the failed attempt had not read, which is the shape dogancanbakir
// measured on a 2MB body.
func TestCookieFuzzedRequestResendsItsWholeBody(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer server.Close()

	request, client, config := cookieFuzzingClient(t, server.URL, false)

	// The fuzzed request carries the payload under test in its cookie field, and
	// the component keeps the field boundaries the jar rebuilds from.
	_, req := cookieMutation(t, server.URL, "session", "fuzz")
	req.Method = http.MethodPost
	payload := bytes.Repeat([]byte("a"), 4<<10)
	httpbody.Set(req, payload)

	fuzzed, err := request.preserveFuzzedCookies(client, config, server.URL, req.Request, []string{"session"})
	require.NoError(t, err)
	require.NotNil(t, fuzzed.RequestLogHook)

	// The attempt that failed read part of the body before the connection went.
	partial := make([]byte, 1024)
	_, err = io.ReadFull(req.Request.Body, partial)
	require.NoError(t, err)

	// The retry starts here, exactly as the client calls it.
	fuzzed.RequestLogHook(req.Request, 1)

	rest, err := io.ReadAll(req.Request.Body)
	require.NoError(t, err)
	require.Len(t, rest, len(payload), "a cookie-fuzzed retry has to resend the whole body")

	// The fuzz hook's own work still runs after the chained hook: the fuzzed
	// value is still the one on the request.
	require.Contains(t, req.Request.Header.Get("Cookie"), "session=fuzz")
}
