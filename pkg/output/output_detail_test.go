package output

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/utils/json"
)

type bufferCloser struct{ bytes.Buffer }

func (b *bufferCloser) Close() error { return nil }

func TestRequestWithDetailWritesTheDetail(t *testing.T) {
	trace := &bufferCloser{}
	w := &StandardWriter{traceFile: trace}
	sentAt := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)

	LogRequest(w, "t.yaml", "https://example.com/a", "http", &RequestDetail{
		Method: "GET", StatusCode: 403, ResponseBytes: 12, Duration: 1500 * time.Millisecond, SentAt: sentAt, Stopped: "challenge",
	}, nil)

	var got map[string]interface{}
	require.NoError(t, json.Unmarshal(trace.Bytes(), &got))
	require.Equal(t, "GET", got["method"])
	require.EqualValues(t, 403, got["status_code"])
	require.EqualValues(t, 12, got["response_bytes"])
	require.EqualValues(t, 1500, got["duration_ms"])
	require.Equal(t, "2026-12-20T10:00:00Z", got["sent_at"])
	require.Equal(t, "challenge", got["stopped"])
	require.Equal(t, "example.com:443", got["address"])
	for _, key := range []string{"final_url", "final_method", "served_from"} {
		require.NotContains(t, got, key, "written only when set")
	}
}

func TestRequestWithDetailWritesWhereTheResponseCameFrom(t *testing.T) {
	trace := &bufferCloser{}
	w := &StandardWriter{traceFile: trace}

	LogRequest(w, "t.yaml", "https://example.com/submit", "http", &RequestDetail{
		Method: "POST", StatusCode: 200, ResponseBytes: 4,
		FinalURL: "https://example.com/home", FinalMethod: "GET", ServedFrom: "shared",
	}, nil)

	var got map[string]interface{}
	require.NoError(t, json.Unmarshal(trace.Bytes(), &got))
	require.Equal(t, "https://example.com/home", got["final_url"])
	require.Equal(t, "GET", got["final_method"])
	require.Equal(t, "shared", got["served_from"])
	require.NotContains(t, got, "sent_at", "a response served from elsewhere has no send time")
}

func TestRequestWithDetailWithoutResponse(t *testing.T) {
	trace := &bufferCloser{}
	w := &StandardWriter{traceFile: trace}

	sentAt := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)

	// A failed send: the request was attempted, and timed until it failed.
	LogRequest(w, "t.yaml", "https://example.com/a", "http", &RequestDetail{
		Method: "GET", ResponseBytes: -1, Duration: 10 * time.Second, SentAt: sentAt,
	}, errors.New("dial tcp: timeout"))

	var got map[string]interface{}
	require.NoError(t, json.Unmarshal(trace.Bytes(), &got))
	require.Equal(t, "GET", got["method"], "the line names the request that failed")
	require.EqualValues(t, 10000, got["duration_ms"], "the time until it failed")
	require.Equal(t, "2026-12-20T10:00:00Z", got["sent_at"])
	require.NotContains(t, got, "status_code")
	require.NotContains(t, got, "response_bytes")
	require.NotContains(t, got, "stopped")
}

func TestRequestWithDetailLeavesOutADurationNeverTimed(t *testing.T) {
	trace := &bufferCloser{}
	w := &StandardWriter{traceFile: trace}

	// A project-file replay: no exchange, so nothing was timed.
	LogRequest(w, "t.yaml", "https://example.com/a", "http", &RequestDetail{
		Method: "GET", StatusCode: 200, ResponseBytes: 4, ServedFrom: "project",
	}, nil)

	var got map[string]interface{}
	require.NoError(t, json.Unmarshal(trace.Bytes(), &got))
	require.NotContains(t, got, "duration_ms", "no exchange, no duration")
	require.NotContains(t, got, "sent_at")
	require.Equal(t, "project", got["served_from"])
}

func TestRequestWithoutDetailIsUnchanged(t *testing.T) {
	trace := &bufferCloser{}
	w := &StandardWriter{traceFile: trace}

	LogRequest(w, "t.yaml", "https://example.com/a", "http", nil, nil)

	var got map[string]interface{}
	require.NoError(t, json.Unmarshal(trace.Bytes(), &got))
	for _, key := range []string{"method", "status_code", "response_bytes", "duration_ms", "sent_at", "final_url", "final_method", "served_from", "stopped"} {
		require.NotContains(t, got, key)
	}
}

func TestMultiWriterForwardsTheDetail(t *testing.T) {
	first, second := &bufferCloser{}, &bufferCloser{}
	mw := NewMultiWriter(&StandardWriter{traceFile: first}, &StandardWriter{traceFile: second})

	LogRequest(mw, "t.yaml", "https://example.com/a", "http", &RequestDetail{Method: "HEAD", StatusCode: 200, ResponseBytes: 0}, nil)

	for _, trace := range []*bufferCloser{first, second} {
		var got map[string]interface{}
		require.NoError(t, json.Unmarshal(trace.Bytes(), &got))
		require.Equal(t, "HEAD", got["method"])
		require.EqualValues(t, 0, got["response_bytes"])
	}
}
