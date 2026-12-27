package offlinehttp //nolint:testpackage // it builds the unexported Request

import (
	"testing"
)

func requireScanned(t *testing.T, events int) {
	t.Helper()
	if events == 0 {
		t.Fatalf("the saved response was never scanned")
	}
}

// a HAR export keeps Transfer-Encoding: chunked and stores the body the server
// sent, already de-chunked. The response has to be scanned: without this it was
// dropped before any matcher ran, and a negative body matcher matched an empty
// body.
func TestOfflineHTTPReadsADeChunkedBody(t *testing.T) {
	raw := "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nTransfer-Encoding: chunked\r\n\r\n<html>admin-panel-marker</html>"

	results, events := runOffline(t, nil, wordsIn("body", "admin-panel-marker"), []byte(raw))

	requireScanned(t, events)
	if len(results) != 1 {
		t.Fatalf("a de-chunked saved body did not match: %d results", len(results))
	}
}

// the status of a de-chunked dump is reported too: the response is scanned, not
// silently skipped
func TestOfflineHTTPReportsTheStatusOfADeChunkedBody(t *testing.T) {
	raw := "HTTP/1.1 403 Forbidden\r\nContent-Type: text/html\r\nTransfer-Encoding: chunked\r\n\r\nforbidden"

	results, events := runOffline(t, nil, wordsIn("status_code", "403"), []byte(raw))

	requireScanned(t, events)
	if len(results) != 1 {
		t.Fatalf("the status of a de-chunked dump was not reported")
	}
}

// a dump that really holds chunk framing is still decoded by the parser
func TestOfflineHTTPStillReadsChunkFraming(t *testing.T) {
	raw := "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nTransfer-Encoding: chunked\r\n\r\n" +
		"d\r\nadmin-panel-m\r\n" + "5\r\narker\r\n" + "0\r\n\r\n"

	results, events := runOffline(t, nil, wordsIn("body", "admin-panel-marker"), []byte(raw))

	requireScanned(t, events)
	if len(results) != 1 {
		t.Fatalf("a chunk-framed saved body was not decoded")
	}
}

// the same dump behind its request
func TestOfflineHTTPReadsADeChunkedBodyBehindARequest(t *testing.T) {
	raw := "GET /admin HTTP/1.1\r\nHost: example.com\r\n\r\n" +
		"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nTransfer-Encoding: chunked\r\n\r\n<html>admin-panel-marker</html>"

	results, events := runOffline(t, nil, wordAndExtract("admin-panel-marker"), []byte(raw))

	requireScanned(t, events)
	if len(results) != 1 {
		t.Fatalf("a de-chunked body behind its request did not match")
	}
}
