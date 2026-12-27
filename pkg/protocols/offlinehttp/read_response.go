package offlinehttp

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strings"
)

// noMinor matches a leading status-line protocol with no minor version, such
// as "HTTP/2 ". The go parser only accepts HTTP/X.Y.
var noMinor = regexp.MustCompile(`^HTTP/[0-9] `)

// errNotRequest marks data that does not start with an HTTP request, so the
// caller parses it as a bare response instead.
var errNotRequest = errors.New("not an http request")

// readResponseFromString reads one raw HTTP response. Data may be the response
// itself or a request followed by that response. A status line is recognized
// only where a response starts, never by searching the body for "HTTP/".
func readResponseFromString(data string) (*http.Response, error) {
	resp, err := readRequestResponse(data)
	if err == nil || !errors.Is(err, errNotRequest) {
		return resp, err
	}
	return readResponse(data, nil)
}

// readRequestResponse reads a raw HTTP request from the start of data and the
// response that follows it.
func readRequestResponse(data string) (*http.Response, error) {
	data = addMinorVersionToRequestLine(data)
	sr := strings.NewReader(data)
	br := bufio.NewReader(sr)
	// unread bytes are either still in sr or buffered in br
	unread := func() string { return data[len(data)-sr.Len()-br.Buffered():] }

	req, err := http.ReadRequest(br)
	if err != nil {
		return nil, errNotRequest
	}
	afterHeaders := unread()
	// the response follows the request body, so it has to be read first.
	// a dump that keeps Content-Length but drops the body is tried at the headers.
	if _, err := io.Copy(io.Discard, req.Body); err == nil {
		if resp, err := readResponse(unread(), req); err == nil {
			return resp, nil
		}
	}
	return readResponse(afterHeaders, req)
}

// maxInterimResponses bounds how many interim responses are skipped before the
// final one. Each skip copies the remainder of data.
const maxInterimResponses = 5

// readResponse reads a raw HTTP response whose status line starts data, after
// any leading blank lines. Interim responses such as 100 Continue are skipped,
// as the HTTP client does. The last interim response is returned when no final
// response follows it.
func readResponse(data string, req *http.Request) (*http.Response, error) {
	var lastInterim *http.Response
	for range maxInterimResponses + 1 {
		data = strings.TrimLeft(data, "\r\n")
		data = addMinorVersionToHTTP(data)
		sr := strings.NewReader(data)
		br := bufio.NewReader(sr)
		resp, err := http.ReadResponse(br, req)
		if err != nil {
			if lastInterim != nil {
				return lastInterim, nil
			}
			return nil, err
		}
		if !isInterimResponse(resp) {
			// The bytes after the header block, for a body the parser could not
			// read: see repairDechunkedBody.
			bodyStart := len(data) - sr.Len() - br.Buffered()
			if bodyStart < 0 || bodyStart > len(data) {
				bodyStart = len(data)
			}
			return repairDechunkedBody(resp, data[bodyStart:]), nil
		}
		if lastInterim != nil && lastInterim.Body != nil {
			_ = lastInterim.Body.Close()
		}
		lastInterim = resp
		data = data[len(data)-sr.Len()-br.Buffered():]
	}
	return lastInterim, nil
}

// isInterimResponse reports whether resp is an interim response, such as
// 100 Continue, that comes before the final response. 101 Switching Protocols
// is the response.
func isInterimResponse(resp *http.Response) bool {
	return resp != nil && resp.StatusCode >= 100 && resp.StatusCode <= 199 && resp.StatusCode != http.StatusSwitchingProtocols
}

// addMinorVersionToRequestLine inserts ".0" into the protocol of a request line
// that has no minor version, such as "GET / HTTP/2", the way Burp writes a pair
// saved from an HTTP/2 or HTTP/3 session. The go parser only accepts HTTP/X.Y in
// a request line, so without this the request is not recognized and the whole
// file is then read as a bare response and rejected. Only the protocol token
// changes, so the target, the headers and the body stay intact.
func addMinorVersionToRequestLine(data string) string {
	lineEnd := strings.IndexByte(data, '\n')
	if lineEnd < 0 {
		lineEnd = len(data)
	}
	// the protocol is the last field of the request line, and it is one digit:
	// the same rule the status line uses, so HTTP/10 and HTTP/2.0 are left alone
	line := strings.TrimSuffix(data[:lineEnd], "\r")
	_, proto, _ := strings.CutLast(line, " ")
	if len(proto) != len("HTTP/X") || !strings.HasPrefix(proto, "HTTP/") || proto[5] < '0' || proto[5] > '9' {
		return data
	}
	return data[:len(line)] + ".0" + data[len(line):]
}

// addMinorVersionToHTTP inserts ".0" into a leading protocol such as HTTP/2.
// Only those bytes change, so the reason phrase, headers, and body stay intact.
func addMinorVersionToHTTP(data string) string {
	if !noMinor.MatchString(data) {
		return data
	}
	const protoLen = len("HTTP/X")
	return data[:protoLen] + ".0" + data[protoLen:]
}

// repairDechunkedBody covers a dump that keeps the Transfer-Encoding: chunked
// header but stores the body the server sent, already de-chunked, which is what
// a HAR export writes. The parser reads such a body as chunk framing, fails on
// the first line, and hands back a response whose body cannot be read: without
// this the response is not scanned at all - not even by its status - and a
// negative body matcher reports a match on an empty body.
//
// A body that does read is left alone, so a dump that really holds chunk framing
// is still decoded by the parser.
func repairDechunkedBody(resp *http.Response, rawBody string) *http.Response {
	if resp == nil || resp.Body == nil || len(resp.TransferEncoding) == 0 {
		return resp
	}
	body, err := io.ReadAll(resp.Body)
	if err == nil {
		resp.Body = io.NopCloser(bytes.NewReader(body))
		return resp
	}
	_ = resp.Body.Close()

	resp.Body = io.NopCloser(strings.NewReader(rawBody))
	// The body is the server's, already de-chunked, and the dump's own framing
	// header says so. Keeping it is what a template matching Transfer-Encoding in
	// the response part reads on a live response, and the length stays unknown
	// because the framing is what states it, not a Content-Length the dump never
	// carried.
	resp.ContentLength = -1
	resp.Header.Del("Content-Length")
	return resp
}
