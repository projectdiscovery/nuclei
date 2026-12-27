package offlinehttp //nolint:testpackage // it builds the unexported Request

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httputil"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/extractors"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

// gzippedBody returns body compressed the way a server compresses it. The body
// is long and repetitive on purpose: a short input can be stored uncompressed
// inside the gzip stream, which would make a test pass on the literal text
// without anything having decoded it.
func gzippedBody(t *testing.T, body string) []byte {
	t.Helper()

	var buf bytes.Buffer
	writer := gzip.NewWriter(&buf)
	_, err := writer.Write([]byte(body))
	require.NoError(t, err)
	require.NoError(t, writer.Close())
	require.Less(t, buf.Len(), len(body), "the test body did not compress")
	return buf.Bytes()
}

// offlineResponse is a long, repetitive html body with one distinctive marker.
func offlineResponse() string {
	return "<html><body>" + strings.Repeat("<p>filler text so the stream really compresses</p>", 200) +
		"<span>offline-marker-value</span></body></html>"
}

// runOffline executes request against a saved response file and returns the
// results it produced and how many times the scan reported an event. A scan
// that failed before matching reports no event either, so a test that only
// counts results cannot tell a non-match from a file that was never scanned.
func runOffline(t *testing.T, options *types.Options, ops *operators.Operators, raw []byte) ([]*output.ResultEvent, int) {
	t.Helper()

	if options == nil {
		options = testutils.DefaultOptions.Copy()
	}
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	request := &Request{}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   "offline-gzip",
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Info}, Name: "test"},
	})
	require.NoError(t, ops.Compile())
	executerOpts.Operators = []*operators.Operators{ops}
	require.NoError(t, request.Compile(executerOpts))

	path := filepath.Join(t.TempDir(), "response.txt")
	require.NoError(t, os.WriteFile(path, raw, 0o600))

	progress := &countingProgress{Progress: executerOpts.Progress}
	executerOpts.Progress = progress

	var results []*output.ResultEvent
	events := 0
	require.NoError(t, request.ExecuteWithResults(contextargs.NewWithInput(t.Context(), path), nil, nil, func(event *output.InternalWrappedEvent) {
		events++
		results = append(results, event.Results...)
	}))
	// The file branch logs a failed input and returns nil, so a scan that failed
	// before matching looks exactly like a non-match. Counting the failed
	// requests is what tells the two apart.
	require.Zero(t, progress.failed.Load(), "the saved response failed to scan, so a non-match here means nothing")
	return results, events
}

// wordAndExtract matches a body word and extracts it, so a test can see both
// that the response matched and what the body part held.
func wordAndExtract(word string) *operators.Operators {
	return &operators.Operators{
		Matchers: []*matchers.Matcher{{
			Part:  "body",
			Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
			Words: []string{word},
		}},
		Extractors: []*extractors.Extractor{{
			Part:  "body",
			Type:  extractors.ExtractorTypeHolder{ExtractorType: extractors.RegexExtractor},
			Regex: []string{`offline-[a-z-]+`},
		}},
	}
}

// wordsIn matches a word in one part of the response.
func wordsIn(part, word string) *operators.Operators {
	return &operators.Operators{Matchers: []*matchers.Matcher{{
		Part:  part,
		Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
		Words: []string{word},
	}}}
}

// gzipDump builds a saved response whose body is compressed and whose headers
// are the ones a server would have sent.
func gzipDump(t *testing.T, body string, extraHeaders ...string) []byte {
	t.Helper()

	compressed := gzippedBody(t, body)
	header := "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: gzip\r\n"
	for _, line := range extraHeaders {
		header += line + "\r\n"
	}
	return []byte(fmt.Sprintf("%sContent-Length: %d\r\n\r\n%s", header, len(compressed), compressed))
}

// TestOfflineHTTPMatchesAGzippedSavedBody covers the response a proxy or a
// browser saves: the bytes are the ones the server sent, so the body on disk is
// still gzip-compressed while the same response read live arrives decoded. The
// template has to match and extract from the saved copy the way it does live.
func TestOfflineHTTPMatchesAGzippedSavedBody(t *testing.T) {
	results, events := runOffline(t, nil, wordAndExtract("offline-marker-value"), gzipDump(t, offlineResponse()))

	require.Equal(t, 1, events, "the saved response was never scanned")
	require.Len(t, results, 1, "a gzip-compressed saved body did not match the word a live response matches")
	require.Equal(t, []string{"offline-marker-value"}, results[0].ExtractedResults, "the body part did not hold the decoded body")
}

// TestOfflineHTTPReportsADecodedBodyWithoutTheEncodingHeader covers the header
// part: the transport reports a decompressed response without Content-Encoding
// and Content-Length, so a template that matches on them has to see the same
// thing offline as live.
func TestOfflineHTTPReportsADecodedBodyWithoutTheEncodingHeader(t *testing.T) {
	raw := gzipDump(t, offlineResponse())

	for _, word := range []string{"Content-Encoding", "Content-Length", "gzip"} {
		results, events := runOffline(t, nil, wordsIn("header", word), raw)
		require.Equal(t, 1, events, "the saved response was never scanned")
		require.Empty(t, results, "the header part still carried %q on a decoded body", word)
	}
}

// TestOfflineHTTPResponsePartHasNoContentLength covers the whole response text a
// template can match: the dump of a decoded response must not grow a
// Content-Length the server never sent, which is what the transport produces.
func TestOfflineHTTPResponsePartHasNoContentLength(t *testing.T) {
	results, events := runOffline(t, nil, wordsIn("response", "Content-Length"), gzipDump(t, offlineResponse()))

	require.Equal(t, 1, events, "the saved response was never scanned")
	require.Empty(t, results, "the response part carried a Content-Length for a decoded body")
}

// TestOfflineHTTPMatchesAGzippedBodyWithoutAContentLength covers a dump whose
// Content-Length was dropped, which a rewriting proxy leaves behind: the body
// runs to the end of the file and still has to be decoded.
func TestOfflineHTTPMatchesAGzippedBodyWithoutAContentLength(t *testing.T) {
	compressed := gzippedBody(t, offlineResponse())
	raw := "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: gzip\r\n\r\n" + string(compressed)

	results, events := runOffline(t, nil, wordAndExtract("offline-marker-value"), []byte(raw))

	require.Equal(t, 1, events, "the saved response was never scanned")
	require.Len(t, results, 1, "a gzip-compressed saved body without a Content-Length did not match")
}

// TestOfflineHTTPMatchesAGzippedBodyInARequestResponsePair covers the other
// shape a dump takes: the request first, then its response.
func TestOfflineHTTPMatchesAGzippedBodyInARequestResponsePair(t *testing.T) {
	compressed := gzippedBody(t, offlineResponse())
	raw := "GET /page HTTP/1.1\r\nHost: example.com\r\n\r\n" +
		fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n%s", len(compressed), compressed)

	results, events := runOffline(t, nil, wordAndExtract("offline-marker-value"), []byte(raw))

	require.Equal(t, 1, events, "the saved response was never scanned")
	require.Len(t, results, 1, "a gzip-compressed response behind its request did not match")
}

// TestOfflineHTTPKeepsATruncatedGzipBodyAsItIs covers a dump cut short inside
// its own gzip stream: the stream decodes partly and then fails. The bytes that
// are there are kept, so the response is still scanned - a status matcher still
// matches - and the body holds no decoded text.
func TestOfflineHTTPKeepsATruncatedGzipBodyAsItIs(t *testing.T) {
	compressed := gzippedBody(t, offlineResponse())
	truncated := compressed[:len(compressed)/2]
	raw := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n%s", len(truncated), truncated)

	results, events := runOffline(t, nil, wordAndExtract("offline-marker-value"), []byte(raw))
	require.Equal(t, 1, events, "a truncated dump was not scanned at all")
	require.Empty(t, results, "a truncated gzip body matched as if it had decoded")

	// the bytes the stream decoded before it failed are not the body: a body kept
	// half-decoded would carry the page's own text, which is what this checks
	half, halfEvents := runOffline(t, nil, wordsIn("body", "filler text"), []byte(raw))
	require.Equal(t, 1, halfEvents, "a truncated dump was not scanned at all")
	require.Empty(t, half, "a truncated stream was scanned with its half-decoded body")

	status, statusEvents := runOffline(t, nil, wordsIn("status_code", "200"), []byte(raw))
	require.Equal(t, 1, statusEvents, "a truncated dump was not scanned at all")
	require.Len(t, status, 1, "a truncated dump lost its status line")
}

// TestOfflineHTTPKeepsADumpCutShortOfItsContentLength covers the usual damaged
// dump: the stream is cut and the header still names the full length, so reading
// the body fails. The response has to be scanned with the bytes that are there
// instead of failing on the length it declared.
func TestOfflineHTTPKeepsADumpCutShortOfItsContentLength(t *testing.T) {
	compressed := gzippedBody(t, offlineResponse())
	truncated := compressed[:len(compressed)/2]
	raw := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n%s", len(compressed), truncated)

	results, events := runOffline(t, nil, wordsIn("status_code", "200"), []byte(raw))

	require.Equal(t, 1, events, "a dump cut short of its declared length was not scanned at all")
	require.Len(t, results, 1, "a dump cut short of its declared length lost its status line")
}

// TestOfflineHTTPDecodesAStreamWithTrailingBytes covers a gzip stream followed
// by stray bytes - a trailing CRLF, a second member - which a dump written by a
// tool that appends a newline has. The first member is the body, so it decodes.
func TestOfflineHTTPDecodesAStreamWithTrailingBytes(t *testing.T) {
	compressed := gzippedBody(t, offlineResponse())
	raw := "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: gzip\r\n\r\n" + string(compressed) + "\r\n"

	results, events := runOffline(t, nil, wordAndExtract("offline-marker-value"), []byte(raw))

	require.Equal(t, 1, events, "the saved response was never scanned")
	require.Len(t, results, 1, "a gzip stream with trailing bytes did not decode its first member")
}

// TestOfflineHTTPLeavesTwoEncodingLinesAlone covers a response that names gzip
// twice: two header lines are two encoding layers, so the body is left as it
// was read, as the transport leaves it.
func TestOfflineHTTPLeavesTwoEncodingLinesAlone(t *testing.T) {
	compressed := gzippedBody(t, offlineResponse())
	raw := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n%s", len(compressed), compressed)

	results, events := runOffline(t, nil, wordAndExtract("offline-marker-value"), []byte(raw))

	require.Equal(t, 1, events, "the saved response was never scanned")
	require.Empty(t, results, "a body with two encoding layers was decoded once and matched")
}

// TestOfflineHTTPCapsTheDecodedBody covers the size of the decoded body: a
// small compressed body can expand far past the file that holds it, so the read
// stops at the scan's limit and keeps the prefix.
func TestOfflineHTTPCapsTheDecodedBody(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.ResponseReadSize = 4 * 1024

	results, events := runOffline(t, options, wordAndExtract("offline-marker-value"), gzipDump(t, offlineResponse()))
	require.Equal(t, 1, events, "the saved response was never scanned")
	require.Empty(t, results, "a body past the scan's read limit matched on text beyond it")

	// the prefix is what the scan reads, so text from the start of the page is
	// still there: a body dropped past the limit, or not decoded at all, fails
	// here as well as above
	prefix, prefixEvents := runOffline(t, options, wordsIn("body", "filler text"), gzipDump(t, offlineResponse()))
	require.Equal(t, 1, prefixEvents, "the saved response was never scanned")
	require.Len(t, prefix, 1, "the decoded prefix was not kept up to the read limit")
}

// TestOfflineHTTPKeepsAnotherEncodingAsItIs covers the encodings the transport
// does not decode on its own: they stay as they were read, offline as live.
func TestOfflineHTTPKeepsAnotherEncodingAsItIs(t *testing.T) {
	raw := "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: br\r\nContent-Length: 25\r\n\r\n" + "offline-marker-value-here"

	results, events := runOffline(t, nil, wordAndExtract("offline-marker-value"), []byte(raw))
	require.Equal(t, 1, events, "the saved response was never scanned")
	require.Len(t, results, 1, "an untouched body lost its text")

	header, headerEvents := runOffline(t, nil, wordsIn("header", "Content-Encoding"), []byte(raw))
	require.Equal(t, 1, headerEvents, "the saved response was never scanned")
	require.Len(t, header, 1, "an encoding that is not decoded lost its header")
}

// a body may be several gzip members, and a live scan decodes all of them: the
// marker in the second member has to be found
func TestOfflineHTTPDecodesEveryGzipMember(t *testing.T) {
	first := gzippedBody(t, strings.Repeat("<p>first member filler text</p>", 200))
	second := gzippedBody(t, strings.Repeat("<p>second member filler text</p>", 100)+"<span>offline-marker-value</span>")
	body := append(append([]byte{}, first...), second...)
	raw := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n%s", len(body), body)

	results, events := runOffline(t, nil, wordsIn("body", "offline-marker-value"), []byte(raw))

	require.Equal(t, 1, events, "the saved response was never scanned")
	require.Len(t, results, 1, "a gzip body of several members lost the members after the first")
}

// TestOfflineHTTPKeepsEveryMemberBeforeTrailingBytes covers a multi-member body
// whose stream is followed by the stray bytes a tool appended. The members are
// all there before those bytes, so all of them are the body: reading the stream
// as one multistream and falling back to the first member loses every member
// after it, and a matcher for text in the second member finds nothing.
func TestOfflineHTTPKeepsEveryMemberBeforeTrailingBytes(t *testing.T) {
	first := gzippedBody(t, strings.Repeat("<p>first member filler text</p>", 100))
	second := gzippedBody(t, strings.Repeat("<p>second member filler text</p>", 100)+"<span>offline-marker-value</span>")
	raw := "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: gzip\r\n\r\n" +
		string(first) + string(second) + "\r\n"

	results, events := runOffline(t, nil, wordAndExtract("offline-marker-value"), []byte(raw))

	require.Equal(t, 1, events, "the saved response was never scanned")
	require.Len(t, results, 1, "a member after the first was dropped because of the trailing bytes")
}

// TestOfflineHTTPDecodesABodyAtTheLargestReadLimit covers a scan whose read
// limit is the largest int64. The decoder asks for one byte past the limit to
// tell a body that fits from one that does not, and at that value the addition
// wraps: the reader then returns no bytes and a body that was there is lost.
func TestOfflineHTTPDecodesABodyAtTheLargestReadLimit(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.ResponseReadSize = math.MaxInt

	results, events := runOffline(t, options, wordAndExtract("offline-marker-value"), gzipDump(t, offlineResponse()))

	require.Equal(t, 1, events, "the saved response was never scanned")
	require.Len(t, results, 1, "a read limit at the largest int64 lost the body")
}

// TestOfflineHTTPKeepsTheDeclaredLengthWithTheBytes covers a dump cut short of
// the length it declares. The response is told the length of the bytes that are
// there, so the Content-Length header has to follow: left at the declared
// length, a header matcher reports a length the response no longer has while
// content_length reports the real one.
func TestOfflineHTTPKeepsTheDeclaredLengthWithTheBytes(t *testing.T) {
	compressed := gzippedBody(t, offlineResponse())
	truncated := compressed[:len(compressed)/2]
	resp := &http.Response{
		Header: http.Header{
			"Content-Encoding": []string{"gzip"},
			"Content-Length":   []string{strconv.Itoa(len(compressed))},
		},
		Body:          io.NopCloser(bytes.NewReader(truncated)),
		ContentLength: int64(len(compressed)),
	}

	decodeSavedBody(resp, 0)

	require.Equal(t, int64(len(truncated)), resp.ContentLength)
	require.Equal(t, strconv.Itoa(len(truncated)), resp.Header.Get("Content-Length"),
		"the header kept a length the response no longer has")
	kept, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, truncated, kept, "the bytes that are there have to be kept")
}

// TestOfflineHTTPDecodesADechunkedGzipDump covers a capture that keeps the
// chunked header but stores the body the server sent, already de-chunked and
// still gzip-compressed, which is what a HAR export writes. The de-chunk repair
// restores the body and the decoder runs on it, so a body matcher finds what a
// live scan finds instead of an empty body.
func TestOfflineHTTPDecodesADechunkedGzipDump(t *testing.T) {
	compressed := gzippedBody(t, offlineResponse())
	raw := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nTransfer-Encoding: chunked\r\nContent-Encoding: gzip\r\n\r\n%s", compressed)

	results, events := runOffline(t, nil, wordAndExtract("offline-marker-value"), []byte(raw))

	require.Equal(t, 1, events, "the saved response was never scanned")
	require.Len(t, results, 1, "a de-chunked gzip body did not decode")
}

// TestOfflineHTTPKeepsAHeadResponsesDeclaredLength covers a saved HEAD response:
// it carries a Content-Encoding and the length of the body it would have sent,
// but no body. There is nothing to decode and nothing to correct, so the length
// the server declared stays.
func TestOfflineHTTPKeepsAHeadResponsesDeclaredLength(t *testing.T) {
	resp := &http.Response{
		Request: &http.Request{Method: http.MethodHead},
		Header: http.Header{
			"Content-Encoding": []string{"gzip"},
			"Content-Length":   []string{"123"},
		},
		Body:          io.NopCloser(bytes.NewReader(nil)),
		ContentLength: 123,
	}

	decodeSavedBody(resp, 0)

	require.Equal(t, int64(123), resp.ContentLength, "a response with no body keeps the length it declared")
	require.Equal(t, "123", resp.Header.Get("Content-Length"))
}

// TestTheHarnessFailsWhenTheInputDoesNotScan covers the harness itself: a file
// that cannot be read as a response is a failed request, not a non-match, and
// the harness has to say so.
func TestTheHarnessFailsWhenTheInputDoesNotScan(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	request := &Request{}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   "offline-broken-input",
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Info}, Name: "test"},
	})
	ops := wordsIn("body", "anything")
	require.NoError(t, ops.Compile())
	executerOpts.Operators = []*operators.Operators{ops}
	progress := &countingProgress{Progress: executerOpts.Progress}
	executerOpts.Progress = progress
	require.NoError(t, request.Compile(executerOpts))

	path := filepath.Join(t.TempDir(), "response.txt")
	require.NoError(t, os.WriteFile(path, []byte("this is not a saved response"), 0o600))

	require.NoError(t, request.ExecuteWithResults(contextargs.NewWithInput(t.Context(), path), nil, nil, func(*output.InternalWrappedEvent) {}))

	require.EqualValues(t, 1, progress.errors.Load(), "an input that could not be scanned has to count as an error")
	require.EqualValues(t, 0, progress.failed.Load(), "an input that could not be scanned is not a second request")
}

// TestOfflineHTTPScansADumpWithNoBody covers header-only dumps, such as the
// output of `curl -I`: the response declares a gzip body and a length, and
// carries neither. The length the server declared stays in the header, and the
// response is still dumped and scanned, so a status or header matcher runs.
func TestOfflineHTTPScansADumpWithNoBody(t *testing.T) {
	raw := []byte("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 123\r\nX-Answer: yes\r\n\r\n")

	results, events := runOffline(t, nil, wordsIn("header", "X-Answer: yes"), raw)

	require.Equal(t, 1, events, "a header-only dump was never scanned")
	require.Len(t, results, 1, "a header-only dump lost its header match")

	declared, declaredEvents := runOffline(t, nil, wordsIn("header", "Content-Length: 123"), raw)
	require.Equal(t, 1, declaredEvents, "a header-only dump was never scanned")
	require.Len(t, declared, 1, "the length the server declared was rewritten")

	zero, zeroEvents := runOffline(t, nil, wordsIn("header", "Content-Length: 0"), raw)
	require.Equal(t, 1, zeroEvents, "a header-only dump was never scanned")
	require.Empty(t, zero, "a header-only dump gained a zero length")
}

// TestOfflineHTTPKeepsADamagedGzipBodyWithoutContentLength covers a damaged
// gzip body that was close-delimited: it declared no length, so the response
// part must not invent one in the dump.
func TestOfflineHTTPKeepsADamagedGzipBodyWithoutContentLength(t *testing.T) {
	raw := []byte("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\nnot gzip")

	results, events := runOffline(t, nil, wordsIn("body", "not gzip"), raw)
	require.Equal(t, 1, events, "a damaged gzip dump was never scanned")
	require.Len(t, results, 1, "the bytes as read were not kept")

	length, lengthEvents := runOffline(t, nil, wordsIn("response", "Content-Length"), raw)
	require.Equal(t, 1, lengthEvents, "a damaged gzip dump was never scanned")
	require.Empty(t, length, "the response part gained a length the server never declared")
}

// TestOfflineHTTPKeepsADeclaredLengthOnANotModified covers a 304: net/http reads
// its length as zero whatever the header says, and the header is what the server
// sent, so it is not rewritten to the length net/http reports.
func TestOfflineHTTPKeepsADeclaredLengthOnANotModified(t *testing.T) {
	raw := []byte("HTTP/1.1 304 Not Modified\r\nContent-Encoding: gzip\r\nContent-Length: 133\r\n\r\n")

	results, events := runOffline(t, nil, wordsIn("header", "Content-Length: 133"), raw)

	require.Equal(t, 1, events, "a 304 was never scanned")
	require.Len(t, results, 1, "the length a 304 declared was rewritten")
}

// TestOfflineHTTPDecodesAnEmptyGzipBody covers a body that is a valid gzip stream
// of nothing: live, the transport decodes it to an empty body with no encoding
// left, so a matcher on the body or its length has to read the same here instead
// of the compressed bytes.
func TestOfflineHTTPDecodesAnEmptyGzipBody(t *testing.T) {
	var stream bytes.Buffer
	writer := gzip.NewWriter(&stream)
	require.NoError(t, writer.Close())
	compressed := stream.Bytes()

	resp := &http.Response{
		Header: http.Header{
			"Content-Encoding": []string{"gzip"},
			"Content-Length":   []string{strconv.Itoa(len(compressed))},
		},
		Body:          io.NopCloser(bytes.NewReader(compressed)),
		ContentLength: int64(len(compressed)),
	}

	decodeSavedBody(resp, 0)

	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Empty(t, body, "a body that decodes to nothing kept its compressed bytes")
	require.Empty(t, resp.Header.Get("Content-Encoding"), "the encoding header survived a decoded body")
	require.Equal(t, int64(-1), resp.ContentLength, "a decoded body states no length")
}

// TestTheRepairedResponsePartKeepsItsFramingHeader covers a de-chunked dump: the
// body is the server's, so the response part keeps Transfer-Encoding: chunked and
// states no Content-Length of its own, as the live response does not.
func TestTheRepairedResponsePartKeepsItsFramingHeader(t *testing.T) {
	raw := "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nadmin-panel-marker"

	resp, err := readResponseFromString(raw)
	require.NoError(t, err)
	require.Equal(t, []string{"chunked"}, resp.TransferEncoding)
	require.Equal(t, int64(-1), resp.ContentLength, "the repair invented a length")
	require.Empty(t, resp.Header.Get("Content-Length"), "the repair invented a length header")

	dump, err := httputil.DumpResponse(resp, true)
	require.NoError(t, err)
	require.Contains(t, string(dump), "Transfer-Encoding: chunked")
	require.NotContains(t, string(dump), "Content-Length:")
}

// TestOfflineHTTPDecodesABodyAtTheLargestReadLimitDirectly covers the int64
// boundary itself, which no scan can set on a 32-bit build: the decoder asks for
// one byte past the limit, and at that value the addition wraps.
func TestOfflineHTTPDecodesABodyAtTheLargestReadLimitDirectly(t *testing.T) {
	compressed := gzippedBody(t, offlineResponse())
	resp := &http.Response{
		Header: http.Header{
			"Content-Encoding": []string{"gzip"},
			"Content-Length":   []string{strconv.Itoa(len(compressed))},
		},
		Body:          io.NopCloser(bytes.NewReader(compressed)),
		ContentLength: int64(len(compressed)),
	}

	decodeSavedBody(resp, math.MaxInt64)

	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Contains(t, string(body), "offline-marker-value", "a read limit at the largest int64 lost the body")
}
