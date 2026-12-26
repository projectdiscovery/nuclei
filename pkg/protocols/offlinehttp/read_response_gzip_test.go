package offlinehttp //nolint:testpackage // it builds the unexported Request

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"os"
	"path/filepath"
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
)

// gzippedBody returns body compressed the way a server compresses it, and the
// compressed bytes. The body is long and repetitive on purpose: a short input
// can be stored uncompressed inside the gzip stream, which would make a test
// pass on the literal text without anything having decoded it.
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
// results it produced.
func runOffline(t *testing.T, ops *operators.Operators, raw []byte) []*output.ResultEvent {
	t.Helper()

	options := testutils.DefaultOptions.Copy()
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

	var results []*output.ResultEvent
	require.NoError(t, request.ExecuteWithResults(contextargs.NewWithInput(t.Context(), path), nil, nil, func(event *output.InternalWrappedEvent) {
		results = append(results, event.Results...)
	}))
	return results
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

// TestOfflineHTTPMatchesAGzippedSavedBody covers the response a proxy or a
// browser saves: the bytes are the ones the server sent, so the body on disk is
// still gzip-compressed while the same response read live arrives decoded. The
// template has to match and extract from the saved copy the way it does live.
func TestOfflineHTTPMatchesAGzippedSavedBody(t *testing.T) {
	body := offlineResponse()
	compressed := gzippedBody(t, body)
	raw := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n%s", len(compressed), compressed)

	results := runOffline(t, wordAndExtract("offline-marker-value"), []byte(raw))

	require.Len(t, results, 1, "a gzip-compressed saved body did not match the word a live response matches")
	require.Equal(t, []string{"offline-marker-value"}, results[0].ExtractedResults, "the body part did not hold the decoded body")
}

// TestOfflineHTTPReportsADecodedBodyWithoutTheEncodingHeader covers the header
// part: the transport reports a decompressed response without Content-Encoding
// and Content-Length, so a template that matches on them has to see the same
// thing offline as live.
func TestOfflineHTTPReportsADecodedBodyWithoutTheEncodingHeader(t *testing.T) {
	compressed := gzippedBody(t, offlineResponse())
	raw := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n%s", len(compressed), compressed)

	for _, word := range []string{"Content-Encoding", "gzip"} {
		ops := &operators.Operators{Matchers: []*matchers.Matcher{{
			Part:  "header",
			Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
			Words: []string{word},
		}}}
		results := runOffline(t, ops, []byte(raw))
		require.Empty(t, results, "the header part still carried %q on a decoded body", word)
	}
}

// TestOfflineHTTPMatchesAGzippedBodyWithoutAContentLength covers a dump whose
// Content-Length was dropped, which a rewriting proxy leaves behind: the body
// runs to the end of the file and still has to be decoded.
func TestOfflineHTTPMatchesAGzippedBodyWithoutAContentLength(t *testing.T) {
	compressed := gzippedBody(t, offlineResponse())
	raw := "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: gzip\r\n\r\n" + string(compressed)

	results := runOffline(t, wordAndExtract("offline-marker-value"), []byte(raw))

	require.Len(t, results, 1, "a gzip-compressed saved body without a Content-Length did not match")
}

// TestOfflineHTTPMatchesAGzippedBodyInARequestResponsePair covers the other
// shape a dump takes: the request first, then its response.
func TestOfflineHTTPMatchesAGzippedBodyInARequestResponsePair(t *testing.T) {
	compressed := gzippedBody(t, offlineResponse())
	raw := "GET /page HTTP/1.1\r\nHost: example.com\r\n\r\n" +
		fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n%s", len(compressed), compressed)

	results := runOffline(t, wordAndExtract("offline-marker-value"), []byte(raw))

	require.Len(t, results, 1, "a gzip-compressed response behind its request did not match")
}

// TestOfflineHTTPKeepsATruncatedGzipBodyAsItIs covers a dump cut short: the
// stream decodes partly and then fails. The bytes that are there are kept, so
// the scan reports no match and no error rather than a half-decoded body.
func TestOfflineHTTPKeepsATruncatedGzipBodyAsItIs(t *testing.T) {
	compressed := gzippedBody(t, offlineResponse())
	truncated := compressed[:len(compressed)/2]
	raw := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n%s", len(truncated), truncated)

	results := runOffline(t, wordAndExtract("offline-marker-value"), []byte(raw))

	require.Empty(t, results, "a truncated gzip body matched as if it had decoded")
}

// TestOfflineHTTPKeepsAnotherEncodingAsItIs covers the encodings the transport
// does not decode on its own: they stay as they were read, offline as live.
func TestOfflineHTTPKeepsAnotherEncodingAsItIs(t *testing.T) {
	raw := "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: br\r\nContent-Length: 25\r\n\r\n" + "offline-marker-value-here"

	results := runOffline(t, wordAndExtract("offline-marker-value"), []byte(raw))

	require.Len(t, results, 1, "an untouched body lost its text")
	headerOps := &operators.Operators{Matchers: []*matchers.Matcher{{
		Part:  "header",
		Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
		Words: []string{"Content-Encoding"},
	}}}
	require.Len(t, runOffline(t, headerOps, []byte(raw)), 1, "an encoding that is not decoded lost its header")
}
