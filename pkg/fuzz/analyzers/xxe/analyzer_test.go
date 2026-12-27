package xxe

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/fuzz"
	"github.com/projectdiscovery/nuclei/v3/pkg/fuzz/analyzers"
	"github.com/projectdiscovery/nuclei/v3/pkg/fuzz/component"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

func TestAnalyzerRegistered(t *testing.T) {
	require.NotNil(t, analyzers.GetAnalyzer("xxe"))
	require.Equal(t, "xxe", (&Analyzer{}).Name())
}

// a response that carries the contents of the file the entity asked for is the
// proof: the parser resolved the entity and read the file
func TestMatchXXEFileContents(t *testing.T) {
	evidence, matched := MatchXXE("r\nroot:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n")
	require.True(t, matched)
	require.Contains(t, evidence, "local file")
}

// a parser that tried and failed to load the entity says so in its error, which
// is proof the declaration was resolved rather than rejected
func TestMatchXXEParserError(t *testing.T) {
	evidence, matched := MatchXXE("warning: failed to load external entity \"file:///etc/passwd\"\n")
	require.True(t, matched)
	require.Contains(t, evidence, "parser reported")
}

// an application that writes the document it was sent back to the page has not
// resolved anything, and must not be reported
func TestMatchXXEDoesNotMatchAReflectedPayload(t *testing.T) {
	for _, body := range []string{
		`<?xml version="1.0"?><!DOCTYPE r [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><r>&xxe;</r>`,
		`<request><!DOCTYPE r SYSTEM "http://xxe-canary.invalid/xxe.dtd"><r/></request>`,
	} {
		_, matched := MatchXXE(body)
		require.False(t, matched, "a reflected document was reported as a resolved entity: %s", body)
	}
}

// an ordinary XML response is not a hit
func TestMatchXXEKeepsAnOrdinaryResponse(t *testing.T) {
	_, matched := MatchXXE(`<?xml version="1.0"?><response><status>ok</status></response>`)
	require.False(t, matched)
}

// a page that already prints a parser error before any payload was sent says
// nothing about this request, so the analyzer reports nothing
func TestAnalyzeIgnoresABaselineThatAlreadyShowsTheEvidence(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("failed to load external entity"))
	}))
	defer server.Close()

	matched, _, err := (&Analyzer{}).Analyze(newOptions(t, server.URL))
	require.NoError(t, err)
	require.False(t, matched, "a baseline that already carries the evidence was reported as a hit")
}

// a target whose parser resolves the entity is reported, and the payload that
// found it is named
func TestAnalyzeReportsAResolvedEntity(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := make([]byte, r.ContentLength)
		_, _ = r.Body.Read(body)
		if strings.Contains(string(body), "file:///etc/passwd") {
			_, _ = w.Write([]byte("<r>root:x:0:0:root:/root:/bin/bash\n</r>"))
			return
		}
		_, _ = w.Write([]byte("<r>ok</r>"))
	}))
	defer server.Close()

	matched, reason, err := (&Analyzer{}).Analyze(newOptions(t, server.URL))
	require.NoError(t, err)
	require.True(t, matched, "a parser that read the file was not reported")
	require.Contains(t, reason, "xxe:")
	require.Contains(t, reason, "file:///etc/passwd")
}

// a target that reflects the document it was sent resolves nothing
func TestAnalyzeDoesNotReportAReflectedDocument(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := make([]byte, r.ContentLength)
		_, _ = r.Body.Read(body)
		_, _ = w.Write(body)
	}))
	defer server.Close()

	matched, _, err := (&Analyzer{}).Analyze(newOptions(t, server.URL))
	require.NoError(t, err)
	require.False(t, matched, "a reflected document was reported as a resolved entity")
}

// newOptions builds the analyzer options for a request whose body is fuzzed.
func newOptions(t *testing.T, target string) *analyzers.Options {
	t.Helper()
	raw, err := retryablehttp.NewRequest(http.MethodPost, target+"/", strings.NewReader("<r>value</r>"))
	require.NoError(t, err)
	body := component.NewBody()
	parsed, err := body.Parse(raw)
	require.NoError(t, err)
	require.True(t, parsed, "the body component must parse the request")

	return &analyzers.Options{
		HttpClient: retryablehttp.NewClient(retryablehttp.DefaultOptionsSingle),
		FuzzGenerated: fuzz.GeneratedRequest{
			Request:       raw,
			Component:     body,
			Key:           "body",
			Value:         "<r>value</r>",
			OriginalValue: "<r>value</r>",
		},
	}
}
