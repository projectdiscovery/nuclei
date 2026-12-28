package xxe

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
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
	evidence, matched := MatchXXE("r\nroot:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n", "file:///etc/passwd")
	require.True(t, matched)
	require.Contains(t, evidence, "local file")
}

// a parser that tried and failed to load the entity says so in its error, which
// is proof the declaration was resolved rather than rejected
func TestMatchXXEParserError(t *testing.T) {
	for _, body := range []string{
		`warning: failed to load external entity "file:///etc/passwd"`,
		`error: unable to resolve external entity "file:///etc/passwd"`,
		`failed to load external DTD http://xxe-canary.invalid/xxe.dtd`,
	} {
		entity := "file:///etc/passwd"
		if strings.Contains(body, "xxe.dtd") {
			entity = "http://xxe-canary.invalid/xxe.dtd"
		}
		evidence, matched := MatchXXE(body, entity)
		require.True(t, matched, "a resolution error was not recognised: %s", body)
		require.Contains(t, evidence, "parser tried")
	}
}

// a parser that refuses the document never loaded anything, so a rejection is
// not a finding however firmly it is worded
func TestMatchXXEDoesNotMatchARejection(t *testing.T) {
	for _, body := range []string{
		"doctype is not allowed",
		"undefined entity: xxe",
		"External entity resolution is disabled for security reasons",
		"entity is not defined",
	} {
		_, matched := MatchXXE(body, "file:///etc/passwd")
		require.False(t, matched, "a rejection was reported as a resolved entity: %s", body)
	}
}

// an HTML error page that wraps a parser error is still a parser error
func TestMatchXXEKeepsAParserErrorInsideAnHTMLPage(t *testing.T) {
	body := "<!DOCTYPE html><html><body><h1>500</h1><p>failed to load external entity file:///etc/passwd</p></body></html>"
	_, matched := MatchXXE(body, "file:///etc/passwd")
	require.True(t, matched)
}

// an application that writes the document it was sent back to the page has not
// resolved anything, and must not be reported
func TestMatchXXEDoesNotMatchAReflectedPayload(t *testing.T) {
	body := `<?xml version="1.0"?><!DOCTYPE r [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><r>&xxe;</r>`
	_, matched := MatchXXE(body, "file:///etc/passwd")
	require.False(t, matched, "a reflected document was reported as a resolved entity")
}

// a parser error about another file is not this document's answer
func TestMatchXXEDoesNotMatchAnErrorForAnotherEntity(t *testing.T) {
	for _, body := range []string{
		`warning: failed to load external entity "file:///etc/shadow"`,
		`warning: failed to load external entity "file:///etc/passwd.bak"`,
		`warning: failed to load external entity "file:///etc/passwd-backup"`,
	} {
		_, matched := MatchXXE(body, "file:///etc/passwd")
		require.False(t, matched, "an error about another entity was reported for this document: %s", body)
	}
	// the entity followed by what ends a URI is still this document's answer
	_, matched := MatchXXE(`failed to load external entity "file:///etc/passwd" (line 1)`, "file:///etc/passwd")
	require.True(t, matched)
}

// an ordinary XML response is not a hit
func TestMatchXXEKeepsAnOrdinaryResponse(t *testing.T) {
	_, matched := MatchXXE(`<?xml version="1.0"?><response><status>ok</status></response>`, "file:///etc/passwd")
	require.False(t, matched)
}

// a page that already prints a parser error before any document was sent says
// nothing about this request, so the analyzer reports nothing
func TestAnalyzeIgnoresABaselineThatAlreadyShowsTheEvidence(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("failed to load external entity"))
	}))
	defer server.Close()

	matched, _, err := (&Analyzer{}).Analyze(newBodyOptions(t, server.URL))
	require.NoError(t, err)
	require.False(t, matched, "a baseline that already carries the evidence was reported as a hit")
}

// a target whose parser resolves the entity is reported, and the document that
// found it is named
func TestAnalyzeReportsAResolvedEntity(t *testing.T) {
	var transmitted []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		body := string(raw)
		transmitted = append(transmitted, body)
		if strings.Contains(body, "file:///etc/passwd") {
			_, _ = w.Write([]byte("<r>root:x:0:0:root:/root:/bin/bash\n</r>"))
			return
		}
		_, _ = w.Write([]byte("<r>ok</r>"))
	}))
	defer server.Close()

	matched, reason, err := (&Analyzer{}).Analyze(newBodyOptions(t, server.URL))
	require.NoError(t, err)
	require.True(t, matched, "a parser that read the file was not reported")
	require.Contains(t, reason, "xxe:")
	require.Contains(t, reason, "file:///etc/passwd")

	// every probe is sent as a whole document: one that was placed inside the
	// element the body component replaces is not a document a parser accepts
	require.NotEmpty(t, transmitted)
	for _, body := range transmitted {
		if !strings.Contains(body, "<!ENTITY") && !strings.Contains(body, "<!DOCTYPE") {
			continue
		}
		require.True(t, strings.HasPrefix(body, "<?xml version=\"1.0\""), "a document was sent nested inside the body: %s", body)
		require.Equal(t, 1, strings.Count(body, "<!DOCTYPE"), "a document carried more than one DOCTYPE: %s", body)
		require.Equal(t, 1, strings.Count(body, "<?xml"), "a document carried more than one declaration: %s", body)
	}
}

// a target that reflects the document it was sent resolves nothing
func TestAnalyzeDoesNotReportAReflectedDocument(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		_, _ = w.Write(raw)
	}))
	defer server.Close()

	matched, _, err := (&Analyzer{}).Analyze(newBodyOptions(t, server.URL))
	require.NoError(t, err)
	require.False(t, matched, "a reflected document was reported as a resolved entity")
}

// a form body keeps the field replacement the fuzzer selected: only an XML body
// is replaced whole, since a form has no document to replace
func TestAnalyzeKeepsFormFieldReplacement(t *testing.T) {
	var transmitted []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		transmitted = append(transmitted, string(raw))
		_, _ = w.Write([]byte("<r>ok</r>"))
	}))
	defer server.Close()

	_, _, err := (&Analyzer{}).Analyze(newFormOptions(t, server.URL))
	require.NoError(t, err)
	require.NotEmpty(t, transmitted)

	// the field the target decodes is the whole document, not the part of it that
	// survives an unescaped ampersand
	sent := make(map[string]struct{}, len(probes))
	for _, p := range probes {
		sent[p.document] = struct{}{}
	}
	documents := 0
	for _, body := range transmitted {
		require.True(t, strings.HasPrefix(body, "r="), "a form body was replaced whole: %s", body)
		values, parseErr := url.ParseQuery(body)
		require.NoError(t, parseErr, "the transmitted form does not decode: %s", body)
		decoded := values.Get("r")
		if !strings.HasPrefix(decoded, "<?xml") {
			continue
		}
		documents++
		_, known := sent[decoded]
		require.True(t, known, "the field decoded to something other than a whole probe document: %s", decoded)
	}
	require.NotZero(t, documents, "no document was sent in the form field")
}

// a body that already declares an XML media type keeps it: an endpoint written
// for text/xml can reject application/xml before it parses anything
func TestAnalyzeKeepsTheDeclaredXMLMediaType(t *testing.T) {
	contentTypes := make(chan string, 8)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case contentTypes <- r.Header.Get("Content-Type"):
		default:
		}
		_, _ = w.Write([]byte("<r>ok</r>"))
	}))
	defer server.Close()

	options := newBodyOptions(t, server.URL)
	options.FuzzGenerated.Request.Header.Set("Content-Type", "text/xml; charset=utf-8")
	_, _, err := (&Analyzer{}).Analyze(options)
	require.NoError(t, err)

	close(contentTypes)
	captured := 0
	for contentType := range contentTypes {
		captured++
		require.Contains(t, contentType, "text/xml", "the declared media type was replaced: %s", contentType)
		// the probe is UTF-8, so the charset it is sent with has to say so
		require.Contains(t, contentType, "charset=utf-8", "the charset does not match the probe bytes: %s", contentType)
	}
	require.NotZero(t, captured, "no probe was captured")
}

// a body with no content type that the component reads as a form is escaped the
// same way: the encoder still writes the value as it stands
func TestAnalyzeEscapesAFormWithNoContentType(t *testing.T) {
	transmitted := make(chan string, 16)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		select {
		case transmitted <- string(raw):
		default:
		}
		_, _ = w.Write([]byte("<r>ok</r>"))
	}))
	defer server.Close()

	raw, err := retryablehttp.NewRequest(http.MethodPost, server.URL+"/", strings.NewReader("r=value"))
	require.NoError(t, err)
	body := component.NewBody()
	parsed, err := body.Parse(raw)
	require.NoError(t, err)
	require.True(t, parsed)

	options := &analyzers.Options{
		HttpClient: retryablehttp.NewClient(retryablehttp.DefaultOptionsSingle),
		FuzzGenerated: fuzz.GeneratedRequest{
			Request:       raw,
			Component:     body,
			Key:           "r",
			Value:         "value",
			OriginalValue: "value",
		},
	}
	_, _, err = (&Analyzer{}).Analyze(options)
	require.NoError(t, err)

	close(transmitted)
	sent := make(map[string]struct{}, len(probes))
	for _, p := range probes {
		sent[p.document] = struct{}{}
	}
	documents := 0
	for body := range transmitted {
		values, parseErr := url.ParseQuery(body)
		require.NoError(t, parseErr, "the transmitted form does not decode: %s", body)
		decoded := values.Get("r")
		if !strings.HasPrefix(decoded, "<?xml") {
			continue
		}
		documents++
		_, known := sent[decoded]
		require.True(t, known, "a form with no content type sent a truncated document: %s", decoded)
	}
	require.NotZero(t, documents, "no document was sent in the form field")
}

// newFormOptions builds analyzer options for a request whose form body is fuzzed.
func newFormOptions(t *testing.T, target string) *analyzers.Options {
	t.Helper()
	raw, err := retryablehttp.NewRequest(http.MethodPost, target+"/", strings.NewReader("r=value"))
	require.NoError(t, err)
	raw.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	body := component.NewBody()
	parsed, err := body.Parse(raw)
	require.NoError(t, err)
	require.True(t, parsed, "the body component must parse the form")

	return &analyzers.Options{
		HttpClient: retryablehttp.NewClient(retryablehttp.DefaultOptionsSingle),
		FuzzGenerated: fuzz.GeneratedRequest{
			Request:       raw,
			Component:     body,
			Key:           "r",
			Value:         "value",
			OriginalValue: "value",
		},
	}
}

// newBodyOptions builds analyzer options for a request whose XML body is fuzzed,
// using the field the body component discovers.
func newBodyOptions(t *testing.T, target string) *analyzers.Options {
	t.Helper()
	raw, err := retryablehttp.NewRequest(http.MethodPost, target+"/", strings.NewReader("<r>value</r>"))
	require.NoError(t, err)
	raw.Header.Set("Content-Type", "application/xml")
	body := component.NewBody()
	parsed, err := body.Parse(raw)
	require.NoError(t, err)
	require.True(t, parsed, "the body component must parse the request")

	return &analyzers.Options{
		HttpClient: retryablehttp.NewClient(retryablehttp.DefaultOptionsSingle),
		FuzzGenerated: fuzz.GeneratedRequest{
			Request:       raw,
			Component:     body,
			Key:           "r",
			Value:         "value",
			OriginalValue: "value",
		},
	}
}
