package xxe

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/fuzz"
	"github.com/projectdiscovery/nuclei/v3/pkg/fuzz/analyzers"
	"github.com/projectdiscovery/nuclei/v3/pkg/fuzz/component"
	"github.com/projectdiscovery/nuclei/v3/pkg/fuzz/dataformat"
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

// a load failure is not evidence: libxml2 prints the same message when the
// entity loader is turned off, so a hardened endpoint that shows warnings would
// read as a finding, and only a file that came back can tell the two apart
func TestMatchXXEDoesNotMatchALoadFailure(t *testing.T) {
	for _, body := range []string{
		`warning: failed to load external entity "file:///etc/passwd"`,
		`error: unable to resolve external entity "file:///etc/passwd"`,
		`failed to load external DTD http://xxe-canary.invalid/xxe.dtd`,
		`<!DOCTYPE html><html><body><h1>500</h1><p>failed to load external entity file:///etc/passwd</p></body></html>`,
	} {
		_, matched := MatchXXE(body)
		require.False(t, matched, "a load failure was reported as a resolved entity: %s", body)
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
		_, matched := MatchXXE(body)
		require.False(t, matched, "a rejection was reported as a resolved entity: %s", body)
	}
}

// an application that writes the document it was sent back to the page has not
// resolved anything, and must not be reported
func TestMatchXXEDoesNotMatchAReflectedPayload(t *testing.T) {
	body := `<?xml version="1.0"?><!DOCTYPE r [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><r>&xxe;</r>`
	_, matched := MatchXXE(body)
	require.False(t, matched, "a reflected document was reported as a resolved entity")
}

// an ordinary XML response is not a hit
func TestMatchXXEKeepsAnOrdinaryResponse(t *testing.T) {
	_, matched := MatchXXE(`<?xml version="1.0"?><response><status>ok</status></response>`)
	require.False(t, matched)
}

// a page that already prints a parser error before any document was sent says
// nothing about this request, so the analyzer reports nothing
func TestAnalyzeIgnoresABaselineThatAlreadyShowsTheEvidence(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("root:x:0:0:root:/root:/bin/bash"))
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

	// the document the request already carries is kept, and only the field and
	// the declaration are added: a target that reads one field never sees a
	// document of the analyzer's own making
	require.NotEmpty(t, transmitted)
	for _, body := range transmitted {
		if !strings.Contains(body, "<!ENTITY") {
			continue
		}
		require.True(t, strings.HasPrefix(body, "<!DOCTYPE r ["), "the declaration was not inserted at the top of the document: %s", body)
		require.Contains(t, body, "<r>&xxe;</r>", "the entity reference is not in the field the request carries: %s", body)
		require.Equal(t, 1, strings.Count(body, "<!DOCTYPE"), "a document carried more than one DOCTYPE: %s", body)
		require.Equal(t, 1, strings.Count(body, "&xxe;"), "a document carried more than one entity reference: %s", body)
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

// the media type and the charset are the target's own and are left as they are:
// the probe is written into the document the request already carries, so nothing
// about the request but the field and the declaration changes
func TestAnalyzeKeepsTheDeclaredMediaTypeAndCharset(t *testing.T) {
	type captured struct {
		contentType string
		body        string
	}
	requests := make(chan captured, 16)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		select {
		case requests <- captured{contentType: r.Header.Get("Content-Type"), body: string(raw)}:
		default:
		}
		_, _ = w.Write([]byte("<r>ok</r>"))
	}))
	defer server.Close()

	options := newBodyOptions(t, server.URL)
	options.FuzzGenerated.Request.Header.Set("Content-Type", "text/xml; charset=utf-16")
	_, _, err := (&Analyzer{}).Analyze(options)
	require.NoError(t, err)

	close(requests)
	documents := 0
	for request := range requests {
		if !strings.Contains(request.body, "<!ENTITY") {
			continue
		}
		documents++
		require.Equal(t, "text/xml; charset=utf-16", request.contentType, "the declared media type or charset was rewritten")
	}
	require.NotZero(t, documents, "no probe was captured")
}

// an application that reads one field of its own document still finds the
// entity: the document is not replaced with one of the analyzer's making
func TestAnalyzeKeepsTheTargetsDocumentStructure(t *testing.T) {
	type captured struct{ body string }
	requests := make(chan captured, 16)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		body := string(raw)
		select {
		case requests <- captured{body: body}:
		default:
		}
		// the application reads stockCheck.productId and echoes what it parsed
		if strings.Contains(body, "<!DOCTYPE stockCheck") && strings.Contains(body, "<productId>&xxe;</productId>") {
			_, _ = w.Write([]byte("<stockCheck><productId>root:x:0:0:root:/root:/bin/bash\n</productId></stockCheck>"))
			return
		}
		_, _ = w.Write([]byte("<stockCheck><productId>1</productId></stockCheck>"))
	}))
	defer server.Close()

	options := newBodyOptionsFor(t, server.URL, "<stockCheck><productId>1</productId></stockCheck>", "productId")
	matched, reason, err := (&Analyzer{}).Analyze(options)
	require.NoError(t, err)
	require.True(t, matched, "a parser that read the file was not reported")
	require.Contains(t, reason, "file:///etc/passwd")

	close(requests)
	seen := 0
	for request := range requests {
		if !strings.Contains(request.body, "&xxe;") {
			continue
		}
		seen++
		require.Contains(t, request.body, "<stockCheck><productId>&xxe;</productId></stockCheck>", "the target's own document was replaced: %s", request.body)
		require.True(t, strings.HasPrefix(request.body, "<!DOCTYPE stockCheck ["), "the declaration does not name the document's own root: %s", request.body)
	}
	require.NotZero(t, seen, "no probe was captured")
}

// a query value is form-encoded, so the document has to be escaped before it is
// written into it: unescaped, the target splits the value at the ampersand of
// the entity reference and never receives a whole document
func TestAnalyzeEscapesAQueryValue(t *testing.T) {
	values := make(chan string, 16)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		value := r.URL.Query().Get("q")
		select {
		case values <- value:
		default:
		}
		if strings.Contains(value, "<!ENTITY") && strings.Contains(value, "&xxe;") {
			_, _ = w.Write([]byte("root:x:0:0:root:/root:/bin/bash"))
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer server.Close()

	matched, _, err := (&Analyzer{}).Analyze(newQueryOptions(t, server.URL))
	require.NoError(t, err)
	require.True(t, matched, "a document that arrived whole was not reported")

	close(values)
	sent := make(map[string]struct{}, len(probes))
	for _, p := range probes {
		sent[p.document] = struct{}{}
	}
	documents := 0
	for value := range values {
		if !strings.HasPrefix(value, "<?xml") {
			continue
		}
		documents++
		_, known := sent[value]
		require.True(t, known, "the query value decoded to something other than a whole document: %s", value)
	}
	require.NotZero(t, documents, "no document was sent in the query value")
}

// withDeclaration places the declaration after the XML declaration of the
// document it edits, and refuses a body it cannot declare an entity for
func TestWithDeclaration(t *testing.T) {
	declaration := `<!ENTITY xxe SYSTEM "file:///etc/passwd">`

	got, ok := withDeclaration("<?xml version=\"1.0\"?>\n<stockCheck><productId>1</productId></stockCheck>", declaration)
	require.True(t, ok)
	require.True(t, strings.HasPrefix(got, "<?xml version=\"1.0\"?><!DOCTYPE stockCheck ["), "the declaration was not placed after the XML declaration: %s", got)
	require.Contains(t, got, "<stockCheck><productId>1</productId></stockCheck>")

	// a document that already declares a DOCTYPE keeps it: a second one is not
	// well-formed, and rewriting the application's own changes what it parses
	_, ok = withDeclaration(`<!DOCTYPE stockCheck><stockCheck/>`, declaration)
	require.False(t, ok, "a document that already declares a DOCTYPE was edited")

	// nothing to declare an entity for
	_, ok = withDeclaration("value", declaration)
	require.False(t, ok, "a body with no element was edited")
}

// a body the component parsed as JSON is escaped by the JSON encoder, so the
// document must not be escaped here first: the target would receive
// "%3C%3Fxml" as the value
func TestAnalyzeDoesNotEscapeAValueTheJSONEncoderEscapes(t *testing.T) {
	bodies := make(chan string, 16)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		select {
		case bodies <- string(raw):
		default:
		}
		_, _ = w.Write([]byte("<r>ok</r>"))
	}))
	defer server.Close()

	raw, err := retryablehttp.NewRequest(http.MethodPost, server.URL+"/", strings.NewReader(`{"r":"value","keep":"a=b"}`))
	require.NoError(t, err)
	body := component.NewBody()
	parsed, err := body.Parse(raw)
	require.NoError(t, err)
	require.True(t, parsed)
	require.Equal(t, dataformat.JSONDataFormat, body.DataFormat(), "the component must parse this body as JSON")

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

	close(bodies)
	sent := make(map[string]struct{}, len(probes))
	for _, p := range probes {
		sent[p.document] = struct{}{}
	}
	documents := 0
	for raw := range bodies {
		var decoded map[string]string
		require.NoError(t, json.Unmarshal([]byte(raw), &decoded), "the transmitted body is not JSON: %s", raw)
		value := decoded["r"]
		if !strings.HasPrefix(value, "<?xml") {
			continue
		}
		documents++
		_, known := sent[value]
		require.True(t, known, "the JSON value decoded to something other than a whole document: %s", value)
		require.Equal(t, "a=b", decoded["keep"], "the other field of the body was changed: %s", raw)
	}
	require.NotZero(t, documents, "no document was sent in the JSON value")
}

// a body the request declares as something other than XML is left to that type:
// replacing it with a document and an XML media type changes both, and a target
// written for text/plain can reject the probe before it parses it
func TestIsXMLBodyRespectsADeclaredNonXMLType(t *testing.T) {
	build := func(contentType, data string) fuzz.GeneratedRequest {
		raw, err := retryablehttp.NewRequest(http.MethodPost, "http://example.com/", strings.NewReader(data))
		require.NoError(t, err)
		if contentType != "" {
			raw.Header.Set("Content-Type", contentType)
		}
		body := component.NewBody()
		parsed, err := body.Parse(raw)
		require.NoError(t, err)
		require.True(t, parsed)
		return fuzz.GeneratedRequest{Request: raw, Component: body, Key: "r", Value: data, OriginalValue: data}
	}

	require.False(t, isXMLBody(build("text/plain", "<p>hi</p>")), "a body declared as text/plain was treated as an XML body")
	require.True(t, isXMLBody(build("text/xml", "<r>value</r>")), "a body declared as text/xml was not treated as an XML body")
	require.True(t, isXMLBody(build("", "<r>value</r>")), "a body with no declared type was not treated as an XML body")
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

// newBodyOptionsFor builds analyzer options for a request that carries document
// in its body, fuzzing key.
func newBodyOptionsFor(t *testing.T, target, document, key string) *analyzers.Options {
	t.Helper()
	raw, err := retryablehttp.NewRequest(http.MethodPost, target+"/", strings.NewReader(document))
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
			Key:           key,
			Value:         "1",
			OriginalValue: "1",
		},
	}
}

// newQueryOptions builds analyzer options for a request whose query parameter is
// fuzzed.
func newQueryOptions(t *testing.T, target string) *analyzers.Options {
	t.Helper()
	raw, err := retryablehttp.NewRequest(http.MethodGet, target+"/?q=value", nil)
	require.NoError(t, err)
	query := component.NewQuery()
	parsed, err := query.Parse(raw)
	require.NoError(t, err)
	require.True(t, parsed, "the query component must parse the request")

	return &analyzers.Options{
		HttpClient: retryablehttp.NewClient(retryablehttp.DefaultOptionsSingle),
		FuzzGenerated: fuzz.GeneratedRequest{
			Request:       raw,
			Component:     query,
			Key:           "q",
			Value:         "value",
			OriginalValue: "value",
		},
	}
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
