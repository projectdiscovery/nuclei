package extractors

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func compileExtractor(t *testing.T, extractor *Extractor) *Extractor {
	t.Helper()
	require.NoError(t, extractor.CompileExtractors())
	return extractor
}

// gojq yields an error as a value when a query fails. The error is not a value
// to extract, and the query did not finish either: gojq resumes from the
// outermost fork, so reading on turns an aggregate into a truncated array that
// looks complete. The query stops at the error, the values it already produced
// stay, and an aggregate yields nothing rather than a partial result.
func TestExtractJSONStopsAtAFailingElement(t *testing.T) {
	e := compileExtractor(t, &Extractor{
		Type: ExtractorTypeHolder{ExtractorType: JSONExtractor},
		JSON: []string{".items[] | .id"},
	})

	// Values produced before the failing element are kept.
	got := e.ExtractJSON(`{"items":[{"id":1},"oops",{"id":2}]}`)
	require.Equal(t, map[string]struct{}{"1": {}}, got)

	// The failing element itself contributes nothing.
	got = e.ExtractJSON(`{"items":["oops"]}`)
	require.Empty(t, got)

	// An aggregate that hits the error is not a partial array: it extracts
	// nothing at all, so a truncated list is never reported as complete.
	for _, query := range []string{`[.items[] | .id]`, `.items | map(.id)`, `[.items[] | .id] | length`} {
		e := compileExtractor(t, &Extractor{
			Type: ExtractorTypeHolder{ExtractorType: JSONExtractor},
			JSON: []string{query},
		})
		require.Empty(t, e.ExtractJSON(`{"items":[{"id":1},"oops",{"id":2}]}`), query)
	}
}

// A `halt` yields a HaltError as a value. Reading on past it extracted values
// after the halt, so the query stops there as it did before the change.
func TestExtractJSONStopsAtHalt(t *testing.T) {
	e := compileExtractor(t, &Extractor{
		Type: ExtractorTypeHolder{ExtractorType: JSONExtractor},
		JSON: []string{"1, halt, 2"},
	})
	require.Equal(t, map[string]struct{}{"1": {}}, e.ExtractJSON(`{}`))
}

// The HTML parser lowercases attribute names in the document, so a template that
// writes `attribute: HREF` or `attribute: Href` used to match nothing at all.
func TestExtractHTMLAttributeNameIsCaseInsensitive(t *testing.T) {
	body := `<html><body><input NAME="q" VALUE="/search"></body></html>`

	for _, attribute := range []string{"value", "VALUE", "Value"} {
		e := compileExtractor(t, &Extractor{
			Type:      ExtractorTypeHolder{ExtractorType: XPathExtractor},
			XPath:     []string{"//input"},
			Attribute: attribute,
		})
		require.Equal(t, map[string]struct{}{"/search": {}}, e.ExtractXPath(body), attribute)
	}

	// An attribute that is present and empty is still an extraction.
	e := compileExtractor(t, &Extractor{
		Type:      ExtractorTypeHolder{ExtractorType: XPathExtractor},
		XPath:     []string{"//input"},
		Attribute: "VALUE",
	})
	require.Equal(t, map[string]struct{}{"": {}}, e.ExtractXPath(`<html><body><input VALUE=""></body></html>`))

	// A node without the attribute is still not an extraction.
	require.Empty(t, e.ExtractXPath(`<html><body><input name="q"></body></html>`))
}

// An attribute-axis result (//a/@href) arrives as a synthetic node named after the
// attribute, and the name in the `attribute` field is compared without case the
// same way.
func TestExtractHTMLAttributeAxisNameIsCaseInsensitive(t *testing.T) {
	for _, attribute := range []string{"href", "HREF"} {
		e := compileExtractor(t, &Extractor{
			Type:      ExtractorTypeHolder{ExtractorType: XPathExtractor},
			XPath:     []string{"//a/@href"},
			Attribute: attribute,
		})
		require.Equal(t, map[string]struct{}{"/p": {}}, e.ExtractXPath(`<html><body><a HREF="/p">x</a></body></html>`), attribute)
	}
}

// XML attribute names are case sensitive, so the fold must not reach that path.
func TestExtractXMLAttributeNameStaysCaseSensitive(t *testing.T) {
	doc := `<?xml version="1.0"?><r><item id="7"/></r>`
	require.Equal(t, map[string]struct{}{"7": {}}, compileExtractor(t, &Extractor{
		Type:      ExtractorTypeHolder{ExtractorType: XPathExtractor},
		XPath:     []string{"//item"},
		Attribute: "id",
	}).ExtractXML(doc))
	require.Empty(t, compileExtractor(t, &Extractor{
		Type:      ExtractorTypeHolder{ExtractorType: XPathExtractor},
		XPath:     []string{"//item"},
		Attribute: "ID",
	}).ExtractXML(doc))
}

// Two data keys that differ only in case fold to the same kval key. Letting the
// last write win made the extraction depend on Go's map iteration order, so the
// same response extracted a different value from run to run. A key that is
// already lower case wins, and otherwise the byte order of the two spellings
// settles it.
func TestExtractKvalCaseCollisionIsDeterministic(t *testing.T) {
	e := compileExtractor(t, &Extractor{
		Type:            ExtractorTypeHolder{ExtractorType: KValExtractor},
		KVal:            []string{"server"},
		CaseInsensitive: true,
	})

	// The lower case spelling wins over "Server".
	for i := 0; i < 200; i++ {
		require.Equal(t, map[string]struct{}{"apache": {}}, e.ExtractKval(map[string]interface{}{
			"Server": "nginx",
			"server": "apache",
		}))
	}

	// With no lower case spelling, the byte order picks one: "SERVER" < "Server".
	for i := 0; i < 200; i++ {
		require.Equal(t, map[string]struct{}{"upper": {}}, e.ExtractKval(map[string]interface{}{
			"Server": "mixed",
			"SERVER": "upper",
		}))
	}

	// A single key keeps behaving as before, in any case.
	require.Equal(t, map[string]struct{}{"nginx": {}}, e.ExtractKval(map[string]interface{}{"SERVER": "nginx"}))
}

// TestExtractJSONKeepsLargeIntegers guards the number decode: an id above 2^53
// decoded into a float64 comes back with its last digits changed, and the
// rounded value is what the matchers, the internal variables and the output all
// receive. The digits the response carried are the digits to extract.
func TestExtractJSONKeepsLargeIntegers(t *testing.T) {
	e := compileExtractor(t, &Extractor{
		Type: ExtractorTypeHolder{ExtractorType: JSONExtractor},
		JSON: []string{".user.id"},
	})

	got := e.ExtractJSON(`{"user":{"id":741234567890123456}}`)
	require.Equal(t, map[string]struct{}{"741234567890123456": {}}, got)

	// the same for a value that only just passes the float64 mantissa
	e = compileExtractor(t, &Extractor{
		Type: ExtractorTypeHolder{ExtractorType: JSONExtractor},
		JSON: []string{".id"},
	})
	got = e.ExtractJSON(`{"id":9007199254740993}`)
	require.Equal(t, map[string]struct{}{"9007199254740993": {}}, got)

	// a body with content after the value is not JSON, and a decoder reads the
	// first value where json.Unmarshal rejects the document
	require.Empty(t, e.ExtractJSON(`{"id":9007199254740993} trailing`))
}
