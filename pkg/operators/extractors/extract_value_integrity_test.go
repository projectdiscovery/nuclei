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

// gojq yields an error as a value when a query fails for one element, as
// `.items[] | .id` does for an element that is not an object. The error is not a
// value to extract, but it must not end the query either: breaking there dropped
// every value after it, so one malformed entry cost the response the rest of its
// ids.
func TestExtractJSONKeepsValuesAfterAFailingElement(t *testing.T) {
	e := compileExtractor(t, &Extractor{
		Type: ExtractorTypeHolder{ExtractorType: JSONExtractor},
		JSON: []string{".items[] | .id"},
	})

	got := e.ExtractJSON(`{"items":[{"id":1},"oops",{"id":2}]}`)
	require.Equal(t, map[string]struct{}{"1": {}, "2": {}}, got)

	// The failing element itself contributes nothing.
	got = e.ExtractJSON(`{"items":["oops"]}`)
	require.Empty(t, got)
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
