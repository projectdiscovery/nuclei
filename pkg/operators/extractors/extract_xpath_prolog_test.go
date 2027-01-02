package extractors

import "testing"

// A BOM or whitespace before the XML declaration must not send an XML document
// to the HTML parser, which lowercases element names and so misses //Item.
func TestExtractXPathXMLDeclarationAfterBOMOrSpace(t *testing.T) {
	x := &Extractor{Type: ExtractorTypeHolder{ExtractorType: XPathExtractor}, XPath: []string{"//Item"}}
	const doc = `<?xml version="1.0"?><Root><Item>a</Item></Root>`
	for name, prefix := range map[string]string{
		"none":    "",
		"bom":     "\ufeff",
		"newline": "\n",
		"spaces":  "  \r\n",
		"bom+nl":  "\ufeff\n",
	} {
		got := x.ExtractXPath(prefix + doc)
		if _, ok := got["a"]; !ok || len(got) != 1 {
			t.Errorf("%s: got %v, want only \"a\"", name, got)
		}
	}
}
