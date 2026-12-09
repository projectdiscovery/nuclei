package matchers

import "testing"

// A BOM or whitespace before the XML declaration must not send an XML document
// to the HTML parser, which lowercases element names, so //Item never matches.
func TestMatcher_MatchXPath_XMLDeclarationAfterBOMOrSpace(t *testing.T) {
	m := &Matcher{Type: MatcherTypeHolder{MatcherType: XPathMatcher}, XPath: []string{"//Item"}}
	const doc = `<?xml version="1.0"?><Root><Item>a</Item></Root>`
	for name, prefix := range map[string]string{
		"none":    "",
		"bom":     "\ufeff",
		"newline": "\n",
		"spaces":  "  \r\n",
		"bom+nl":  "\ufeff\n",
	} {
		if !m.MatchXPath(prefix + doc) {
			t.Errorf("%s: //Item did not match", name)
		}
	}
}
