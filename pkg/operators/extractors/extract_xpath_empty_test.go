package extractors

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestExtractXPathSkipsEmptyResults(t *testing.T) {
	compile := func(t *testing.T, xpath, attribute string) *Extractor {
		e := &Extractor{
			Type:      ExtractorTypeHolder{ExtractorType: XPathExtractor},
			XPath:     []string{xpath},
			Attribute: attribute,
		}
		require.NoError(t, e.CompileExtractors())
		return e
	}

	t.Run("html node without the attribute", func(t *testing.T) {
		e := compile(t, "//a", "href")
		require.Empty(t, e.ExtractXPath(`<html><a name="x">t</a></html>`))
		require.Equal(t, map[string]struct{}{"/p": {}}, e.ExtractXPath(`<html><a name="x">t</a><a href="/p">t</a></html>`))
	})
	t.Run("html node without text", func(t *testing.T) {
		e := compile(t, "//title", "")
		require.Empty(t, e.ExtractXPath(`<html><title></title></html>`))
	})
	t.Run("xml node without the attribute", func(t *testing.T) {
		e := compile(t, "//item", "id")
		require.Empty(t, e.ExtractXML(`<?xml version="1.0"?><r><item name="x"/></r>`))
		require.Equal(t, map[string]struct{}{"7": {}}, e.ExtractXML(`<?xml version="1.0"?><r><item name="x"/><item id="7"/></r>`))
	})
	t.Run("html attribute present but empty is an extraction", func(t *testing.T) {
		e := compile(t, "//input", "value")
		require.Equal(t, map[string]struct{}{"": {}}, e.ExtractXPath(`<html><input name="__EVENTTARGET" value=""></html>`))
		require.Equal(t, map[string]struct{}{"": {}}, e.ExtractHTML(`<html><input name="a" value=""><input name="b"></html>`))
	})
	t.Run("xml attribute present but empty is an extraction", func(t *testing.T) {
		e := compile(t, "//item", "id")
		require.Equal(t, map[string]struct{}{"": {}}, e.ExtractXML(`<?xml version="1.0"?><r><item id=""/><item name="x"/></r>`))
	})
	t.Run("xpath attribute-node results are extractions", func(t *testing.T) {
		e := compile(t, "//a/@href", "href")
		require.Equal(t, map[string]struct{}{"": {}}, e.ExtractHTML(`<html><a href="">x</a></html>`))
		require.Equal(t, map[string]struct{}{"/p": {}}, e.ExtractHTML(`<html><a href="/p">x</a></html>`))
		e = compile(t, "//item/@id", "id")
		require.Equal(t, map[string]struct{}{"7": {}}, e.ExtractXML(`<?xml version="1.0"?><r><item id="7"/></r>`))
		require.Equal(t, map[string]struct{}{"": {}}, e.ExtractXML(`<?xml version="1.0"?><r><item id=""/></r>`))
	})
	t.Run("xml namespaced attribute does not satisfy an unprefixed name", func(t *testing.T) {
		doc := `<?xml version="1.0"?><r xmlns:foo="urn:foo"><item foo:id="7"/></r>`
		require.Empty(t, compile(t, "//item", "id").ExtractXML(doc))
		require.Equal(t, map[string]struct{}{"7": {}}, compile(t, "//item", "foo:id").ExtractXML(doc))
	})
	t.Run("empty xpath attribute-node results are kept when no attribute is set", func(t *testing.T) {
		e := compile(t, "//a/@href", "")
		require.Equal(t, map[string]struct{}{"": {}}, e.ExtractHTML(`<html><a href="">x</a></html>`))
		require.Equal(t, map[string]struct{}{"/p": {}}, e.ExtractHTML(`<html><a href="/p">x</a></html>`))
		e = compile(t, "//item/@id", "")
		require.Equal(t, map[string]struct{}{"": {}}, e.ExtractXML(`<?xml version="1.0"?><r><item id=""/></r>`))
		// element nodes without text are still skipped
		require.Empty(t, compile(t, "//title", "").ExtractHTML(`<html><title></title></html>`))
	})
}
