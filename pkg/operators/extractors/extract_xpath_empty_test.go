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
}
