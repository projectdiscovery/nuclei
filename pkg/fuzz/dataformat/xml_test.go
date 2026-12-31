package dataformat

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestXMLEncodeKeepsDeclarationAcrossCalls(t *testing.T) {
	x := NewXML()
	kv, err := x.Decode(`<?xml version="1.0" encoding="UTF-8"?><root><a>1</a><b>2</b></root>`)
	require.NoError(t, err)

	want := `<?xml version="1.0" encoding="UTF-8"?><root><a>1</a><b>2</b></root>`
	for i := 0; i < 3; i++ {
		got, err := x.Encode(kv)
		require.NoError(t, err)
		require.Equal(t, want, got, "encode call %d", i+1)
	}
}

func TestXMLEncodeAfterEditAndClone(t *testing.T) {
	x := NewXML()
	kv, err := x.Decode(`<?xml version="1.0"?><root><a>1</a></root>`)
	require.NoError(t, err)

	clone := kv.Clone()
	_, err = x.Encode(kv)
	require.NoError(t, err)

	clone.Set("root", map[string]interface{}{"a": "payload"})
	got, err := x.Encode(clone)
	require.NoError(t, err)
	require.Equal(t, `<?xml version="1.0"?><root><a>payload</a></root>`, got)
}

func TestXMLEncodeWithoutDeclaration(t *testing.T) {
	x := NewXML()
	kv, err := x.Decode(`<root><a>1</a></root>`)
	require.NoError(t, err)
	for i := 0; i < 2; i++ {
		got, err := x.Encode(kv)
		require.NoError(t, err)
		require.Equal(t, `<root><a>1</a></root>`, got)
	}
}

func TestXMLEncodeEscapesValues(t *testing.T) {
	x := NewXML()
	kv, err := x.Decode(`<root id="a&amp;b"><a>x &amp; y</a><b><![CDATA[1 < 2]]></b></root>`)
	require.NoError(t, err)

	got, err := x.Encode(kv)
	require.NoError(t, err)
	require.Equal(t, `<root id="a&amp;b"><a>x &amp; y</a><b>1 &lt; 2</b></root>`, got)

	payload := `'"><x>&`
	root := kv.Get("root").(map[string]interface{})
	root["#attr"].(map[string]interface{})["id"].(map[string]interface{})["#text"] = payload
	root["a"].(map[string]interface{})["#text"] = payload
	got, err = x.Encode(kv)
	require.NoError(t, err)
	require.Equal(t, `<root id="'&quot;&gt;&lt;x&gt;&amp;"><a>'"&gt;&lt;x&gt;&amp;</a><b>1 &lt; 2</b></root>`, got)

	decoded, err := x.Decode(got)
	require.NoError(t, err)
	decodedRoot := decoded.Get("root").(map[string]interface{})
	require.Equal(t, payload, decodedRoot["#attr"].(map[string]interface{})["id"].(map[string]interface{})["#text"])
	require.Equal(t, payload, decodedRoot["a"].(map[string]interface{})["#text"])
}

func TestXMLEncodeKeepsRawValues(t *testing.T) {
	x := NewXML()
	kv, err := x.Decode(`<root><a>1</a><b>x &amp; y</b></root>`)
	require.NoError(t, err)

	payload := `<asd xmlns:xi="http://www.w3.org/2001/XInclude"><xi:include parse="text" href="file:///etc/passwd"/></asd>`
	root := kv.Get("root").(map[string]interface{})
	root["a"].(map[string]interface{})["#text"] = RawXML(payload)
	root["b"].(map[string]interface{})["#text"] = "x & y"
	got, err := x.Encode(kv)
	require.NoError(t, err)
	require.Equal(t, `<root><a>`+payload+`</a><b>x &amp; y</b></root>`, got)
}

func TestXMLPreservesNamespacesAndElementOrder(t *testing.T) {
	x := NewXML()
	input := `<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:api="http://tempuri.org/"><soap:Header><api:Token>abc</api:Token></soap:Header><soap:Body><api:GetItem><api:id>1</api:id><api:name>abc</api:name></api:GetItem></soap:Body></soap:Envelope>`
	kv, err := x.Decode(input)
	require.NoError(t, err)

	got, err := x.Encode(kv)
	require.NoError(t, err)
	require.Equal(t, input, got)
}

func TestXMLMixedContentPreservesOrder(t *testing.T) {
	x := NewXML()
	for _, input := range []string{
		`<r><a>before<b>x</b>after</a></r>`,
		`<r><a>before<b>x</b></a><z>1</z></r>`,
		`<r xmlns:ns="urn:x"><ns:a>before<ns:b>x</ns:b>after</ns:a></r>`,
	} {
		kv, err := x.Decode(input)
		require.NoError(t, err, "decode %q", input)

		got, err := x.Encode(kv)
		require.NoError(t, err, "encode %q", input)
		require.Equal(t, input, got, "round-trip %q", input)
	}

	kv, err := x.Decode(`<r><a>foo<![CDATA[bar]]></a></r>`)
	require.NoError(t, err)
	got, err := x.Encode(kv)
	require.NoError(t, err)
	require.Equal(t, `<r><a>foobar</a></r>`, got)
}

func TestXMLInsertedScalarBesideMapSeq(t *testing.T) {
	x := NewXML()
	kv, err := x.Decode(`<r><a>1</a></r>`)
	require.NoError(t, err)

	kv.Get("r").(map[string]interface{})["new"] = "PAYLOAD"
	got, err := x.Encode(kv)
	require.NoError(t, err)
	require.Equal(t, `<r><a>1</a><new>PAYLOAD</new></r>`, got)
}

func TestXMLPreservesCommentsAndPIsVerbatim(t *testing.T) {
	x := NewXML()
	input := `<r><!--a & b < c--><?pi a & b?><a>1</a></r>`
	kv, err := x.Decode(input)
	require.NoError(t, err)

	got, err := x.Encode(kv)
	require.NoError(t, err)
	require.Equal(t, input, got)
}

func TestXMLPreservesFullProlog(t *testing.T) {
	x := NewXML()
	for _, input := range []string{
		"\uFEFF<?xml version=\"1.0\"?><r><z>1</z></r>",
		"\uFEFF<r><z>1</z></r>",
		`<!--hello--><r><a>1</a></r>`,
		`<!DOCTYPE r><r><a>1</a></r>`,
		`<!DOCTYPE r [<!ENTITY x "a>b">]><r><a>1</a></r>`,
		`<!DOCTYPE r [<!-- don't break [depth] --><!ENTITY x "a>b">]><r><a>1</a></r>`,
		`<?xml-stylesheet type="text/xsl" href="a.xsl"?><r><a>1</a></r>`,
		"<?xml\nversion=\"1.0\"?>\n<!--c--><!DOCTYPE r>\n<r><a>1</a></r>",
	} {
		kv, err := x.Decode(input)
		require.NoError(t, err, "decode %q", input)
		got, err := x.Encode(kv)
		require.NoError(t, err, "encode %q", input)
		require.Equal(t, input, got, "round-trip %q", input)
	}
}

func TestIsXMLMarkup(t *testing.T) {
	for _, value := range []string{
		`<asd xmlns:xi="http://www.w3.org/2001/XInclude"><xi:include parse="text" href="file:///etc/passwd"/></asd>`,
		`<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>&xxe;`,
		`<z/>`,
		`${1}<z/>`,
		`<${1}/>`,
		`</b><admin>1</admin><b>`,
		`foo<bar/>`,
		`&xxe;`,
		`&#x26;`,
		`a &amp; b`,
		`<![CDATA[a & b]]>suffix`,
	} {
		require.True(t, IsXMLMarkup(value), "expected markup for %q", value)
	}

	for _, value := range []string{
		"",
		"   ",
		`"><x>&`,
		"a & b",
		"1 < 2 >",
		"x & y'",
		"&foo",
		"a < b",
		"a > b",
		`a & b<x/>`,
	} {
		require.False(t, IsXMLMarkup(value), "expected plain text for %q", value)
	}
}
