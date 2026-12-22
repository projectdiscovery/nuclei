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

	// the document is written back as it arrived: a CDATA section stays one,
	// and only a value the fuzzer changed is written again
	got, err := x.Encode(kv)
	require.NoError(t, err)
	require.Equal(t, `<root id="a&amp;b"><a>x &amp; y</a><b><![CDATA[1 < 2]]></b></root>`, got)

	payload := `'"><x>&`
	kv.Set("root", map[string]interface{}{"-id": payload, "a": payload})
	got, err = x.Encode(kv)
	require.NoError(t, err)
	require.Equal(t, `<root id="'&quot;&gt;&lt;x&gt;&amp;"><a>'"&gt;&lt;x&gt;&amp;</a></root>`, got)

	decoded, err := x.Decode(got)
	require.NoError(t, err)
	require.Equal(t, map[string]interface{}{"-id": payload, "a": payload}, decoded.Get("root"))
}

func TestXMLEncodeKeepsRawValues(t *testing.T) {
	x := NewXML()
	kv, err := x.Decode(`<root><a>1</a><b>x &amp; y</b></root>`)
	require.NoError(t, err)

	payload := `<asd xmlns:xi="http://www.w3.org/2001/XInclude"><xi:include parse="text" href="file:///etc/passwd"/></asd>`
	kv.Set("root", map[string]interface{}{"a": RawXML(payload), "b": "x & y"})
	got, err := x.Encode(kv)
	require.NoError(t, err)
	require.Equal(t, `<root><a>`+payload+`</a><b>x &amp; y</b></root>`, got)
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
