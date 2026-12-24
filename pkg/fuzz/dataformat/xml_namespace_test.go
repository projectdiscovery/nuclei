package dataformat

import (
	"encoding/xml"
	"testing"

	"github.com/stretchr/testify/require"
)

// A SOAP body carries a namespace prefix on every element, declares its
// namespaces on the envelope and puts Header before Body. None of that is
// fuzzing data: only the value under test may change, or the target rejects
// the request before it reaches the parameter.
const soapEnvelope = `<?xml version="1.0" encoding="utf-8"?>` +
	`<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">` +
	`<soap:Header><Auth><Token>abc</Token></Auth></soap:Header>` +
	`<soap:Body><Add xmlns="http://tempuri.org/"><intA>1</intA><intB>2</intB></Add></soap:Body>` +
	`</soap:Envelope>`

func TestXMLEncodeChangesOnlyTheFuzzedValue(t *testing.T) {
	x := NewXML()
	kv, err := x.Decode(soapEnvelope)
	require.NoError(t, err)

	envelope, ok := kv.Get("Envelope").(map[string]interface{})
	require.True(t, ok, "decoded envelope is %T", kv.Get("Envelope"))
	body, ok := envelope["Body"].(map[string]interface{})
	require.True(t, ok, "decoded body is %T", envelope["Body"])
	add, ok := body["Add"].(map[string]interface{})
	require.True(t, ok, "decoded add is %T", body["Add"])
	add["intA"] = "7"

	got, err := x.Encode(kv)
	require.NoError(t, err)

	want := `<?xml version="1.0" encoding="utf-8"?>` +
		`<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">` +
		`<soap:Header><Auth><Token>abc</Token></Auth></soap:Header>` +
		`<soap:Body><Add xmlns="http://tempuri.org/"><intA>7</intA><intB>2</intB></Add></soap:Body>` +
		`</soap:Envelope>`
	require.Equal(t, want, got)
}

// A namespace declaration is not a value the target can fuzz: sending a
// payload into xmlns changes the document's meaning, not the parameter.
func TestXMLDecodeDoesNotFuzzNamespaceDeclarations(t *testing.T) {
	kv, err := NewXML().Decode(soapEnvelope)
	require.NoError(t, err)

	envelope, ok := kv.Get("Envelope").(map[string]interface{})
	require.True(t, ok)
	for _, key := range []string{"-soap", "-xsi", "-xmlns"} {
		_, present := envelope[key]
		require.False(t, present, "envelope exposes namespace declaration %q as a fuzz point", key)
	}
	body := envelope["Body"].(map[string]interface{})
	add := body["Add"].(map[string]interface{})
	_, present := add["-xmlns"]
	require.False(t, present, "element exposes xmlns as a fuzz point")
	require.Equal(t, "1", add["intA"])
}

// The document the target sent is written back as it arrived, so the parts of
// it the fuzzer never touched survive byte for byte.
func TestXMLEncodeKeepsCommentsAndCDATA(t *testing.T) {
	x := NewXML()
	doc := `<root><!-- keep me --><a><![CDATA[x < y & z]]></a><b>2</b></root>`
	kv, err := x.Decode(doc)
	require.NoError(t, err)

	got, err := x.Encode(kv)
	require.NoError(t, err)
	require.Equal(t, doc, got)

	root, ok := kv.Get("root").(map[string]interface{})
	require.True(t, ok)
	root["b"] = "3"
	got, err = x.Encode(kv)
	require.NoError(t, err)
	require.Equal(t, `<root><!-- keep me --><a><![CDATA[x < y & z]]></a><b>3</b></root>`, got)
}

// A document that has to be rebuilt from the map keeps its namespace
// declarations: they are out of the map as fuzz points, not out of the output.
func TestXMLRebuildKeepsNamespaceDeclarations(t *testing.T) {
	x := NewXML()
	kv, err := x.Decode(`<Envelope xmlns="http://schemas.xmlsoap.org/soap/envelope/"><Body><a>1</a><b>2</b></Body></Envelope>`)
	require.NoError(t, err)

	// replacing the envelope drops an element, so the document is rebuilt
	kv.Set("Envelope", map[string]interface{}{"Body": map[string]interface{}{"a": "2"}})
	got, err := x.Encode(kv)
	require.NoError(t, err)
	require.Equal(t, `<Envelope xmlns="http://schemas.xmlsoap.org/soap/envelope/"><Body><a>2</a></Body></Envelope>`, got)
}

// The declaration values are decoded out of the document, so a namespace URI
// holding an ampersand has to be escaped again: written back the way it was
// decoded, the rebuilt document is no longer XML.
func TestXMLRebuildEscapesNamespaceDeclarations(t *testing.T) {
	x := NewXML()
	kv, err := x.Decode(`<r xmlns="urn:test?a=1&amp;b=2"><a>1</a><b>2</b></r>`)
	require.NoError(t, err)

	kv.Set("r", map[string]interface{}{"a": "9"})
	got, err := x.Encode(kv)
	require.NoError(t, err)
	require.Equal(t, `<r xmlns="urn:test?a=1&amp;b=2"><a>9</a></r>`, got)
	require.NoError(t, xml.Unmarshal([]byte(got), new(interface{})), "rebuilt document is not well formed: %s", got)
}

// A value the document does not have cannot be spliced into its text, so the
// document is rebuilt and the new element appears.
func TestXMLAddedValueIsRebuilt(t *testing.T) {
	x := NewXML()
	kv, err := x.Decode(`<r><a>1</a></r>`)
	require.NoError(t, err)

	kv.Set("r", map[string]interface{}{"a": "1", "b": "7"})
	got, err := x.Encode(kv)
	require.NoError(t, err)
	require.Equal(t, `<r><a>1</a><b>7</b></r>`, got)
}

// An element whose text is split by a comment has no single span to write
// back, and an unchanged value needs none.
func TestXMLUnchangedSplitTextKeepsDocument(t *testing.T) {
	x := NewXML()
	doc := `<note>a<!--x-->b</note>`
	kv, err := x.Decode(doc)
	require.NoError(t, err)

	got, err := x.Encode(kv)
	require.NoError(t, err)
	require.Equal(t, doc, got)
}

// An element the fuzzer replaced with a plain value has nowhere to carry its
// declaration, so the value is rebuilt as the element's text and the
// declaration stays on the element instead of being dropped.
func TestXMLRebuildKeepsDeclarationOfScalarElement(t *testing.T) {
	x := NewXML()
	kv, err := x.Decode(`<r><a xmlns="urn:test"><b>1</b></a></r>`)
	require.NoError(t, err)

	kv.Set("r", map[string]interface{}{"a": "changed"})
	got, err := x.Encode(kv)
	require.NoError(t, err)
	require.Equal(t, `<r><a xmlns="urn:test">changed</a></r>`, got)
	require.NoError(t, xml.Unmarshal([]byte(got), new(interface{})), "rebuilt document is not well formed: %s", got)
}

// Repeated elements decode to a slice of plain values, so a declaration on one
// of them has no map to go back on: it is put back on the slice item, or the
// rebuilt document loses both namespaces.
func TestXMLRebuildKeepsDeclarationOfRepeatedElements(t *testing.T) {
	x := NewXML()
	kv, err := x.Decode(`<r><a xmlns="urn:a"/><a xmlns="urn:b"/></r>`)
	require.NoError(t, err)

	// a new key drops the source write-back, so the document is rebuilt
	kv.Set("r", map[string]interface{}{"a": []interface{}{"", ""}, "b": "7"})
	got, err := x.Encode(kv)
	require.NoError(t, err)
	require.Contains(t, got, `xmlns="urn:a"`)
	require.Contains(t, got, `xmlns="urn:b"`)
	require.NoError(t, xml.Unmarshal([]byte(got), new(interface{})), "rebuilt document is not well formed: %s", got)
}

// A value spliced into a single-quoted attribute keeps the delimiter the
// document used, so an apostrophe in the value has to be escaped: written as
// it is, it ends the attribute and the request body is not XML any more.
func TestXMLEncodeEscapesApostropheInSingleQuotedAttribute(t *testing.T) {
	x := NewXML()
	kv, err := x.Decode(`<r id='old'>1</r>`)
	require.NoError(t, err)

	kv.Set("r", map[string]interface{}{"-id": "O'Reilly", "#text": "1"})
	got, err := x.Encode(kv)
	require.NoError(t, err)
	require.Equal(t, `<r id='O&#39;Reilly'>1</r>`, got)
	require.NoError(t, xml.Unmarshal([]byte(got), new(interface{})), "encoded document is not well formed: %s", got)
}

// An empty element holds no value, but removing one still changes the document:
// the source cannot be written back when the map no longer names it.
func TestXMLEncodeRebuildsWhenEmptyElementIsRemoved(t *testing.T) {
	x := NewXML()
	kv, err := x.Decode(`<r><a/><b>1</b></r>`)
	require.NoError(t, err)

	kv.Set("r", map[string]interface{}{"b": "1"})
	got, err := x.Encode(kv)
	require.NoError(t, err)
	require.Equal(t, `<r><b>1</b></r>`, got)
}

// The same for an empty element the map added: it has no value to write into
// the text, so the document is rebuilt and the element appears.
func TestXMLEncodeRebuildsWhenEmptyElementIsAdded(t *testing.T) {
	x := NewXML()
	kv, err := x.Decode(`<r><b>1</b></r>`)
	require.NoError(t, err)

	kv.Set("r", map[string]interface{}{"b": "1", "c": map[string]interface{}{}})
	got, err := x.Encode(kv)
	require.NoError(t, err)
	require.Equal(t, `<r><b>1</b><c/></r>`, got)
}

// An empty optional SOAP parameter is sent as <t:filter/>. Fuzzing it fills the
// element in place; rebuilding the document would drop the envelope's prefixes.
func TestXMLEncodeFillsSelfClosingElementInPlace(t *testing.T) {
	x := NewXML()
	doc := `<soap:Envelope xmlns:soap="s" xmlns:t="u"><soap:Header><t:Tok>a</t:Tok></soap:Header>` +
		`<soap:Body><t:Op><t:id>1</t:id><t:filter /></t:Op></soap:Body></soap:Envelope>`
	for payload, want := range map[string]string{
		"a<b&":  "a&lt;b&amp;",
		"<x/>":  "<x/>",
		"plain": "plain",
	} {
		kv, err := x.Decode(doc)
		require.NoError(t, err)
		op := kv.Get("Envelope").(map[string]interface{})["Body"].(map[string]interface{})["Op"].(map[string]interface{})
		if payload == "<x/>" {
			op["filter"] = RawXML(payload)
		} else {
			op["filter"] = payload
		}
		got, err := x.Encode(kv)
		require.NoError(t, err)
		require.Equal(t, `<soap:Envelope xmlns:soap="s" xmlns:t="u"><soap:Header><t:Tok>a</t:Tok></soap:Header>`+
			`<soap:Body><t:Op><t:id>1</t:id><t:filter >`+want+`</t:filter></t:Op></soap:Body></soap:Envelope>`, got)
		require.NoError(t, xml.Unmarshal([]byte(got), new(interface{})))
	}
}

// Two attributes that share a local name under different prefixes are valid
// XML; mxj keeps the last one, so the rest of the document still has to be
// written back in place instead of rebuilt.
func TestXMLEncodeKeepsDuplicateLocalAttributeNames(t *testing.T) {
	for _, tc := range []struct {
		doc, afterX, afterID string
	}{
		{
			doc:     `<r xmlns:a="urn:a" xmlns:b="urn:b" a:id="1" b:id="2"><x>1</x></r>`,
			afterX:  `<r xmlns:a="urn:a" xmlns:b="urn:b" a:id="1" b:id="2"><x>7</x></r>`,
			afterID: `<r xmlns:a="urn:a" xmlns:b="urn:b" a:id="1" b:id="9"><x>7</x></r>`,
		},
		{
			doc:    `<r xml:lang="en" lang="fr"><x>1</x></r>`,
			afterX: `<r xml:lang="en" lang="fr"><x>7</x></r>`,
		},
	} {
		x := NewXML()
		kv, err := x.Decode(tc.doc)
		require.NoError(t, err)

		r, ok := kv.Get("r").(map[string]interface{})
		require.True(t, ok, "decoded root is %T", kv.Get("r"))
		r["x"] = "7"
		got, err := x.Encode(kv)
		require.NoError(t, err)
		require.Equal(t, tc.afterX, got)
		if tc.afterID == "" {
			continue
		}
		r["-id"] = "9"
		got, err = x.Encode(kv)
		require.NoError(t, err)
		require.Equal(t, tc.afterID, got)
	}
}

// Several changed values in one encode are written back in document order.
func TestXMLEncodeChangesMultipleValues(t *testing.T) {
	x := NewXML()
	kv, err := x.Decode(soapEnvelope)
	require.NoError(t, err)

	envelope := kv.Get("Envelope").(map[string]interface{})
	header := envelope["Header"].(map[string]interface{})
	auth := header["Auth"].(map[string]interface{})
	auth["Token"] = "z"
	body := envelope["Body"].(map[string]interface{})
	add := body["Add"].(map[string]interface{})
	add["intA"] = "7"
	add["intB"] = "8"

	got, err := x.Encode(kv)
	require.NoError(t, err)
	want := `<?xml version="1.0" encoding="utf-8"?>` +
		`<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">` +
		`<soap:Header><Auth><Token>z</Token></Auth></soap:Header>` +
		`<soap:Body><Add xmlns="http://tempuri.org/"><intA>7</intA><intB>8</intB></Add></soap:Body>` +
		`</soap:Envelope>`
	require.Equal(t, want, got)
}

// An element whose only content is a namespace declaration has an empty text
// value after decoding, so a payload fuzzed into it lands in the element and
// keeps the declaration.
func TestXMLEncodeFillsDeclarationOnlyElement(t *testing.T) {
	x := NewXML()
	kv, err := x.Decode(`<r><a xmlns="urn:test"/><b>1</b></r>`)
	require.NoError(t, err)

	r, ok := kv.Get("r").(map[string]interface{})
	require.True(t, ok)
	require.Equal(t, "", r["a"])
	r["a"] = "X"
	got, err := x.Encode(kv)
	require.NoError(t, err)
	require.Equal(t, `<r><a xmlns="urn:test">X</a><b>1</b></r>`, got)
	require.NoError(t, xml.Unmarshal([]byte(got), new(interface{})), "encoded document is not well formed: %s", got)
}

// An element with nothing in it and nothing changed keeps the document as the
// target sent it, declaration and self-closing tag included.
func TestXMLUnchangedEmptyElementKeepsDocument(t *testing.T) {
	x := NewXML()
	doc := `<Add xmlns="urn:test"/>`
	kv, err := x.Decode(doc)
	require.NoError(t, err)

	got, err := x.Encode(kv)
	require.NoError(t, err)
	require.Equal(t, doc, got)
}

// A value written back into a double-quoted attribute is escaped for that
// delimiter: a quote in the value ends the attribute otherwise, and the
// ampersand is escaped once.
func TestXMLEncodeEscapesDoubleQuotedAttribute(t *testing.T) {
	x := NewXML()
	kv, err := x.Decode(`<r id="a&amp;b"><a>1</a></r>`)
	require.NoError(t, err)

	kv.Set("r", map[string]interface{}{"-id": `a"&b`, "a": "1"})
	got, err := x.Encode(kv)
	require.NoError(t, err)
	require.Equal(t, `<r id="a&quot;&amp;b"><a>1</a></r>`, got)
	require.NoError(t, xml.Unmarshal([]byte(got), new(interface{})), "encoded document is not well formed: %s", got)
}

// A payload that carries markup is written as it is, even in a single-quoted
// attribute: escaping the delimiter would stop a breakout payload from
// breaking out, which is what RawXML exists for.
func TestXMLEncodeKeepsMarkupPayloadInSingleQuotedAttribute(t *testing.T) {
	x := NewXML()
	kv, err := x.Decode(`<r id='old'>1</r>`)
	require.NoError(t, err)

	payload := RawXML(`'/><probe/><r id='`)
	kv.Set("r", map[string]interface{}{"-id": payload, "#text": "1"})
	got, err := x.Encode(kv)
	require.NoError(t, err)
	require.Equal(t, `<r id=''/><probe/><r id=''>1</r>`, got)
}
