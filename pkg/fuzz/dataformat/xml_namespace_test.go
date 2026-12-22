package dataformat

import (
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
