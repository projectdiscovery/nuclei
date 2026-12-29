package dataformat

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// A pretty-printed element carries its value between two runs of whitespace, so
// the text of the element arrives in more than one run. The value still has to
// be written back in place: rebuilding the document from the map drops the
// prefixes and the element order, and the target rejects the request.
func TestXMLEncodeKeepsEnvelopeWhenTextIsIndented(t *testing.T) {
	doc := `<?xml version="1.0" encoding="utf-8"?>` +
		`<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">` +
		`<soap:Body><t:xml xmlns:t="urn:t">` + "\n <![CDATA[<q/>]]>\n" + `</t:xml></soap:Body>` +
		`</soap:Envelope>`

	x := NewXML()
	kv, err := x.Decode(doc)
	require.NoError(t, err)

	envelope := kv.Get("Envelope").(map[string]interface{})
	body := envelope["Body"].(map[string]interface{})
	xmlElement, ok := body["xml"].(map[string]interface{})
	require.True(t, ok, "decoded element is %T", body["xml"])
	xmlElement["#text"] = "7"

	got, err := x.Encode(kv)
	require.NoError(t, err)

	require.Contains(t, got, "<soap:Envelope", "the envelope lost its prefix")
	require.Contains(t, got, `xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"`, "the envelope lost its declaration")
	require.Contains(t, got, "7")
	require.NotContains(t, got, "<![CDATA[<q/>]]>")
}
