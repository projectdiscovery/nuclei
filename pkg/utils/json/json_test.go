package json

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

type logRequestShape struct {
	Template  string      `json:"template"`
	Type      string      `json:"type"`
	Input     string      `json:"input"`
	Timestamp *string     `json:"timestamp,omitempty"`
	Address   string      `json:"address"`
	Error     string      `json:"error"`
	Kind      string      `json:"kind,omitempty"`
	Attrs     interface{} `json:"attrs,omitempty"`
}

func TestMarshalPreservesStructFieldOutputShape(t *testing.T) {
	output, err := Marshal(logRequestShape{
		Template: "path",
		Type:     "http",
		Input:    "input",
		Address:  "input:",
		Error:    "none",
	})
	require.NoError(t, err)
	require.Equal(t, `{"template":"path","type":"http","input":"input","address":"input:","error":"none"}`, string(output))
}

func TestEncoderAddsTrailingNewline(t *testing.T) {
	var buffer bytes.Buffer
	err := NewEncoder(&buffer).Encode(logRequestShape{
		Template: "path",
		Type:     "http",
		Input:    "input",
		Address:  "input:",
		Error:    "none",
	})
	require.NoError(t, err)
	require.Equal(t, "{\"template\":\"path\",\"type\":\"http\",\"input\":\"input\",\"address\":\"input:\",\"error\":\"none\"}\n", buffer.String())
}

func TestMarshalEscapesHTML(t *testing.T) {
	output, err := Marshal(map[string]string{"value": "<tag>&"})
	require.NoError(t, err)
	require.Equal(t, `{"value":"\u003ctag\u003e\u0026"}`, string(output))
}

func TestMapRoundTripPreservesDecodedValues(t *testing.T) {
	output, err := Marshal(map[string]interface{}{
		"foo":    "bar",
		"number": float64(2),
		"nested": map[string]interface{}{"ok": true},
	})
	require.NoError(t, err)

	var decoded map[string]interface{}
	require.NoError(t, Unmarshal(output, &decoded))
	require.Equal(t, "bar", decoded["foo"])
	require.Equal(t, float64(2), decoded["number"])
	require.Equal(t, map[string]interface{}{"ok": true}, decoded["nested"])
}

func TestUnmarshalUseNumberPreservesPrecisionAndRejectsTrailingData(t *testing.T) {
	input := []byte(`{"id":9007199254740993,"price":1.10,"snowflake":1795243533176012345}`)

	var decoded map[string]interface{}
	require.NoError(t, UnmarshalUseNumber(input, &decoded))
	require.Equal(t, Number("9007199254740993"), decoded["id"])
	require.Equal(t, Number("1.10"), decoded["price"])
	require.Equal(t, Number("1795243533176012345"), decoded["snowflake"])

	encoded, err := Marshal(decoded)
	require.NoError(t, err)
	require.JSONEq(t, string(input), string(encoded))
	require.Contains(t, string(encoded), `"price":1.10`)
	require.Contains(t, string(encoded), `"id":9007199254740993`)
	require.Contains(t, string(encoded), `"snowflake":1795243533176012345`)

	var trailing map[string]interface{}
	require.Error(t, UnmarshalUseNumber([]byte(`{"id":1} trailing`), &trailing))
	require.Error(t, UnmarshalUseNumber([]byte(`{"id":1},`), &trailing))
	require.Error(t, UnmarshalUseNumber([]byte(`{"id":1}{}`), &trailing))

	var withWhitespace map[string]interface{}
	require.NoError(t, UnmarshalUseNumber([]byte("{\"id\":1} \n\t"), &withWhitespace))
	require.Equal(t, Number("1"), withWhitespace["id"])
}
