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
