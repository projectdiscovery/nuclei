package compress

import (
	"testing"

	"github.com/projectdiscovery/goja"
	"github.com/stretchr/testify/require"
)

// A JavaScript array reaches Write as []byte through goja's conversion, which
// wraps each element: [256] becomes a 0x00 chunk, [-1] becomes 0xFF and [1.5]
// becomes 0x01. That chunk is then fed to the decompressor as if the template
// had written it, so an element that cannot be a byte is rejected instead.
func TestWriteRejectsValueThatIsNotAByte(t *testing.T) {
	for _, tc := range []struct{ script, want string }{
		{`d.Write([256])`, "byte 0 is 256, outside 0-255"},
		{`d.Write([-1])`, "byte 0 is -1, outside 0-255"},
		{`d.Write([1.5])`, "byte 0 is 1.5, not an integer"},
		{`d.Write([31, 139, 8, 300])`, "byte 3 is 300, outside 0-255"},
	} {
		t.Run(tc.script, func(t *testing.T) {
			d, err := NewDecoder(t.Context(), "gzip")
			require.NoError(t, err)

			vm := goja.New()
			require.NoError(t, vm.Set("d", d))
			_, err = vm.RunString(tc.script)
			require.Error(t, err)
			require.Contains(t, err.Error(), tc.want)
		})
	}
}

// A chunk the template wrote correctly still decodes.
func TestWriteKeepsWorkingForBytes(t *testing.T) {
	data := []byte("nuclei streaming decoder byte input")
	input := compressed(t, "gzip", data)

	d, err := NewDecoder(t.Context(), "gzip")
	require.NoError(t, err)
	decoded, err := decodeInChunks(t, d, input)
	require.NoError(t, err)
	require.Equal(t, data, decoded)
}

// goja's own []byte conversion passed the bytes a DataView views, so a chunk
// handed over as a DataView still decodes.
func TestWriteKeepsDataViewBytes(t *testing.T) {
	data := []byte("nuclei streaming decoder byte input")
	d, err := NewDecoder(t.Context(), "gzip")
	require.NoError(t, err)

	vm := goja.New()
	require.NoError(t, vm.Set("d", d))
	require.NoError(t, vm.Set("input", vm.NewArrayBuffer(compressed(t, "gzip", data))))
	value, err := vm.RunString(`d.Write(new DataView(input))`)
	require.NoError(t, err)
	require.Equal(t, data, value.Export())
}
