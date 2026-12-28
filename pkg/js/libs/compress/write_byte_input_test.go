package compress

import (
	"testing"

	"github.com/projectdiscovery/goja"
	jsutils "github.com/projectdiscovery/nuclei/v3/pkg/js/utils"
	"github.com/stretchr/testify/require"
)

// goja's own conversion of a JavaScript array to []byte wraps each element:
// [256] becomes a 0x00 chunk, [-1] becomes 0xFF and [1.5] becomes 0x01. That
// chunk would then be fed to the decompressor as if the template had written
// it, so Write reads the value itself and rejects an element that is not a
// byte.
func TestWriteRejectsValueThatIsNotAByte(t *testing.T) {
	for _, tc := range []struct{ script, want string }{
		{`d.Write([256])`, "index 0: value 256 is out of byte range 0-255"},
		{`d.Write([-1])`, "index 0: value -1 is out of byte range 0-255"},
		{`d.Write([1.5])`, "index 0: value 1.5 is not an integer"},
		{`d.Write([31, 139, 8, 300])`, "index 3: value 300 is out of byte range 0-255"},
	} {
		t.Run(tc.script, func(t *testing.T) {
			d, err := NewDecoder(t.Context(), "gzip")
			require.NoError(t, err)

			vm := goja.New()
			vm.SetContextValue(jsutils.RuntimeContextKey, vm)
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

// A chunk handed over as a DataView decodes the bytes the view covers.
func TestWriteKeepsDataViewBytes(t *testing.T) {
	data := []byte("nuclei streaming decoder byte input")
	d, err := NewDecoder(t.Context(), "gzip")
	require.NoError(t, err)

	vm := goja.New()
	vm.SetContextValue(jsutils.RuntimeContextKey, vm)
	require.NoError(t, vm.Set("d", d))
	require.NoError(t, vm.Set("input", vm.NewArrayBuffer(compressed(t, "gzip", data))))
	value, err := vm.RunString(`d.Write(new DataView(input))`)
	require.NoError(t, err)
	require.Equal(t, data, value.Export())
}
