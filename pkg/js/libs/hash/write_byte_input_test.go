package hash

import (
	"testing"

	"github.com/projectdiscovery/goja"
	"github.com/stretchr/testify/require"
)

// goja's own conversion of a JavaScript array to []byte wraps each element
// into a byte without an error: [256] arrives as 0x00, [-1] as 0xFF and [1.5]
// as 0x01. A chunk built by arithmetic in a template would then hash something
// other than what the template wrote, and nothing would report it, so Write
// reads the value itself and rejects the element instead.
func TestWriteRejectsValueThatIsNotAByte(t *testing.T) {
	for _, tc := range []struct{ script, want string }{
		{`h.Write([256])`, "index 0: value 256 is out of byte range 0-255"},
		{`h.Write([-1])`, "index 0: value -1 is out of byte range 0-255"},
		{`h.Write([1.5])`, "index 0: value 1.5 is not an integer"},
		{`h.Write([256.7])`, "index 0: value 256.7 is not an integer"},
		{`h.Write([104, 300])`, "index 1: value 300 is out of byte range 0-255"},
		{`h.Write({})`, "expected bytes"},
	} {
		t.Run(tc.script, func(t *testing.T) {
			vm := goja.New()
			h, err := New("sha256")
			require.NoError(t, err)
			require.NoError(t, vm.Set("h", h))

			_, err = vm.RunString(tc.script)
			require.Error(t, err)
			require.Contains(t, err.Error(), tc.want)
		})
	}
}

// A valid array still hashes the bytes it names, and a string still works.
func TestWriteKeepsWorkingForBytes(t *testing.T) {
	want := "8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4" // sha256("hi")

	vm := goja.New()
	h, err := New("sha256")
	require.NoError(t, err)
	require.NoError(t, vm.Set("h", h))
	_, err = vm.RunString(`h.Write([104, 105])`)
	require.NoError(t, err)
	sum, err := h.Sum()
	require.NoError(t, err)
	require.Equal(t, want, sum)

	byString, err := New("sha256")
	require.NoError(t, err)
	require.NoError(t, byString.WriteString("hi"))
	sum, err = byString.Sum()
	require.NoError(t, err)
	require.Equal(t, want, sum)

	byGoSlice, err := New("sha256")
	require.NoError(t, err)
	require.NoError(t, byGoSlice.Write(vm.ToValue([]byte("hi"))))
	sum, err = byGoSlice.Sum()
	require.NoError(t, err)
	require.Equal(t, want, sum)

	byDataView, err := New("sha256")
	require.NoError(t, err)
	require.NoError(t, vm.Set("dv", byDataView))
	_, err = vm.RunString(`dv.Write(new DataView(new Uint8Array([0, 104, 105, 0]).buffer, 1, 2))`)
	require.NoError(t, err)
	sum, err = byDataView.Sum()
	require.NoError(t, err)
	require.Equal(t, want, sum)
}
