package bytes

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// The constructor rejects a value that is not a byte. Write takes the same
// inputs, so it has to reject them the same way: before this change it wrapped
// 256 to 0x00, -1 to 0xff and 1.5 to 0x01, and appended them without an error.
func TestWriteValidatesLikeTheConstructor(t *testing.T) {
	rt := newTestRuntime(t)
	for _, test := range []struct{ script, want string }{
		{`var b = new Buffer(); b.Write([256])`, "outside 0-255"},
		{`var b = new Buffer(); b.Write([-1])`, "outside 0-255"},
		{`var b = new Buffer(); b.Write([1.5])`, "not an integer"},
		{`var b = new Buffer(); b.Write([0x41, 0x100])`, "outside 0-255"},
		{`var b = new Buffer(); b.Write([300])`, "outside 0-255"},
	} {
		_, err := rt.RunString(test.script)
		require.Error(t, err, test.script)
		require.Contains(t, err.Error(), test.want, test.script)
	}
}

func TestWriteKeepsWhatItAccepted(t *testing.T) {
	rt := newTestRuntime(t)
	tests := []struct{ script, want string }{
		{`var b = new Buffer(); b.Write([1,2,3]); b.Hex()`, "010203"},
		{`var b = new Buffer(); b.Write(new Uint8Array([7,8])); b.Hex()`, "0708"},
		{`var b = new Buffer(); b.Write(new Uint8Array([1,2]).buffer); b.Hex()`, "0102"},
		{`var b = new Buffer(); b.Write("AB"); b.Hex()`, "4142"},
		{`var b = new Buffer(); b.Write([]); b.Hex()`, ""},
		{`var b = new Buffer(); b.WriteString("A").Write([66]).WriteString("C"); b.String()`, "ABC"},
	}
	for _, test := range tests {
		value, err := rt.RunString(test.script)
		require.NoError(t, err, test.script)
		require.Equal(t, test.want, value.String(), test.script)
	}
}

// A buffer that handed out its own slice could be rewritten by the caller, and
// a view taken before a growing Write silently stopped matching the buffer.
func TestBytesReturnsACopy(t *testing.T) {
	rt := newTestRuntime(t)

	value, err := rt.RunString(`var b = new Buffer([1,2,3]); var a = b.Bytes(); a[0] = 9; b.Hex()`)
	require.NoError(t, err)
	require.Equal(t, "010203", value.String())

	value, err = rt.RunString(`var c = new Buffer([1,2]); var view = c.Bytes(); c.Write([3,4]); view.length + "|" + c.Hex()`)
	require.NoError(t, err)
	require.Equal(t, "2|01020304", value.String())
}

// A typed array other than Uint8Array used to reach the method as a []byte of
// the bytes it occupies. Reading the value as a goja.Value keeps that: the
// conversion reads the same bytes, so a template that packs a struct into a
// typed array writes what it wrote before.
func TestWriteKeepsTypedArrayBytes(t *testing.T) {
	rt := newTestRuntime(t)
	for _, test := range []struct{ script, want string }{
		{`var b = new Buffer(); b.Write(new Int8Array([65,66])); b.Hex()`, "4142"},
		{`var b = new Buffer(); b.Write(new Int8Array([-1])); b.Hex()`, "ff"},
		{`var b = new Buffer(); b.Write(new Int16Array([256])); b.Hex()`, "0001"},
		{`var b = new Buffer(); b.Write(new Float32Array([1.5])); b.Hex()`, "0000c03f"},
		{`var b = new Buffer(); b.Write(new Uint32Array([1,2])); b.Hex()`, "0100000002000000"},
	} {
		value, err := rt.RunString(test.script)
		require.NoError(t, err, test.script)
		require.Equal(t, test.want, value.String(), test.script)
	}
}

// goja's own []byte conversion wrote the bytes a DataView views, so Write keeps
// writing them, from the view's offset and for its length only.
func TestWriteKeepsDataViewBytes(t *testing.T) {
	rt := newTestRuntime(t)
	for _, test := range []struct{ script, want string }{
		{`var b = new Buffer(); b.Write(new DataView(new Uint8Array([1,2]).buffer)); b.Hex()`, "0102"},
		{`var b = new Buffer(); b.Write(new DataView(new Uint8Array([1,2,3,4]).buffer, 1, 2)); b.Hex()`, "0203"},
		{`var v = new DataView(new ArrayBuffer(4)); v.setUint32(0, 0x01020304); var b = new Buffer(); b.Write(v); b.Hex()`, "01020304"},
		{`var b = new Buffer(); b.Write(new DataView(new Uint8Array([1,2]).buffer).buffer); b.Hex()`, "0102"},
		{`new Buffer(new DataView(new Uint8Array([9,1,2]).buffer, 1, 2)).Hex()`, "0102"},
	} {
		value, err := rt.RunString(test.script)
		require.NoError(t, err, test.script)
		require.Equal(t, test.want, value.String(), test.script)
	}

	_, err := rt.RunString(`var b = new Buffer(); b.Write({buffer: new ArrayBuffer(2), byteOffset: 0, byteLength: 2})`)
	require.Error(t, err, "a plain object that looks like a view is not one")

	// A Go slice returned by a library was converted element by element before
	// this change, including []int such as ipmi.GetCipherSuites returns.
	require.NoError(t, rt.Set("goInts", func() []int { return []int{1, 2} }))
	value, err := rt.RunString(`var b = new Buffer(); b.Write(goInts()); b.Hex()`)
	require.NoError(t, err)
	require.Equal(t, "0102", value.String())
	value, err = rt.RunString(`new Buffer(goInts()).Hex()`)
	require.NoError(t, err)
	require.Equal(t, "0102", value.String())
}
