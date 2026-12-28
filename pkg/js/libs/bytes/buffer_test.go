package bytes

import (
	"testing"

	"github.com/projectdiscovery/goja"
	jsutils "github.com/projectdiscovery/nuclei/v3/pkg/js/utils"
	"github.com/stretchr/testify/require"
)

func newTestRuntime(t *testing.T) *goja.Runtime {
	t.Helper()
	rt := goja.New()
	rt.SetContextValue(jsutils.RuntimeContextKey, rt)
	require.NoError(t, rt.Set("Buffer", NewBuffer))
	return rt
}

func TestNewBufferAcceptsJSByteInputs(t *testing.T) {
	tests := []struct {
		name   string
		script string
		want   []byte
	}{
		{
			name:   "no arguments",
			script: `new Buffer()`,
			want:   nil,
		},
		{
			name:   "undefined argument",
			script: `new Buffer(undefined)`,
			want:   nil,
		},
		{
			name:   "null argument",
			script: `new Buffer(null)`,
			want:   nil,
		},
		{
			name:   "js array of bytes",
			script: `new Buffer([1, 2, 3, 255])`,
			want:   []byte{1, 2, 3, 255},
		},
		{
			name:   "js array lower bound",
			script: `new Buffer([0])`,
			want:   []byte{0},
		},
		{
			name:   "empty js array",
			script: `new Buffer([])`,
			want:   []byte{},
		},
		{
			name:   "Uint8Array",
			script: `new Buffer(new Uint8Array([4, 5, 6]))`,
			want:   []byte{4, 5, 6},
		},
		{
			name:   "ArrayBuffer",
			script: `new Buffer(new Uint8Array([7, 8, 9]).buffer)`,
			want:   []byte{7, 8, 9},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rt := newTestRuntime(t)
			val, err := rt.RunString(tc.script)
			require.NoError(t, err)
			buf, ok := val.Export().(*Buffer)
			require.True(t, ok, "expected *Buffer, got %T", val.Export())
			require.Equal(t, tc.want, buf.buf)
		})
	}
}

func TestNewBufferCopiesInputSlice(t *testing.T) {
	rt := newTestRuntime(t)
	val, err := rt.RunString(`
		const view = new Uint8Array([1, 2, 3]);
		const buf = new Buffer(view);
		view[0] = 42;
		buf.Hex();
	`)
	require.NoError(t, err)
	require.Equal(t, "010203", val.String(), "mutating caller Uint8Array must not corrupt Buffer")
}

func TestNewBufferCopiesArrayBuffer(t *testing.T) {
	rt := newTestRuntime(t)
	val, err := rt.RunString(`
		const ab = new ArrayBuffer(3);
		const view = new Uint8Array(ab);
		view[0] = 1;
		const buf = new Buffer(ab);
		view[0] = 42;
		buf.Hex();
	`)
	require.NoError(t, err)
	require.Equal(t, "010000", val.String(), "mutating caller ArrayBuffer must not corrupt Buffer")
}

func TestNewBufferAcceptsGoIntegerArray(t *testing.T) {
	rt := newTestRuntime(t)
	require.NoError(t, rt.Set("goByteArray", func() []interface{} {
		return []interface{}{int(1), int8(2), int16(3), int32(4), uint(5), uint8(6), uint16(7), uint32(8), uint64(9)}
	}))
	val, err := rt.RunString(`new Buffer(goByteArray()).Hex()`)
	require.NoError(t, err)
	require.Equal(t, "010203040506070809", val.String())

	require.NoError(t, rt.Set("goOutOfRange", func() []interface{} {
		return []interface{}{int(256)}
	}))
	_, err = rt.RunString(`new Buffer(goOutOfRange())`)
	require.Error(t, err)
}

func TestNewBufferRejectsInvalidInputs(t *testing.T) {
	tests := []struct {
		name   string
		script string
	}{
		{"number", `new Buffer(123)`},
		{"object", `new Buffer({})`},
		{"array negative byte", `new Buffer([-1])`},
		{"array byte overflow", `new Buffer([256])`},
		{"array fractional number", `new Buffer([1.5])`},
		{"array negative fractional number", `new Buffer([-1.5])`},
		{"array NaN", `new Buffer([NaN])`},
		{"array Infinity", `new Buffer([Infinity])`},
		{"array non-numeric element", `new Buffer(["a"])`},
		{"cyclic array", `const a = []; a[0] = a; new Buffer(a)`},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rt := newTestRuntime(t)
			_, err := rt.RunString(tc.script)
			require.Error(t, err)
		})
	}
}
