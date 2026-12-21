package bytes

import (
	"testing"

	"github.com/projectdiscovery/goja"
	"github.com/stretchr/testify/require"
)

func newTestRuntime(t *testing.T) *goja.Runtime {
	t.Helper()
	rt := goja.New()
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
			require.Equal(t, tc.want, buf.Bytes())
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

func TestToByteGoIntegerTypes(t *testing.T) {
	valid := []struct {
		v    any
		want byte
	}{
		{int(0), 0}, {int(255), 255},
		{int8(0), 0}, {int8(127), 127},
		{int16(255), 255},
		{int32(255), 255},
		{uint(255), 255},
		{uint8(255), 255},
		{uint16(255), 255},
		{uint32(255), 255},
		{uint64(255), 255},
	}
	for _, tc := range valid {
		b, ok := toByte(tc.v)
		require.True(t, ok, "expected %T(%v) to be accepted", tc.v, tc.v)
		require.Equal(t, tc.want, b)
	}

	invalid := []any{
		int(-1), int8(-1), int16(-1), int16(256), int32(-1), int32(256),
		uint(256), uint16(256), uint32(256), uint64(256),
	}
	for _, v := range invalid {
		_, ok := toByte(v)
		require.False(t, ok, "expected %T(%v) to be rejected", v, v)
	}
}

func TestNewBufferRejectsInvalidInputs(t *testing.T) {
	tests := []struct {
		name   string
		script string
	}{
		{"string", `new Buffer("hello")`},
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
