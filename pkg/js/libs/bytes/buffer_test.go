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
