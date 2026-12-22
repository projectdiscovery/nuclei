package byteconv

import (
	"math"
	"testing"

	"github.com/projectdiscovery/goja"
	"github.com/stretchr/testify/require"
)

func TestToBytes(t *testing.T) {
	for _, tc := range []struct {
		name  string
		value any
		want  []byte
		err   string
	}{
		{name: "nil", value: nil, want: nil},
		{name: "string", value: "hi", want: []byte("hi")},
		{name: "byte slice", value: []byte{1, 2}, want: []byte{1, 2}},
		{name: "empty array", value: []interface{}{}, want: []byte{}},
		{name: "int64 array", value: []interface{}{int64(0), int64(255)}, want: []byte{0, 255}},
		{name: "int array", value: []interface{}{1, 2}, want: []byte{1, 2}},
		{name: "integral float", value: []interface{}{float64(7)}, want: []byte{7}},
		{name: "too large", value: []interface{}{int64(256)}, err: "byte 0 is 256, outside 0-255"},
		{name: "negative", value: []interface{}{int64(-1)}, err: "byte 0 is -1, outside 0-255"},
		{name: "fraction", value: []interface{}{float64(1.5)}, err: "byte 0 is 1.5, not an integer"},
		{name: "fraction over range", value: []interface{}{float64(256.7)}, err: "byte 0 is 256.7, not an integer"},
		{name: "not a number", value: []interface{}{"x"}, err: "byte 0 is string, not a number"},
		{name: "not bytes", value: map[string]interface{}{}, err: "expected an array of bytes or a string"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ToBytes(tc.value)
			if tc.err != "" {
				require.Error(t, err)
				require.Contains(t, err.Error(), tc.err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}

func TestToBytesAcceptsEveryIntegerType(t *testing.T) {
	got, err := ToBytes([]interface{}{int(1), int8(2), int16(3), int32(4), uint(5), uint8(6), uint16(7), uint32(8), uint64(9), int64(10)})
	require.NoError(t, err)
	require.Equal(t, []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}, got)
}

func TestToBytesRejectsTheEdgeOfTheRange(t *testing.T) {
	for _, value := range []any{
		[]interface{}{int(-1)}, []interface{}{int8(-1)}, []interface{}{int16(256)},
		[]interface{}{int32(256)}, []interface{}{uint(256)}, []interface{}{uint16(256)},
		[]interface{}{uint32(256)}, []interface{}{uint64(256)}, []interface{}{math.NaN()},
		[]interface{}{math.Inf(1)}, []interface{}{int64(5), int64(0x100)},
	} {
		_, err := ToBytes(value)
		require.Error(t, err, "%#v", value)
	}
}

func TestToBytesCopiesItsInput(t *testing.T) {
	src := []byte{1, 2, 3}
	got, err := ToBytes(src)
	require.NoError(t, err)
	require.Equal(t, src, got)

	got[0] = 9
	require.Equal(t, byte(1), src[0], "the conversion must not alias its input")

	buffer := goja.New().NewArrayBuffer([]byte{4, 5})
	fromBuffer, err := ToBytes(buffer)
	require.NoError(t, err)
	require.Equal(t, []byte{4, 5}, fromBuffer)
	fromBuffer[0] = 9
	require.Equal(t, byte(4), buffer.Bytes()[0])
}

// A typed array other than Uint8Array reaches Go as a slice of its element
// type. goja's own []byte conversion read the bytes the slice occupies, and
// these are the values it produced, so the conversion keeps them.
func TestToBytesKeepsTypedArrayBytes(t *testing.T) {
	for _, tc := range []struct {
		name  string
		value any
		want  []byte
	}{
		{"int8 array", []int8{65, 66}, []byte{0x41, 0x42}},
		{"int8 negative", []int8{-1}, []byte{0xff}},
		{"int16 array", []int16{256}, []byte{0x00, 0x01}},
		{"uint16 array", []uint16{256}, []byte{0x00, 0x01}},
		{"uint32 array", []uint32{1, 2}, []byte{1, 0, 0, 0, 2, 0, 0, 0}},
		{"float32 array", []float32{1.5}, []byte{0x00, 0x00, 0xc0, 0x3f}},
		{"float64 array", []float64{1.5}, []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf8, 0x3f}},
		{"empty typed array", []int8{}, []byte{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ToBytes(tc.value)
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}

// A real DataView gives the bytes it views. An object that only claims to be
// one, with an offset or length past its buffer, is rejected without slicing
// out of range, including when offset plus length overflows.
func TestToBytesReadsADataView(t *testing.T) {
	vm := goja.New()
	value, err := vm.RunString(`new DataView(new Uint8Array([1, 2, 3, 4]).buffer, 1, 2)`)
	require.NoError(t, err)
	got, err := ToBytes(value)
	require.NoError(t, err)
	require.Equal(t, []byte{2, 3}, got)

	for _, script := range []string{
		`({[Symbol.toStringTag]: "DataView", buffer: new ArrayBuffer(4), byteOffset: 4.7e18, byteLength: 4.7e18})`,
		`({[Symbol.toStringTag]: "DataView", buffer: new ArrayBuffer(4), byteOffset: 2, byteLength: 3})`,
		`({[Symbol.toStringTag]: "DataView", buffer: new ArrayBuffer(4), byteOffset: -1, byteLength: 1})`,
		`({[Symbol.toStringTag]: "DataView", buffer: [1, 2], byteOffset: 0, byteLength: 2})`,
	} {
		value, err := vm.RunString(script)
		require.NoError(t, err, script)
		require.NotPanics(t, func() { _, err = ToBytes(value) }, script)
		require.Error(t, err, script)
	}
}
