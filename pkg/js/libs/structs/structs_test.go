package structs

import (
	"testing"

	"github.com/projectdiscovery/goja"
	"github.com/stretchr/testify/require"
)

// goja's own []byte conversion wrapped [256, 1] to 00 01 and unpacked 1; the
// element is reported instead, and a DataView still unpacks the bytes it views.
func TestUnpackTakesBytesAsWritten(t *testing.T) {
	vm := goja.New()
	require.NoError(t, vm.Set("Unpack", Unpack))

	_, err := vm.RunString(`Unpack('>H', [256, 1])`)
	require.ErrorContains(t, err, "byte 0 is 256, outside 0-255")

	for _, script := range []string{
		`Unpack('>H', [1, 2])[0]`,
		`Unpack('>H', new Uint8Array([1, 2]))[0]`,
		`Unpack('>H', new DataView(new Uint8Array([9, 1, 2]).buffer, 1))[0]`,
	} {
		value, err := vm.RunString(script)
		require.NoError(t, err, script)
		require.Equal(t, int64(0x0102), value.ToInteger(), script)
	}
}

func TestPack(t *testing.T) {
	tests := []struct {
		name   string
		format string
		msg    interface{}
		want   []byte
	}{
		{"single int64", "H", int64(7), []byte{7, 0}},
		{"big endian mix", ">HI", []interface{}{int64(1), int64(2)}, []byte{0, 1, 0, 0, 0, 2}},
		{"typed int slice", ">HH", []int{1, 2}, []byte{0, 1, 0, 2}},
		{"typed int64 slice", ">HH", []int64{1, 2}, []byte{0, 1, 0, 2}},
		{"whole float64", "B", float64(5), []byte{5}},
		{"fixed string padded", "4s", "ab", []byte{'a', 'b', 0, 0}},
		{"fixed string truncated", "2s", "abcd", []byte{'a', 'b'}},
		{"string from bytes", "2s", []byte("ab"), []byte{'a', 'b'}},
		{"bool", "?", []interface{}{true}, []byte{1}},
		{"float32 from float64", ">f", float64(1.5), []byte{0x3f, 0xc0, 0, 0}},
		{"no values for no codes", ">", nil, []byte{}},
		{"unsigned literal for b", "b", int64(0xff), []byte{0xff}},
		{"signed value for B", "B", int64(-1), []byte{0xff}},
		{"signed value for H", ">H", int64(-1), []byte{0xff, 0xff}},
		{"unsigned literal for h", ">h", int64(0xffff), []byte{0xff, 0xff}},
		{"high bit I", ">I", int64(0xffffffff), []byte{0xff, 0xff, 0xff, 0xff}},
		{"signed value for I", ">I", int64(-1), []byte{0xff, 0xff, 0xff, 0xff}},
		{"high bit L", ">L", float64(0x80000000), []byte{0x80, 0, 0, 0}},
		{"unsigned literal for i", ">i", int64(0xffffffff), []byte{0xff, 0xff, 0xff, 0xff}},
		{"signed value for Q", ">Q", int64(-1), []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got []byte
			var err error
			require.NotPanics(t, func() { got, err = Pack(tt.format, tt.msg) })
			require.NoError(t, err)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestPackReturnsErrorsInsteadOfPanicking(t *testing.T) {
	tests := []struct {
		name   string
		format string
		msg    interface{}
	}{
		{"too few values", ">HI", []interface{}{int64(1)}},
		{"no values", "H", []interface{}{}},
		{"nil value list", "H", nil},
		{"too many values", "H", []interface{}{int64(1), int64(2)}},
		{"string for int", "H", "a"},
		{"fractional float for int", "H", float64(1.5)},
		{"int for string", "2s", int64(1)},
		{"string without width", "s", "abc"},
		{"unknown token", "z", int64(1)},
		{"dangling count", "4", int64(1)},
		{"b beyond width", "b", int64(256)},
		{"B below width", "B", int64(-129)},
		{"H beyond width", "H", int64(65536)},
		{"h below width", "h", int64(-32769)},
		{"I beyond width", "I", int64(1) << 32},
		{"L below width", "L", int64(-2147483649)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.NotPanics(t, func() {
				_, err := Pack(tt.format, tt.msg)
				require.Error(t, err)
			})
		})
	}
}

func TestPackDoesNotModifyArguments(t *testing.T) {
	args := []interface{}{int64(1), int64(2)}
	_, err := Pack(">HH", args)
	require.NoError(t, err)
	require.Equal(t, []interface{}{int64(1), int64(2)}, args)
}

func TestPackUnpackRoundTrip(t *testing.T) {
	packed, err := Pack(">HIq", []interface{}{int64(513), int64(70000), int64(-2)})
	require.NoError(t, err)
	got, err := Unpack(">HIq", goja.New().ToValue(packed))
	require.NoError(t, err)
	require.Equal(t, []interface{}{int(513), int(70000), int(-2)}, got)
}

func TestPackUnpackRoundTripHighBits(t *testing.T) {
	format := ">hHiIlLqQ"
	size, err := StructsCalcSize(format)
	require.NoError(t, err)
	data := make([]byte, size)
	for i := range data {
		data[i] = 0xff
	}
	values, err := unpack(format, data)
	require.NoError(t, err)
	packed, err := Pack(format, values)
	require.NoError(t, err)
	require.Equal(t, data, packed)
}
