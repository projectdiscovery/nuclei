package structs

import (
	"testing"

	"github.com/stretchr/testify/require"
)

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
	got, err := Unpack(">HIq", packed)
	require.NoError(t, err)
	require.Equal(t, []interface{}{int(513), int(70000), int(-2)}, got)
}
