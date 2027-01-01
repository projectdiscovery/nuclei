package structfmt

import (
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"
)

func bigInt(s string) *big.Int {
	n, ok := new(big.Int).SetString(s, 10)
	if !ok {
		panic(s)
	}
	return n
}

// Expected bytes were generated with CPython's struct module.
var pythonVectors = []struct {
	format string
	values []any
	hex    string
}{
	{"<H", []any{int64(1)}, "0100"},
	{">H", []any{int64(1)}, "0001"},
	{"!I", []any{int64(0xdeadbeef)}, "deadbeef"},
	{"<I", []any{int64(0xffffffff)}, "ffffffff"},
	{">i", []any{int64(-2)}, "fffffffe"},
	{"4I", []any{int64(1), int64(2), int64(3), int64(4)}, "01000000020000000300000004000000"},
	{">2H", []any{int64(0x0102), int64(0x0304)}, "01020304"},
	{"4sI", []any{[]byte("abcd"), int64(5)}, "6162636405000000"},
	{"6s", []any{[]byte("ab")}, "616200000000"},
	{"xHx", []any{int64(0x4142)}, "00424100"},
	{"3x", []any{}, "000000"},
	{"<q", []any{int64(-1)}, "ffffffffffffffff"},
	{">Q", []any{bigInt("9223372036854775808")}, "8000000000000000"},
	{"<Q", []any{bigInt("18446744073709551615")}, "ffffffffffffffff"},
	{"?", []any{true}, "01"},
	{"b", []any{int64(-128)}, "80"},
	{"B", []any{int64(255)}, "ff"},
	{">d", []any{2.0}, "4000000000000000"},
	{"<f", []any{1.5}, "0000c03f"},
	{"5p", []any{[]byte("hi")}, "0268690000"},
	{">HI4s", []any{int64(7), int64(0x01020304), []byte("wxyz")}, "0007010203047778797a"},
	{"c", []any{[]byte("A")}, "41"},
}

func TestPackMatchesPython(t *testing.T) {
	for _, tc := range pythonVectors {
		t.Run(tc.format, func(t *testing.T) {
			got, err := Pack(tc.format, tc.values...)
			require.NoError(t, err)
			require.Equal(t, tc.hex, hex.EncodeToString(got))

			size, err := CalcSize(tc.format)
			require.NoError(t, err)
			require.Equal(t, len(got), size)
		})
	}
}

func TestUnpackRoundTrip(t *testing.T) {
	for _, tc := range pythonVectors {
		t.Run(tc.format, func(t *testing.T) {
			data, err := hex.DecodeString(tc.hex)
			require.NoError(t, err)
			values, err := Unpack(tc.format, data)
			require.NoError(t, err)
			require.Len(t, values, len(tc.values))
			// unpacked values (including zero padding of s fields, as in
			// Python) must pack back to exactly the same bytes
			repacked, err := Pack(tc.format, values...)
			require.NoError(t, err)
			require.Equal(t, data, repacked)
		})
	}
}

func TestPackTruncation(t *testing.T) {
	// Python truncates s and p fields instead of failing
	got, err := Pack("2s", []byte("abcd"))
	require.NoError(t, err)
	require.Equal(t, "ab", string(got))

	got, err = Pack("3p", []byte("hello"))
	require.NoError(t, err)
	require.Equal(t, "026865", hex.EncodeToString(got))
}

func TestUnpackUnsigned(t *testing.T) {
	ff := []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	for format, want := range map[string]any{
		"B":  int64(255),
		"H":  int64(65535),
		">I": int64(4294967295),
		"!H": int64(65535),
		"Q":  uint64(18446744073709551615),
		"b":  int64(-1),
		"h":  int64(-1),
		"i":  int64(-1),
		"q":  int64(-1),
	} {
		values, err := Unpack(format, ff)
		require.NoError(t, err, format)
		require.Equal(t, want, values[0], format)
	}
}

func TestByteOrderSwitching(t *testing.T) {
	got, err := Pack(">H<H", int64(1), int64(1))
	require.NoError(t, err)
	require.Equal(t, "00010100", hex.EncodeToString(got))

	values, err := Unpack(">H<H", got)
	require.NoError(t, err)
	require.Equal(t, []any{int64(1), int64(1)}, values)
}

func TestWhitespaceAndZeroCounts(t *testing.T) {
	got, err := Pack(" > H  I ", int64(1), int64(2))
	require.NoError(t, err)
	require.Equal(t, "000100000002", hex.EncodeToString(got))

	got, err = Pack("0sB", []byte("ignored"), int64(9))
	require.NoError(t, err)
	require.Equal(t, "09", hex.EncodeToString(got))
}

func TestUnpackFrom(t *testing.T) {
	data := []byte{0xaa, 0xbb, 0x00, 0x05, 0x01}
	values, err := (mustParse(t, ">HB")).UnpackFrom(data, 2)
	require.NoError(t, err)
	require.Equal(t, []any{int64(5), int64(1)}, values)

	_, err = mustParse(t, ">H").UnpackFrom(data, 4)
	require.ErrorContains(t, err, "needs 2 bytes, only 1 available")

	_, err = mustParse(t, ">H").UnpackFrom(data, 9)
	require.ErrorContains(t, err, "outside data")
}

func TestIntegerConversions(t *testing.T) {
	// numbers exported from javascript arrive as int64, float64 or *big.Int
	got, err := Pack(">I", 7.0)
	require.NoError(t, err)
	require.Equal(t, "00000007", hex.EncodeToString(got))

	got, err = Pack(">d", int64(2))
	require.NoError(t, err)
	require.Equal(t, "4000000000000000", hex.EncodeToString(got))

	got, err = Pack("B", true)
	require.NoError(t, err)
	require.Equal(t, "01", hex.EncodeToString(got))

	got, err = Pack("c", int64(0x41))
	require.NoError(t, err)
	require.Equal(t, "41", hex.EncodeToString(got))

	got, err = Pack("4s", "ab")
	require.NoError(t, err)
	require.Equal(t, "61620000", hex.EncodeToString(got))

	got, err = Pack("3s", []any{int64(1), int64(2), int64(3)})
	require.NoError(t, err)
	require.Equal(t, "010203", hex.EncodeToString(got))
}

// Every one of these panicked, silently corrupted data or was rejected by the
// previous gostruct-based implementation; all must now be clean errors.
func TestPackErrors(t *testing.T) {
	cases := []struct {
		name   string
		format string
		values []any
		errMsg string
	}{
		{"missing value", "II", []any{int64(1)}, "expects 2 values, got 1"},
		{"extra value", "I", []any{int64(1), int64(2)}, "expects 1 values, got 2"},
		{"B overflow", "B", []any{int64(256)}, "out of range [0, 255]"},
		{"B negative", "B", []any{int64(-1)}, "out of range [0, 255]"},
		{"b overflow", "b", []any{int64(128)}, "out of range [-128, 127]"},
		{"H overflow", "H", []any{int64(65536)}, "out of range"},
		{"I negative", "I", []any{int64(-1)}, "out of range"},
		{"Q negative", "Q", []any{int64(-1)}, "out of range for uint64"},
		{"q overflow", "q", []any{bigInt("9223372036854775808")}, "out of range for int64"},
		{"unsafe float for Q", ">Q", []any{9223372036854775808.0}, "pass a BigInt"},
		{"fractional int", "I", []any{1.5}, "not an integer"},
		{"string for int", "I", []any{"1"}, "expected an integer"},
		{"c too long", "c", []any{[]byte("AB")}, "exactly 1 byte"},
		{"bad bytes for s", "4s", []any{[]any{int64(300)}}, "out of byte range"},
		{"float32 overflow", "f", []any{1e300}, "too large for float32"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.NotPanics(t, func() {
				_, err := Pack(tc.format, tc.values...)
				require.ErrorContains(t, err, tc.errMsg)
			})
		})
	}
}

func TestParseErrors(t *testing.T) {
	cases := map[string]string{
		"Z":            "unknown format character",
		"4":            "repeat count given without format character",
		"4>I":          "count given before byte order marker",
		"4 I":          "whitespace between count and field",
		"300p":         "exceeds 256",
		"99999999999s": "too large",
		"70000000s":    "too large",
		"9000000Q":     "exceeds",
		"67108864B":    "more than 1048576 values", // fits the size limit but would expand to 64M fields
		"1048577?":     "more than 1048576 values",
	}
	for format, errMsg := range cases {
		t.Run(format, func(t *testing.T) {
			require.NotPanics(t, func() {
				_, err := Parse(format)
				require.ErrorContains(t, err, errMsg)
			})
		})
	}
}

func TestUnpackShortData(t *testing.T) {
	require.NotPanics(t, func() {
		_, err := Unpack(">I", []byte{1, 2})
		require.ErrorContains(t, err, "needs 4 bytes, only 2 available")
	})
	// trailing data is ignored, like the previous implementation
	values, err := Unpack(">H", []byte{0, 1, 2, 3})
	require.NoError(t, err)
	require.Equal(t, []any{int64(1)}, values)
}

func mustParse(t *testing.T, format string) *Format {
	t.Helper()
	f, err := Parse(format)
	require.NoError(t, err)
	return f
}

func TestLengthBounds(t *testing.T) {
	n, err := Length(int64(70000))
	require.NoError(t, err)
	require.Equal(t, 70000, n)

	n, err = Length(uint64(1 << 20))
	require.NoError(t, err)
	require.Equal(t, 1<<20, n)

	_, err = Length(int64(-1))
	require.ErrorContains(t, err, "cannot be negative")
	_, err = Length(uint64(1<<62) + 1)
	require.ErrorContains(t, err, "too large")
	_, err = Length("5")
	require.ErrorContains(t, err, "must be an integer field")
}
