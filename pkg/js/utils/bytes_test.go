package utils

import (
	"context"
	"testing"

	"github.com/projectdiscovery/goja"
	"github.com/stretchr/testify/require"
)

func jsValue(t *testing.T, rt *goja.Runtime, code string) goja.Value {
	t.Helper()
	v, err := rt.RunString(code)
	require.NoError(t, err)
	return v
}

func TestToBytesAcceptedValues(t *testing.T) {
	rt := goja.New()
	require.NoError(t, rt.Set("goBytes", []byte{0xde, 0xad}))

	cases := map[string][]byte{
		`new Uint8Array([0, 128, 255])`:               {0x00, 0x80, 0xff},
		`new Uint8ClampedArray([1, 2])`:               {0x01, 0x02},
		`new Uint8Array([1, 2, 3, 4]).subarray(1, 3)`: {0x02, 0x03},
		`new Uint8Array([9, 8]).buffer`:               {0x09, 0x08},
		`new Int8Array([-1, 1])`:                      {0xff, 0x01},
		`new Uint16Array([1, 255])`:                   {0x01, 0xff},
		`[0x41, 0xff, 0]`:                             {0x41, 0xff, 0x00},
		`[2.0]`:                                       {0x02},
		`"AB"`:                                        {0x41, 0x42},
		`"é"`:                                         {0xc3, 0xa9}, // strings are UTF-8, like Node
		`goBytes`:                                     {0xde, 0xad},
		`new DataView(new Uint8Array([1, 2, 3, 4]).buffer, 1, 2)`: {0x02, 0x03},
		`[]`: {},
	}
	for code, want := range cases {
		t.Run(code, func(t *testing.T) {
			got, err := ToBytes(jsValue(t, rt, code))
			require.NoError(t, err)
			require.Equal(t, want, got)
		})
	}
}

func TestToBytesRejectsInvalidValues(t *testing.T) {
	rt := goja.New()
	cases := map[string]string{
		`[256]`:                  "index 0: value 256 is out of byte range 0-255",
		`[1, -1]`:                "index 1: value -1 is out of byte range 0-255",
		`[1.5]`:                  "not an integer",
		`["a"]`:                  "expected a number",
		`new Uint16Array([300])`: "out of byte range",
		`42`:                     "expected bytes",
		`({a: 1})`:               "expected bytes",
		`null`:                   "expected bytes",
		`undefined`:              "expected bytes",
	}
	for code, errMsg := range cases {
		t.Run(code, func(t *testing.T) {
			_, err := ToBytes(jsValue(t, rt, code))
			require.ErrorContains(t, err, errMsg)
		})
	}
	_, err := ToBytes(nil)
	require.ErrorContains(t, err, "expected bytes")
}

func TestToBytesReturnsCopy(t *testing.T) {
	rt := goja.New()
	v := jsValue(t, rt, `var u = new Uint8Array([1, 2]); u`)
	got, err := ToBytes(v)
	require.NoError(t, err)
	got[0] = 99
	require.Equal(t, int64(1), jsValue(t, rt, `u[0]`).ToInteger())
}

type fakeBuffer struct{ data []byte }

func TestRegisterBytesExtractor(t *testing.T) {
	RegisterBytesExtractor(func(v any) ([]byte, bool) {
		if b, ok := v.(*fakeBuffer); ok {
			return b.data, true
		}
		return nil, false
	})
	rt := goja.New()
	require.NoError(t, rt.Set("buf", &fakeBuffer{data: []byte("hi")}))
	got, err := ToBytes(jsValue(t, rt, `buf`))
	require.NoError(t, err)
	require.Equal(t, []byte("hi"), got)
}

func TestNewUint8Array(t *testing.T) {
	rt := goja.New()
	src := []byte{0xff, 0x00, 0x80}
	v, err := NewUint8Array(rt, src)
	require.NoError(t, err)
	require.NoError(t, rt.Set("out", v))

	require.Equal(t, "true,3,255,128", jsValue(t, rt,
		`[out instanceof Uint8Array, out.length, out[0], out[2]].join(",")`).String())
	// typed array APIs work on the result
	require.Equal(t, "0080", jsValue(t, rt,
		`Array.from(out.subarray(1)).map(b => b.toString(16).padStart(2, "0")).join("")`).String())

	// the javascript array owns a copy: mutating it must not touch Go memory
	jsValue(t, rt, `out[0] = 1`)
	require.Equal(t, byte(0xff), src[0])

	// and it round trips through ToBytes unchanged
	back, err := ToBytes(v)
	require.NoError(t, err)
	require.Equal(t, []byte{0x01, 0x00, 0x80}, back)
}

func TestBytesToValueNeedsRuntime(t *testing.T) {
	_, err := BytesToValue(context.Background(), []byte{1})
	require.ErrorContains(t, err, "runtime is not available")

	rt := goja.New()
	ctx := context.WithValue(context.Background(), RuntimeContextKey, rt) //nolint:staticcheck
	v, err := BytesToValue(ctx, []byte{1, 2})
	require.NoError(t, err)
	require.NoError(t, rt.Set("v", v))
	require.True(t, jsValue(t, rt, `v instanceof Uint8Array && v.length === 2`).ToBoolean())
}

func TestCheckAllocation(t *testing.T) {
	require.NoError(t, CheckAllocation(0, "size"))
	require.NoError(t, CheckAllocation(MaxAllocation, "size"))
	require.ErrorContains(t, CheckAllocation(-1, "size"), "cannot be negative")
	require.ErrorContains(t, CheckAllocation(MaxAllocation+1, "size"), "exceeds")
}

// javascript values stored inside go containers reach go unexported, e.g. an
// array returned by structs.Unpack and passed back to structs.Pack
func TestExportedToBytesUnwrapsJSValues(t *testing.T) {
	rt := goja.New()
	got, err := ExportedToBytes(jsValue(t, rt, `new Uint8Array([7, 8])`))
	require.NoError(t, err)
	require.Equal(t, []byte{7, 8}, got)

	got, err = ExportedToBytes([]any{jsValue(t, rt, `3`), int64(4)})
	require.NoError(t, err)
	require.Equal(t, []byte{3, 4}, got)
}

func TestFlattenToBytes(t *testing.T) {
	rt := goja.New()
	cases := map[string][]byte{
		`[0x41, 0xff, 1]`:                           {0x41, 0xff, 0x01}, // numbers are bytes
		`['hello', 'world']`:                        []byte("helloworld"),
		`[0x16, 'ab', new Uint8Array([1]), [2, 3]]`: {0x16, 'a', 'b', 0x01, 0x02, 0x03},
		`['é']`:               {0xc3, 0xa9}, // strings are UTF-8
		`[]`:                  {},
		`new Uint8Array([9])`: {0x09}, // not an array: plain conversion
		`'xy'`:                []byte("xy"),
	}
	for code, want := range cases {
		got, err := FlattenToBytes(jsValue(t, rt, code).Export())
		require.NoError(t, err, code)
		require.Equal(t, want, got, code)
	}
	for code, msg := range map[string]string{
		`[1, 300]`:   "index 1: value 300 is out of byte range",
		`[1.5]`:      "index 0: value 1.5 is not an integer",
		`[{}]`:       "index 0: expected bytes",
		`[[1, 256]]`: "index 0: index 1: value 256",
	} {
		_, err := FlattenToBytes(jsValue(t, rt, code).Export())
		require.ErrorContains(t, err, msg, code)
	}

	// goja values are accepted directly too, including DataView which exports
	// as a plain object.
	got, err := FlattenToBytes(jsValue(t, rt, `new DataView(new Uint8Array([1, 2, 3, 4]).buffer, 1, 2)`))
	require.NoError(t, err)
	require.Equal(t, []byte{2, 3}, got)

	got, err = FlattenToBytes(jsValue(t, rt, `[0x41, new Uint8Array([0x42, 0x43])]`))
	require.NoError(t, err)
	require.Equal(t, []byte{0x41, 0x42, 0x43}, got)

	_, err = FlattenToBytes(jsValue(t, rt, `var a = []; a.push(a); a`))
	require.ErrorContains(t, err, "cyclic array")
}
