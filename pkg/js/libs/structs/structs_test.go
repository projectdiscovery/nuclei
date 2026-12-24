package structs

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/projectdiscovery/goja"
	jsutils "github.com/projectdiscovery/nuclei/v3/pkg/js/utils"
	"github.com/stretchr/testify/require"
)

// newTestRuntime returns a runtime with the structs module bound the way the
// generated bindings expose it, and the runtime in the call context the way
// the javascript compiler session provides it.
func newTestRuntime(t *testing.T) *goja.Runtime {
	t.Helper()
	rt := goja.New()
	rt.SetContextValue(jsutils.RuntimeContextKey, rt)
	require.NoError(t, rt.Set("structs", map[string]any{
		"Pack":            Pack,
		"Unpack":          Unpack,
		"UnpackFrom":      UnpackFrom,
		"CalcSize":        CalcSize,
		"StructsCalcSize": StructsCalcSize,
	}))
	// what net.Conn.Recv returned before it produced Uint8Array
	require.NoError(t, rt.Set("goBytes", []byte{0x00, 0x00, 0x00, 0x10, 0x00, 0x01}))
	return rt
}

func run(t *testing.T, rt *goja.Runtime, code string) goja.Value {
	t.Helper()
	v, err := rt.RunString(code)
	require.NoError(t, err, code)
	return v
}

func TestJSPackReturnsUint8Array(t *testing.T) {
	rt := newTestRuntime(t)
	cases := map[string]string{
		// documented examples of the previous implementation
		`structs.Pack('H', [0])`:     "0000",
		`structs.Pack('H', 0)`:       "0000",
		`structs.Pack('QQ', [0, 0])`: "00000000000000000000000000000000",
		// CVE-2016-8706 template usage
		`structs.Pack('!H', [32])`: "0020",
		`structs.Pack('!I', [1])`:  "00000001",
		// new capabilities
		`structs.Pack('>HI', [1, 0xdeadbeef])`:                     "0001deadbeef",
		`structs.Pack('<4sIQ', ['SMB2', 64, 0xfffffffffffffffen])`: "534d423240000000feffffffffffffff",
		`structs.Pack('>q', -1n)`:                                  "ffffffffffffffff",
		`structs.Pack('3s', [new Uint8Array([1, 2, 3])])`:          "010203",
		`structs.Pack('3s', new Uint8Array([1, 2, 3]))`:            "010203",
		`structs.Pack('2x?', true)`:                                "000001",
		// non-byte typed arrays are lists of values, as they always were
		`structs.Pack('II', new Int32Array([1, 2]))`:   "0100000002000000",
		`structs.Pack('>HH', new Uint16Array([1, 2]))`: "00010002",
		`structs.Pack('<bh', new Int8Array([-1, 2]))`:  "ff0200",
	}
	for code, want := range cases {
		t.Run(code, func(t *testing.T) {
			got := run(t, rt, `(function(){
				const out = `+code+`;
				if (!(out instanceof Uint8Array)) throw new Error('not a Uint8Array');
				return Array.from(out).map(b => b.toString(16).padStart(2, '0')).join('');
			})()`)
			require.Equal(t, want, got.String())
		})
	}
}

func TestJSUnpack(t *testing.T) {
	rt := newTestRuntime(t)
	cases := map[string]string{
		`structs.Unpack('>IH', [0, 0, 0, 16, 0, 1])`:                 "16,1",
		`structs.Unpack('>IH', new Uint8Array([0, 0, 0, 16, 0, 1]))`: "16,1",
		`structs.Unpack('>IH', goBytes)`:                             "16,1",
		`structs.Unpack('H', [255, 255])`:                            "65535",
		`structs.Unpack('b', [255])`:                                 "-1",
		`structs.UnpackFrom('>H', [9, 9, 0, 5], 2)`:                  "5",
		`structs.Unpack('>Q', [0, 0, 0, 0, 0, 0, 1, 0])`:             "256",
	}
	for code, want := range cases {
		t.Run(code, func(t *testing.T) {
			require.Equal(t, want, run(t, rt, code+`.join(',')`).String())
		})
	}

	t.Run("destructuring", func(t *testing.T) {
		require.Equal(t, int64(17), run(t, rt,
			`const [length, type] = structs.Unpack('>IH', [0, 0, 0, 16, 0, 1]); length + type`).ToInteger())
	})

	t.Run("64-bit values beyond 2^53 are BigInt", func(t *testing.T) {
		require.Equal(t, "bigint,true", run(t, rt, `(function(){
			const [v] = structs.Unpack('>Q', [255, 255, 255, 255, 255, 255, 255, 254]);
			return [typeof v, v === 0xfffffffffffffffen].join(',');
		})()`).String())
		require.Equal(t, "number", run(t, rt,
			`typeof structs.Unpack('>Q', [0, 0, 0, 0, 0, 0, 0, 1])[0]`).String())
	})

	t.Run("s fields are Uint8Array", func(t *testing.T) {
		require.Equal(t, "true,255,65", run(t, rt, `(function(){
			const [s] = structs.Unpack('2s', [0xff, 0x41]);
			return [s instanceof Uint8Array, s[0], s[1]].join(',');
		})()`).String())
	})

	t.Run("round trip", func(t *testing.T) {
		require.Equal(t, "7,-2,true,1.5,hi", run(t, rt, `(function(){
			const packed = structs.Pack('>Hh?d2s', [7, -2, true, 1.5, 'hi']);
			const v = structs.Unpack('>Hh?d2s', packed);
			return [v[0], v[1], v[2], v[3], String.fromCharCode(...v[4])].join(',');
		})()`).String())
	})
}

func TestJSCalcSize(t *testing.T) {
	rt := newTestRuntime(t)
	require.Equal(t, int64(2), run(t, rt, `structs.CalcSize('H')`).ToInteger())
	require.Equal(t, int64(2), run(t, rt, `structs.StructsCalcSize('H')`).ToInteger())
	require.Equal(t, int64(19), run(t, rt, `structs.CalcSize('>HI4sQx')`).ToInteger())
}

// Go errors must surface as javascript exceptions a script can catch, not
// panics that abort the whole script.
func TestJSErrorsAreCatchable(t *testing.T) {
	rt := newTestRuntime(t)
	cases := map[string]string{
		`structs.Pack('II', [1])`:            "expects 2 values, got 1",
		`structs.Pack('B', 256)`:             "out of range",
		`structs.Pack('Z', 1)`:               "unknown format character",
		`structs.Pack('>Q', 2**63)`:          "pass a BigInt",
		`structs.Unpack('H', [0])`:           "needs 2 bytes, only 1 available",
		`structs.Unpack('H', [0, 256])`:      "out of byte range",
		`structs.UnpackFrom('H', [0, 0], 5)`: "outside data",
	}
	for code, errMsg := range cases {
		t.Run(code, func(t *testing.T) {
			got := run(t, rt, `(function(){
				try { `+code+`; return 'no error'; } catch (e) { return 'caught: ' + e; }
			})()`).String()
			require.Contains(t, got, "caught: ")
			require.Contains(t, got, errMsg)
		})
	}
}

// Behaviour scripts already rely on; these outputs must not change.
func TestJSPreservedBehaviour(t *testing.T) {
	rt := newTestRuntime(t)
	hexOf := func(code string) string {
		return run(t, rt, `Array.from(`+code+`).map(b => b.toString(16).padStart(2, '0')).join('')`).String()
	}

	packCases := map[string]string{
		`structs.Pack('H', 1)`:                   "0100", // little endian by default
		`structs.Pack('<H', 1)`:                  "0100",
		`structs.Pack('>H', 1)`:                  "0001",
		`structs.Pack('!H', 1)`:                  "0001",
		`structs.Pack('>I', 0xdeadbeef)`:         "deadbeef",
		`structs.Pack('>i', -2)`:                 "fffffffe",
		`structs.Pack('>q', -2)`:                 "fffffffffffffffe",
		`structs.Pack('>Q', 258)`:                "0000000000000102",
		`structs.Pack('b', -1)`:                  "ff",
		`structs.Pack('B', 255)`:                 "ff",
		`structs.Pack('?', true)`:                "01",
		`structs.Pack('?', false)`:               "00",
		`structs.Pack('>d', 2.5)`:                "4004000000000000",
		`structs.Pack('4s', 'ab')`:               "61620000", // zero padded
		`structs.Pack('>H<H', [1, 1])`:           "00010100", // byte order may switch mid format
		`structs.Pack('>Hb4s', [1, -1, 'abcd'])`: "0001ff61626364",
	}
	for code, want := range packCases {
		require.Equal(t, want, hexOf(code), code)
	}

	unpackCases := map[string]string{
		`structs.Unpack('<h', [255, 255])`:                "-1",
		`structs.Unpack('b', [128])`:                      "-128",
		`structs.Unpack('B', [255])`:                      "255",
		`structs.Unpack('>i', [255, 255, 255, 254])`:      "-2",
		`structs.Unpack('?', [1])`:                        "true",
		`structs.Unpack('>d', [64, 4, 0, 0, 0, 0, 0, 0])`: "2.5",
		`structs.Unpack('>H', [0, 1, 99, 99])`:            "1", // trailing data is ignored
		`structs.Unpack('<H>H', [1, 0, 0, 1])`:            "1,1",
	}
	for code, want := range unpackCases {
		require.Equal(t, want, run(t, rt, code+`.join(',')`).String(), code)
	}

	require.Equal(t, int64(15), run(t, rt, `structs.StructsCalcSize('<HIQb')`).ToInteger())
}

// Behaviour that changed on purpose. Each case notes what the previous
// gostruct based implementation did.
func TestJSChangedBehaviour(t *testing.T) {
	rt := newTestRuntime(t)
	hexOf := func(code string) string {
		return run(t, rt, `Array.from(`+code+`).map(b => b.toString(16).padStart(2, '0')).join('')`).String()
	}
	catch := func(code string) string {
		return run(t, rt, `(function(){ try { `+code+`; return 'no error'; } catch (e) { return String(e); } })()`).String()
	}

	// previously returned -1 for every all-ones unsigned field
	require.Equal(t, "65535", run(t, rt, `structs.Unpack('H', [255, 255]).join()`).String())
	require.Equal(t, "4294967295", run(t, rt, `structs.Unpack('>I', [255, 255, 255, 255]).join()`).String())
	require.Equal(t, "18446744073709551615", run(t, rt, `structs.Unpack('Q', [255, 255, 255, 255, 255, 255, 255, 255])[0].toString()`).String())

	// previously "Unexpected format token: '!'" in Unpack and CalcSize
	require.Equal(t, "1", run(t, rt, `structs.Unpack('!H', [0, 1]).join()`).String())
	require.Equal(t, int64(2), run(t, rt, `structs.CalcSize('!H')`).ToInteger())

	// previously "Unexpected format token: '4I'"; counts only worked for s
	require.Equal(t, "01000000020000000300000004000000", hexOf(`structs.Pack('4I', [1, 2, 3, 4])`))

	// previously a type error: integers after an s, ? or d field were not converted
	require.Equal(t, "6162636405000000", hexOf(`structs.Pack('4sI', ['abcd', 5])`))
	require.Equal(t, "0105000000", hexOf(`structs.Pack('?I', [true, 5])`))

	// previously a Go panic (negative repeat count) that aborted the script
	require.Equal(t, "6162", hexOf(`structs.Pack('2s', 'abcd')`))

	// previously a Go panic (index out of range) that aborted the script
	require.Contains(t, catch(`structs.Pack('II', [1])`), "expects 2 values, got 1")

	// previously wrapped silently (256 packed as 0x00, 200 as 'b' packed as 0xc8)
	require.Contains(t, catch(`structs.Pack('B', 256)`), "out of range [0, 255]")
	require.Contains(t, catch(`structs.Pack('b', 200)`), "out of range [-128, 127]")
	require.Contains(t, catch(`structs.Pack('H', -1)`), "out of range [0, 65535]")

	// previously a type error for whole numbers (exported as int64) and always for f
	require.Equal(t, "4000000000000000", hexOf(`structs.Pack('>d', 2)`))
	require.Equal(t, "0000c03f", hexOf(`structs.Pack('<f', 1.5)`))

	// previously "Unexpected format token: 'x'"
	require.Equal(t, "000100", hexOf(`structs.Pack('xH', 1)`))

	// previously s unpacked to a string, which loses bytes >= 0x80
	require.Equal(t, "true,255", run(t, rt, `(function(){
		const [s] = structs.Unpack('1s', [255]);
		return [s instanceof Uint8Array, s[0]].join(',');
	})()`).String())

	// previously Pack returned a Go slice wrapper, now a real Uint8Array
	require.True(t, run(t, rt, `structs.Pack('H', 1) instanceof Uint8Array`).ToBoolean())

	// previously unrepresentable; 64-bit values beyond 2^53 use BigInt
	require.Equal(t, "fffffffffffffffe", hexOf(`structs.Pack('>Q', 0xfffffffffffffffen)`))
	require.Contains(t, catch(`structs.Pack('>Q', 2**63)`), "pass a BigInt")

	// previously only []byte; number arrays were truncated (256 became 0)
	require.Contains(t, catch(`structs.Unpack('H', [0, 256])`), "out of byte range")
}

// randomField returns a format token and a matching javascript value.
func randomField(r *rand.Rand) (string, string) {
	switch r.IntN(14) {
	case 0:
		return "b", fmt.Sprint(r.IntN(256) - 128)
	case 1:
		return "B", fmt.Sprint(r.IntN(256))
	case 2:
		return "?", fmt.Sprint(r.IntN(2) == 1)
	case 3:
		return "h", fmt.Sprint(r.IntN(1<<16) - 1<<15)
	case 4:
		return "H", fmt.Sprint(r.IntN(1 << 16))
	case 5:
		return "i", fmt.Sprint(r.Int64N(1<<32) - 1<<31)
	case 6:
		return "I", fmt.Sprint(r.Int64N(1 << 32))
	case 7:
		return "q", fmt.Sprintf("%dn", r.Int64()-r.Int64())
	case 8:
		return "Q", fmt.Sprintf("%dn", r.Uint64())
	case 9:
		return "d", fmt.Sprint(r.NormFloat64() * 1e6)
	case 10:
		return "c", fmt.Sprint(r.IntN(256))
	case 11:
		n := r.IntN(8)
		return fmt.Sprintf("%ds", n), fmt.Sprintf("new Uint8Array([%s])", randomBytes(r, r.IntN(n+1)))
	case 12:
		n := 1 + r.IntN(8)
		return fmt.Sprintf("%dp", n), fmt.Sprintf("new Uint8Array([%s])", randomBytes(r, r.IntN(n)))
	default:
		return fmt.Sprintf("%dx", r.IntN(4)), ""
	}
}

func randomBytes(r *rand.Rand, n int) string {
	parts := make([]string, n)
	for i := range parts {
		parts[i] = fmt.Sprint(r.IntN(256))
	}
	return strings.Join(parts, ",")
}

// Packing, unpacking and packing again must reproduce the same bytes for any
// format, and the packed size must always equal CalcSize.
func TestJSRoundTripRandomFormats(t *testing.T) {
	rt := newTestRuntime(t)
	r := rand.New(rand.NewPCG(7, 11))
	for i := 0; i < 2000; i++ {
		var format strings.Builder
		var values []string
		format.WriteString([]string{"", "<", ">", "!", "="}[r.IntN(5)])
		for n := 1 + r.IntN(8); n > 0; n-- {
			if r.IntN(6) == 0 {
				format.WriteString([]string{"<", ">"}[r.IntN(2)])
			}
			token, value := randomField(r)
			format.WriteString(token)
			if value != "" {
				values = append(values, value)
			}
		}
		code := fmt.Sprintf(`(function(){
			const f = %q;
			const packed = structs.Pack(f, [%s]);
			if (packed.length !== structs.CalcSize(f)) throw new Error('size ' + packed.length + ' != ' + structs.CalcSize(f));
			const again = structs.Pack(f, structs.Unpack(f, packed));
			if (again.length !== packed.length) throw new Error('repacked length differs');
			for (let i = 0; i < packed.length; i++) if (again[i] !== packed[i]) throw new Error('byte ' + i + ' differs');
			return true;
		})()`, format.String(), strings.Join(values, ","))
		_, err := rt.RunString(code)
		require.NoError(t, err, "format %q values %v", format.String(), values)
	}
}

// Cases from the dev branch fix that made Pack return errors instead of
// panicking, run against this implementation.
func TestJSPackCasesFromDev(t *testing.T) {
	rt := newTestRuntime(t)
	hex := func(code string) string {
		return run(t, rt, `Array.from(structs.Pack(`+code+`)).map(b => b.toString(16).padStart(2, '0')).join('')`).String()
	}
	for code, want := range map[string]string{
		`'H', 7`:                             "0700",
		`'>HI', [1, 2]`:                      "000100000002",
		`'>HH', [1, 2]`:                      "00010002",
		`'B', 5`:                             "05",
		`'4s', 'ab'`:                         "61620000",
		`'2s', 'abcd'`:                       "6162",
		`'2s', new Uint8Array([0x61, 0x62])`: "6162",
		`'?', [true]`:                        "01",
		`'>f', 1.5`:                          "3fc00000",
		`'>', []`:                            "",
		`'>I', 0xffffffff`:                   "ffffffff",
		`'>L', 0x80000000`:                   "80000000",
	} {
		require.Equal(t, want, hex(code), code)
	}
	for _, code := range []string{
		`'>HI', [1]`, `'H', []`, `'H', [1, 2]`, `'H', 'a'`, `'H', 1.5`, `'2s', 1`,
		`'z', 1`, `'4', 1`, `'b', 256`, `'B', -129`, `'H', 65536`, `'h', -32769`,
		`'I', 2 ** 32`, `'L', -2147483649`,
		// python struct semantics: values outside the field's own range throw
		// (the old implementation wrapped them)
		`'b', 0xff`, `'B', -1`, `'>H', -1`, `'>h', 0xffff`, `'>i', 0xffffffff`,
	} {
		got := run(t, rt, `(function(){ try { structs.Pack(`+code+`); return 'no error'; } catch (e) { return String(e); } })()`).String()
		require.NotEqual(t, "no error", got, code)
	}
	// round trips, including every high bit set
	require.Equal(t, "513,70000,-2", run(t, rt, `structs.Unpack('>HIq', structs.Pack('>HIq', [513, 70000, -2])).join(',')`).String())
	require.Equal(t, "true", run(t, rt, `(function(){
		const f = '>hHiIlLqQ', data = new Uint8Array(structs.CalcSize(f)).fill(0xff);
		const again = structs.Pack(f, structs.Unpack(f, data));
		return String(again.length === data.length && again.every(b => b === 0xff));
	})()`).String())
}
