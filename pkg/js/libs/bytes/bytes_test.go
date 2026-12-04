package bytes_test

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/projectdiscovery/goja"
	gojarequire "github.com/projectdiscovery/goja_nodejs/require"
	_ "github.com/projectdiscovery/nuclei/v3/pkg/js/generated/go/libbytes"
	_ "github.com/projectdiscovery/nuclei/v3/pkg/js/generated/go/libstructs"
	jsutils "github.com/projectdiscovery/nuclei/v3/pkg/js/utils"
	"github.com/stretchr/testify/require"
)

// newRuntime loads nuclei/bytes through the generated bindings, with the
// runtime in the call context as the javascript compiler session provides.
func newRuntime(t *testing.T) *goja.Runtime {
	t.Helper()
	rt := goja.New()
	rt.SetContextValue(jsutils.RuntimeContextKey, rt)
	gojarequire.NewRegistry().Enable(rt)
	_, err := rt.RunString(`
		const bytes = require('nuclei/bytes');
		const structs = require('nuclei/structs');
		const hex = (u) => Array.from(u).map(b => b.toString(16).padStart(2, '0')).join('');
		const attempt = (fn) => { try { fn(); return 'no error'; } catch (e) { return String(e); } };
	`)
	require.NoError(t, err)
	return rt
}

func eval(t *testing.T, rt *goja.Runtime, code string) string {
	t.Helper()
	v, err := rt.RunString(code)
	require.NoError(t, err, code)
	return v.String()
}

// expectAll evaluates each javascript expression and compares its string form.
func expectAll(t *testing.T, rt *goja.Runtime, cases map[string]string) {
	t.Helper()
	for code, want := range cases {
		require.Equal(t, want, eval(t, rt, code), code)
	}
}

// expectErrors checks each statement throws an error containing the message.
func expectErrors(t *testing.T, rt *goja.Runtime, cases map[string]string) {
	t.Helper()
	for code, msg := range cases {
		got := eval(t, rt, `attempt(() => { `+code+` })`)
		require.NotEqual(t, "no error", got, code)
		require.Contains(t, got, msg, code)
	}
}

// Behaviour existing scripts and templates rely on; it must not change.
func TestBufferPreservedBehaviour(t *testing.T) {
	rt := newRuntime(t)
	expectAll(t, rt, map[string]string{
		`new bytes.Buffer().WriteString('hello').Hex()`:                                     "68656c6c6f",
		`bytes.NewBuffer().WriteString('hello').String()`:                                   "hello",
		`new bytes.Buffer().WriteString('hello').Len()`:                                     "5",
		`new bytes.Buffer().Write([1, 2, 3]).Hex()`:                                         "010203",
		`new bytes.Buffer(new Uint8Array([0xde, 0xad])).Hex()`:                              "dead",
		`new bytes.Buffer().Write(new Uint8Array([0xde, 0xad])).Hex()`:                      "dead",
		`new bytes.Buffer().WriteString('AB').Hexdump()`:                                    "00000000  41 42                                             |AB|\n",
		`(function(){ const b = new bytes.Buffer(); b.Pack('I', 123); return b.Hex(); })()`: "7b000000",
		`new bytes.Buffer().WriteString('é').Hex()`:                                         "c3a9", // WriteString stays UTF-8
	})

	t.Run("CVE-2016-8706 packet", func(t *testing.T) {
		require.Equal(t, "8021737461747300200000000141414141", eval(t, rt, `(function(){
			let packet = bytes.NewBuffer();
			packet.Write(new Uint8Array([0x80, 0x21]));
			packet.WriteString('stats');
			packet.Pack("!H", [32]);
			packet.Pack("!I", [1]);
			packet.WriteString(Array(4).fill("A").join(''));
			return packet.Hex();
		})()`))
	})

	t.Run("CVE-2023-21839 reads indexed bytes", func(t *testing.T) {
		require.Equal(t, "3", eval(t, rt, `(function(){
			const buf2 = new bytes.Buffer();
			buf2.WriteString('\u0000\u0000AB');
			const raw = buf2.Bytes();
			let ioff = 0;
			while (raw[ioff] === 0x00) ioff++;
			return ioff + raw.length - 4 + 1;
		})()`))
	})

	t.Run("CVE-2026-58644 replaceAllBytes", func(t *testing.T) {
		require.Equal(t, "aXXcXX", eval(t, rt, `(function(){
			function u8(a) { return new Uint8Array(a); }
			function replaceAllBytes(hay, needle, repl) {
				var H = hay.Bytes(), N = needle.Bytes(), out = new bytes.Buffer();
				for (var i = 0; i < H.length;) {
					var match = true;
					for (var j = 0; j < N.length; j++) {
						if (i + j >= H.length || H[i + j] !== N[j]) { match = false; break; }
					}
					if (match) { out.Write(repl.Bytes()); i += N.length; }
					else { out.Write(u8([H[i]])); i++; }
				}
				return out;
			}
			const b = (s) => new bytes.Buffer(u8(Array.from(s).map(c => c.charCodeAt(0))));
			return replaceAllBytes(b('abcb'), b('b'), b('XX')).String();
		})()`))
	})

	t.Run("CVE-2026-50751 buffer of received bytes", func(t *testing.T) {
		require.Equal(t, "ff0080", eval(t, rt, `(function(){
			const raw = new Uint8Array([0xff, 0x00, 0x80]);
			const buf = new bytes.Buffer(); buf.Write(raw);
			return buf.Hex();
		})()`))
	})

	t.Run("Buffer passed where a string is expected uses String()", func(t *testing.T) {
		// zeroconf-detect calls conn.SendHex(packet) with a Buffer
		require.NoError(t, rt.Set("takesString", func(s string) string { return s }))
		require.Equal(t, "00ff", eval(t, rt, `takesString(new bytes.Buffer().WriteString('00ff'))`))
	})
}

// Behaviour that changed on purpose; each case notes the previous behaviour.
func TestBufferChangedBehaviour(t *testing.T) {
	rt := newRuntime(t)
	expectAll(t, rt, map[string]string{
		// previously threw "Invalid argument type ... got []interface {}"
		`new bytes.Buffer([1, 2, 3]).Hex()`: "010203",
		// new: any bytes-like value, including strings and other buffers
		`new bytes.Buffer('AB').Hex()`:                          "4142",
		`new bytes.Buffer(new bytes.Buffer([9])).Hex()`:         "09",
		`new bytes.Buffer(new Uint8Array([1, 2]).buffer).Hex()`: "0102",
		// previously a Go slice wrapper; now a real Uint8Array
		`new bytes.Buffer([1]).Bytes() instanceof Uint8Array`: "true",
		// and a copy, so editing it does not change the buffer
		`(function(){ const b = new bytes.Buffer([1]); b.Bytes()[0] = 9; return b.Hex(); })()`: "01",
	})
	expectErrors(t, rt, map[string]string{
		// previously 256 was silently written as 0x00 and -1 as 0xff
		`new bytes.Buffer().Write([1, 256])`: "index 1: value 256 is out of byte range 0-255",
		`new bytes.Buffer().Write([-1])`:     "out of byte range",
		`new bytes.Buffer().Write([1.5])`:    "not an integer",
		`new bytes.Buffer([300])`:            "bytes.Buffer: index 0: value 300 is out of byte range",
		`new bytes.Buffer().Write(42)`:       "expected bytes",
	})
}

func TestBufferWriters(t *testing.T) {
	rt := newRuntime(t)
	w := func(call string) string { return `new bytes.Buffer().` + call + `.Hex()` }
	expectAll(t, rt, map[string]string{
		w(`WriteU8(255)`):           "ff",
		w(`WriteI8(-1)`):            "ff",
		w(`WriteU16LE(0x0102)`):     "0201",
		w(`WriteU16BE(0x0102)`):     "0102",
		w(`WriteI16LE(-2)`):         "feff",
		w(`WriteI16BE(-2)`):         "fffe",
		w(`WriteU32LE(0xdeadbeef)`): "efbeadde",
		w(`WriteU32BE(0xdeadbeef)`): "deadbeef",
		w(`WriteI32LE(-2)`):         "feffffff",
		w(`WriteI32BE(-2)`):         "fffffffe",
		w(`WriteU64LE(1)`):          "0100000000000000",
		// unsigned writers take negative values in the signed range as two's
		// complement, so results of javascript bitwise operations can be written
		w(`WriteU32BE(0x80000000 | 5)`):        "80000005",
		w(`WriteU32LE(~0)`):                    "ffffffff",
		w(`WriteU16BE(-1)`):                    "ffff",
		w(`WriteU8(-128)`):                     "80",
		w(`WriteU64LE(-1n)`):                   "ffffffffffffffff",
		w(`WriteU64BE(0xfffffffffffffffen)`):   "fffffffffffffffe",
		w(`WriteI64LE(-1n)`):                   "ffffffffffffffff",
		w(`WriteI64BE(-2)`):                    "fffffffffffffffe",
		w(`WriteF32LE(1.5)`):                   "0000c03f",
		w(`WriteF32BE(1.5)`):                   "3fc00000",
		w(`WriteF64LE(1.5)`):                   "000000000000f83f",
		w(`WriteF64BE(1)`):                     "3ff0000000000000",
		w(`WriteUvarint(300)`):                 "ac02",
		w(`WriteUvarint(0)`):                   "00",
		w(`WriteUvarint(0xffffffffffffffffn)`): "ffffffffffffffffff01",
		w(`WriteVarint(-1)`):                   "01",
		w(`WriteVarint(1)`):                    "02",
		w(`WriteLatin1('\xff\x00\x80A')`):      "ff008041",
		w(`WriteHex('de ad\nBE ef')`):          "deadbeef",
		w(`WriteHex('0xcafe')`):                "cafe",
		w(`WriteCString('hi')`):                "686900",
		w(`Fill(3, 0x41)`):                     "414141",
		w(`Fill(2)`):                           "0000",
		w(`Fill(0)`):                           "",
		w(`WriteString('abc').Align(4)`):       "61626300",
		w(`WriteString('abcd').Align(4)`):      "61626364",
		w(`WriteString('a').Align(4, 0xff)`):   "61ffffff",
		w(`Pack('>HI', [1, 2])`):               "000100000002",
		// chaining across every kind of write
		w(`WriteU8(1).WriteU16BE(2).WriteString('x').WriteHex('ff').Write([7])`): "01000278ff07",
	})
	expectErrors(t, rt, map[string]string{
		`new bytes.Buffer().WriteU8(256)`:                  "out of range [0, 255]",
		`new bytes.Buffer().WriteI8(128)`:                  "out of range [-128, 127]",
		`new bytes.Buffer().WriteU16BE(-32769)`:            "out of range",
		`new bytes.Buffer().WriteU32LE(2 ** 32)`:           "out of range",
		`new bytes.Buffer().WriteU64LE(2 ** 63)`:           "pass a BigInt",
		`new bytes.Buffer().WriteU64LE(-(2n ** 63n) - 1n)`: "out of range for uint64",
		`new bytes.Buffer().WriteU8('1')`:                  "expected an integer",
		`new bytes.Buffer().WriteU8(1.5)`:                  "not an integer",
		`new bytes.Buffer().WriteUvarint(-1)`:              "out of range for an unsigned varint",
		`new bytes.Buffer().WriteLatin1('€')`:              "does not fit in a byte",
		`new bytes.Buffer().WriteHex('abc')`:               "invalid hex",
		`new bytes.Buffer().WriteHex('zz')`:                "invalid hex",
		`new bytes.Buffer().Fill(-1)`:                      "cannot be negative",
		`new bytes.Buffer().Fill(1 << 30)`:                 "exceeds",
		`new bytes.Buffer().Fill(1, 256)`:                  "out of byte range",
		`new bytes.Buffer().Align(0)`:                      "must be positive",
		`new bytes.Buffer([1, 2]).Patch(2 ** 63, [1])`:     "cannot write 1 bytes at offset",
		`new bytes.Buffer([1, 2]).Patch(-1, [1])`:          "cannot write 1 bytes at offset",
		`new bytes.Buffer().Pack('II', [1])`:               "expects 2 values, got 1",
	})
}

func TestBufferLengthPatching(t *testing.T) {
	rt := newRuntime(t)
	expectAll(t, rt, map[string]string{
		// [u32 length of what follows][u16 type][body]
		`(function(){
			const msg = new bytes.Buffer();
			const at = msg.Reserve('>I');
			msg.WriteU16BE(1).WriteString('hello');
			msg.PatchLength(at, '>I');
			return msg.Hex();
		})()`: "00000007" + "0001" + "68656c6c6f",
		// length that includes the length field itself
		`(function(){
			const msg = new bytes.Buffer();
			const at = msg.Reserve('>I');
			msg.WriteString('ab');
			msg.PatchLength(at, '>I', 4);
			return msg.Hex();
		})()`: "00000006" + "6162",
		// nested lengths, inner patched before outer
		`(function(){
			const msg = new bytes.Buffer();
			const outer = msg.Reserve('<H');
			msg.WriteU8(0x30);
			const inner = msg.Reserve('B');
			msg.WriteString('xyz');
			msg.PatchLength(inner, 'B');
			msg.PatchLength(outer, '<H');
			return msg.Hex();
		})()`: "0500" + "30" + "03" + "78797a",
		`new bytes.Buffer().Fill(4).PatchPack(1, '>H', 0xbeef).Hex()`: "00beef00",
		`new bytes.Buffer([0, 0, 0]).Patch(1, [0xff, 0xee]).Hex()`:    "00ffee",
		`new bytes.Buffer([1, 2]).Reserve('>Q')`:                      "2",
		`new bytes.Buffer([1, 2, 3]).Truncate(1).Hex()`:               "01",
		`new bytes.Buffer([1, 2, 3]).Reset().WriteU8(9).Hex()`:        "09",
	})
	expectErrors(t, rt, map[string]string{
		`new bytes.Buffer([0]).Patch(1, [1])`:                 "cannot write 1 bytes at offset 1",
		`new bytes.Buffer([0]).Patch(-1, [1])`:                "cannot write",
		`new bytes.Buffer().Fill(1).PatchPack(0, '>H', 1)`:    "cannot write 2 bytes at offset 0",
		`new bytes.Buffer().Fill(1).PatchLength(0, 'B', 300)`: "out of range [0, 255]",
		`new bytes.Buffer().Fill(4).PatchLength(0, '>HH')`:    "exactly one field",
		`new bytes.Buffer().Reserve('Z')`:                     "unknown format character",
		`new bytes.Buffer([1]).Truncate(2)`:                   "outside buffer",
	})
}

func TestReader(t *testing.T) {
	rt := newRuntime(t)
	r := func(data, call string) string { return `new bytes.Reader(` + data + `).` + call }
	expectAll(t, rt, map[string]string{
		r(`[255]`, `ReadU8()`):                                       "255",
		r(`[255]`, `ReadI8()`):                                       "-1",
		r(`[1, 0]`, `ReadU16LE()`):                                   "1",
		r(`[0, 1]`, `ReadU16BE()`):                                   "1",
		r(`[254, 255]`, `ReadI16LE()`):                               "-2",
		r(`[255, 254]`, `ReadI16BE()`):                               "-2",
		r(`[0xef, 0xbe, 0xad, 0xde]`, `ReadU32LE()`):                 "3735928559",
		r(`[0xde, 0xad, 0xbe, 0xef]`, `ReadU32BE()`):                 "3735928559",
		r(`[254, 255, 255, 255]`, `ReadI32LE()`):                     "-2",
		r(`[255, 255, 255, 254]`, `ReadI32BE()`):                     "-2",
		r(`[1, 0, 0, 0, 0, 0, 0, 0]`, `ReadU64LE()`):                 "1",
		r(`[0, 0, 0, 0, 0, 0, 1, 0]`, `ReadU64BE()`):                 "256",
		r(`[255, 255, 255, 255, 255, 255, 255, 255]`, `ReadI64LE()`): "-1",
		r(`[255, 255, 255, 255, 255, 255, 255, 254]`, `ReadI64BE()`): "-2",
		r(`[0, 0, 0xc0, 0x3f]`, `ReadF32LE()`):                       "1.5",
		r(`[0x3f, 0xc0, 0, 0]`, `ReadF32BE()`):                       "1.5",
		r(`[0, 0, 0, 0, 0, 0, 0xf8, 0x3f]`, `ReadF64LE()`):           "1.5",
		r(`[0x3f, 0xf8, 0, 0, 0, 0, 0, 0]`, `ReadF64BE()`):           "1.5",
		r(`[0xac, 0x02]`, `ReadUvarint()`):                           "300",
		r(`[0x01]`, `ReadVarint()`):                                  "-1",
		r(`'hello'`, `ReadString(5)`):                                "hello",
		r(`[0xff, 0x41]`, `ReadLatin1(2) === '\xffA'`):               "true",
		r(`[0xde, 0xad]`, `ReadHex(2)`):                              "dead",
		r(`[104, 105, 0, 1]`, `ReadCString()`):                       "hi",
		r(`[1, 2, 3]`, `ReadBytes(2) instanceof Uint8Array`):         "true",
		r(`[1, 2, 3]`, `Len()`):                                      "3",
		r(`[0, 1, 0, 0, 0, 2]`, `Unpack('>HI').join()`):              "1,2",
		// 64-bit values beyond 2^53 are BigInt
		r(`[255, 255, 255, 255, 255, 255, 255, 254]`, `ReadU64BE() === 0xfffffffffffffffen`): "true",
		// readers accept every bytes-like input
		r(`new Uint8Array([7])`, `ReadU8()`):   "7",
		r(`new bytes.Buffer([8])`, `ReadU8()`): "8",
		r(`bytes.FromHex('09')`, `ReadU8()`):   "9",
	})

	t.Run("cursor", func(t *testing.T) {
		require.Equal(t, "0,5,false|1,4|1,4|3,2|01|0405,5,true", eval(t, rt, `(function(){
			const r = new bytes.Reader([1, 2, 3, 4, 5]);
			const out = [[r.Offset(), r.Remaining(), r.EOF()].join()];
			r.ReadU8();
			out.push([r.Offset(), r.Remaining()].join());
			r.Peek(2); // does not advance
			out.push([r.Offset(), r.Remaining()].join());
			r.Skip(2);
			out.push([r.Offset(), r.Remaining()].join());
			r.Seek(0);
			out.push(hex(r.ReadBytes(1)));
			r.Seek(3);
			const rest = r.Rest();
			out.push([hex(rest), r.Offset(), r.EOF()].join());
			return out.join('|');
		})()`))
	})

	t.Run("ReadUntil", func(t *testing.T) {
		require.Equal(t, "HTTP/1.1 200 OK|Server: x|", eval(t, rt, `(function(){
			const r = new bytes.Reader('HTTP/1.1 200 OK\r\nServer: x\r\n');
			return [bytes.ToString(r.ReadUntil('\r\n')), bytes.ToString(r.ReadUntil([13, 10])), bytes.ToString(r.Rest())].join('|');
		})()`))
	})

	t.Run("parses a length prefixed message built by Buffer", func(t *testing.T) {
		require.Equal(t, "1:hello", eval(t, rt, `(function(){
			const msg = new bytes.Buffer();
			const at = msg.Reserve('>I');
			msg.WriteU16BE(1).WriteString('hello');
			msg.PatchLength(at, '>I');

			const r = new bytes.Reader(msg.Bytes());
			const len = r.ReadU32BE();
			const type = r.ReadU16BE();
			return type + ':' + r.ReadString(len - 2);
		})()`))
	})

	t.Run("reader holds a copy", func(t *testing.T) {
		require.Equal(t, "1", eval(t, rt, `(function(){
			const src = new Uint8Array([1]);
			const r = new bytes.Reader(src);
			src[0] = 9;
			return r.ReadU8();
		})()`))
	})

	expectErrors(t, rt, map[string]string{
		r(`[1]`, `ReadU16BE()`): "cannot read 2 bytes at offset 0: only 1 remaining",
		`const rd = new bytes.Reader([1, 2]); rd.Skip(1); rd.ReadU32LE()`: "cannot read 4 bytes at offset 1: only 1 remaining",
		r(`[]`, `ReadU8()`):              "only 0 remaining",
		r(`[1]`, `ReadBytes(-1)`):        "cannot be negative",
		r(`[1]`, `ReadBytes(2)`):         "cannot read 2 bytes",
		r(`[1]`, `Peek(2)`):              "cannot read 2 bytes",
		r(`[1]`, `Seek(2)`):              "outside data",
		r(`[1]`, `Skip(2)`):              "cannot read 2 bytes",
		r(`[104, 105]`, `ReadCString()`): "no NUL terminator",
		r(`'abc'`, `ReadUntil('x')`):     "delimiter not found",
		r(`'abc'`, `ReadUntil('')`):      "delimiter cannot be empty",
		r(`[0x80]`, `ReadUvarint()`):     "invalid or truncated varint",
		r(`[0, 1]`, `Unpack('>I')`):      "needs 4 bytes, only 2 available",
		`new bytes.Reader()`:             "bytes.Reader: expected bytes",
		`new bytes.Reader([256])`:        "out of byte range",
	})
}

func TestEncodingHelpers(t *testing.T) {
	rt := newRuntime(t)
	expectAll(t, rt, map[string]string{
		`hex(bytes.FromHex('de ad BE EF'))`:                                          "deadbeef",
		`hex(bytes.FromHex('0x0102'))`:                                               "0102",
		`bytes.FromHex('00') instanceof Uint8Array`:                                  "true",
		`bytes.ToHex([0xde, 0xad])`:                                                  "dead",
		`bytes.ToHex(new bytes.Buffer('A'))`:                                         "41",
		`bytes.ToBase64([0xde, 0xad, 0xbe, 0xef])`:                                   "3q2+7w==",
		`bytes.ToBase64URL([0xfb, 0xff])`:                                            "-_8",
		`hex(bytes.FromBase64('3q2+7w=='))`:                                          "deadbeef",
		`hex(bytes.FromBase64('3q2+7w'))`:                                            "deadbeef",
		`hex(bytes.FromBase64('-_8'))`:                                               "fbff",
		`hex(bytes.FromBase64('3q2+\n7w=='))`:                                        "deadbeef",
		`hex(bytes.FromString('é'))`:                                                 "c3a9",
		`hex(bytes.FromString('é', 'utf-8'))`:                                        "c3a9",
		`hex(bytes.FromString('\xff\x00', 'latin1'))`:                                "ff00",
		`hex(bytes.FromString('\xff', 'binary'))`:                                    "ff",
		`hex(bytes.FromString('A', 'ascii'))`:                                        "41",
		`hex(bytes.FromString('ab cd', 'hex'))`:                                      "abcd",
		`hex(bytes.FromString('3q0=', 'base64'))`:                                    "dead",
		`bytes.ToString([104, 105])`:                                                 "hi",
		`bytes.ToString([0xc3, 0xa9]) === 'é'`:                                       "true",
		`bytes.ToString([0xff, 0x41], 'latin1') === '\xffA'`:                         "true",
		`bytes.ToString([0xde, 0xad], 'hex')`:                                        "dead",
		`bytes.ToString([0xde, 0xad], 'base64')`:                                     "3q0=",
		`bytes.ToString([0xfb, 0xff], 'base64url')`:                                  "-_8",
		`hex(bytes.Concat([1, 2], new Uint8Array([3]), 'A', new bytes.Buffer([4])))`: "01020341" + "04",
		`hex(bytes.Concat())`:                                                        "",
		`bytes.Equal([1, 2], new Uint8Array([1, 2]))`:                                "true",
		`bytes.Equal([1, 2], [1, 3])`:                                                "false",
		`bytes.IndexOf('hello world', 'world')`:                                      "6",
		`bytes.IndexOf('abcabc', 'c', 3)`:                                            "5",
		`bytes.IndexOf([1, 2, 3], [4])`:                                              "-1",
		`hex(bytes.Xor([0x41, 0x42, 0x43], [0xff, 0x00]))`:                           "be42bc",
		`bytes.Hexdump([0x41, 0x42])`:                                                "00000000  41 42                                             |AB|\n",
	})

	t.Run("latin1 round trips every byte value", func(t *testing.T) {
		require.Equal(t, "true", eval(t, rt, `(function(){
			const all = new Uint8Array(256).map((_, i) => i);
			const s = bytes.ToString(all, 'latin1');
			if (s.length !== 256) return 'length ' + s.length;
			return String(bytes.Equal(bytes.FromString(s, 'latin1'), all));
		})()`))
	})

	expectErrors(t, rt, map[string]string{
		`bytes.FromHex('abc')`:              "invalid hex",
		`bytes.FromBase64('!!!')`:           "invalid base64",
		`bytes.FromString('€', 'latin1')`:   "does not fit in a byte",
		`bytes.FromString('\xe9', 'ascii')`: "is not ascii",
		`bytes.ToString([0xe9], 'ascii')`:   "is not ascii",
		`bytes.FromString('a', 'utf32')`:    "unsupported encoding",
		`bytes.ToString([1], 'ebcdic')`:     "unsupported encoding",
		`bytes.Concat([1], [256])`:          "argument 1: index 0: value 256",
		`bytes.IndexOf('abc', 'a', 9)`:      "outside data",
		`bytes.Xor([1], [])`:                "xor key cannot be empty",
		`bytes.ToHex(null)`:                 "expected bytes",
	})
}

// Writing random typed values with Buffer and reading them back with Reader
// in the same order must return the original values.
func TestBufferReaderRoundTrip(t *testing.T) {
	rt := newRuntime(t)
	type op struct{ write, read, value string }
	ops := []func(r *rand.Rand) op{
		func(r *rand.Rand) op { v := fmt.Sprint(r.IntN(256)); return op{"WriteU8", "ReadU8", v} },
		func(r *rand.Rand) op { v := fmt.Sprint(r.IntN(256) - 128); return op{"WriteI8", "ReadI8", v} },
		func(r *rand.Rand) op { v := fmt.Sprint(r.IntN(1 << 16)); return op{"WriteU16LE", "ReadU16LE", v} },
		func(r *rand.Rand) op { v := fmt.Sprint(r.IntN(1 << 16)); return op{"WriteU16BE", "ReadU16BE", v} },
		func(r *rand.Rand) op { v := fmt.Sprint(r.IntN(1<<16) - 1<<15); return op{"WriteI16BE", "ReadI16BE", v} },
		func(r *rand.Rand) op { v := fmt.Sprint(r.Int64N(1 << 32)); return op{"WriteU32LE", "ReadU32LE", v} },
		func(r *rand.Rand) op { v := fmt.Sprint(r.Int64N(1 << 32)); return op{"WriteU32BE", "ReadU32BE", v} },
		func(r *rand.Rand) op {
			v := fmt.Sprint(r.Int64N(1<<32) - 1<<31)
			return op{"WriteI32LE", "ReadI32LE", v}
		},
		func(r *rand.Rand) op { v := fmt.Sprintf("%dn", r.Uint64()); return op{"WriteU64BE", "ReadU64BE", v} },
		func(r *rand.Rand) op {
			v := fmt.Sprintf("%dn", r.Int64()-r.Int64())
			return op{"WriteI64LE", "ReadI64LE", v}
		},
		func(r *rand.Rand) op { v := fmt.Sprint(r.NormFloat64()); return op{"WriteF64BE", "ReadF64BE", v} },
		func(r *rand.Rand) op { v := fmt.Sprint(r.IntN(1 << 24)); return op{"WriteU24BE", "ReadU24BE", v} },
		func(r *rand.Rand) op { v := fmt.Sprint(r.IntN(1 << 24)); return op{"WriteU24LE", "ReadU24LE", v} },
		func(r *rand.Rand) op { v := fmt.Sprint(r.Int64N(1 << 48)); return op{"WriteU48BE", "ReadU48BE", v} },
		func(r *rand.Rand) op { v := fmt.Sprint(r.Int64N(1 << 48)); return op{"WriteU48LE", "ReadU48LE", v} },
		func(r *rand.Rand) op {
			v := fmt.Sprintf("%dn", r.Uint64())
			return op{"WriteUvarint", "ReadUvarint", v}
		},
		func(r *rand.Rand) op {
			v := fmt.Sprintf("%dn", r.Int64()-r.Int64())
			return op{"WriteVarint", "ReadVarint", v}
		},
	}
	r := rand.New(rand.NewPCG(5, 9))
	for i := 0; i < 500; i++ {
		var writes, checks []string
		for n := 1 + r.IntN(10); n > 0; n-- {
			o := ops[r.IntN(len(ops))](r)
			writes = append(writes, fmt.Sprintf("b.%s(%s);", o.write, o.value))
			// BigInt inputs may come back as numbers when small; compare loosely
			checks = append(checks, fmt.Sprintf(
				"{ const got = rd.%s(); if (got != %s) throw new Error('%s: got ' + got + ' want ' + %s); }",
				o.read, o.value, o.read, o.value))
		}
		code := "(function(){ const b = new bytes.Buffer(); " + strings.Join(writes, " ") +
			" const rd = new bytes.Reader(b.Bytes()); " + strings.Join(checks, " ") +
			" if (!rd.EOF()) throw new Error('trailing bytes'); return true; })()"
		_, err := rt.RunString(code)
		require.NoError(t, err, code)
	}
}

// UTF-16 (SMB, MSSQL, NTLM, LDAP names) and Java modified UTF-8
// (DataOutput.writeUTF, serialized class names) are accepted wherever an
// encoding is.
func TestTextEncodings(t *testing.T) {
	rt := newRuntime(t)
	expectAll(t, rt, map[string]string{
		`hex(bytes.FromString('AB', 'utf16le'))`:                                        "41004200",
		`hex(bytes.FromString('AB', 'utf-16le'))`:                                       "41004200",
		`hex(bytes.FromString('AB', 'ucs2'))`:                                           "41004200",
		`hex(bytes.FromString('é', 'utf16le'))`:                                         "e900",
		`hex(bytes.FromString('\u{1F600}', 'utf16le'))`:                                 "3dd800de", // surrogate pair
		`hex(bytes.FromString('AB', 'utf16be'))`:                                        "00410042",
		`bytes.ToString([0x41, 0, 0x42, 0], 'utf16le')`:                                 "AB",
		`bytes.ToString([0, 0x41, 0, 0x42], 'utf16be')`:                                 "AB",
		`bytes.ToString([0x3d, 0xd8, 0x00, 0xde], 'utf16le') === '\u{1F600}'`:           "true",
		`hex(bytes.FromString('A\0B', 'mutf8'))`:                                        "41c08042", // NUL is two bytes
		`hex(bytes.FromString('é', 'mutf8'))`:                                           "c3a9",
		`hex(bytes.FromString('\u{1F600}', 'mutf8'))`:                                   "eda0bdedb880", // each surrogate as 3 bytes
		`hex(bytes.FromString('\u{1F600}', 'java'))`:                                    "eda0bdedb880",
		`bytes.ToString([0x41, 0xc0, 0x80, 0x42], 'mutf8') === 'A\0B'`:                  "true",
		`bytes.ToString([0xed, 0xa0, 0xbd, 0xed, 0xb8, 0x80], 'mutf8') === '\u{1F600}'`: "true",
		`new bytes.Buffer().WriteString('hi', 'utf16le').Hex()`:                         "68006900",
		`new bytes.Buffer().WriteString('hi').Hex()`:                                    "6869",
		`new bytes.Reader([0x68, 0, 0x69, 0]).ReadString(4, 'utf16le')`:                 "hi",
		`new bytes.Reader('hi').ReadString(2)`:                                          "hi",
		`new bytes.Reader([0xde, 0xad]).ReadString(2, 'hex')`:                           "dead",
	})

	t.Run("round trips", func(t *testing.T) {
		for _, enc := range []string{"utf8", "utf16le", "utf16be", "mutf8"} {
			require.Equal(t, "true", eval(t, rt, `(function(){
				const s = 'plain ascii, é, ü, \0 nul, 中文, \u{1F600}\u{10FFFF}';
				return String(bytes.ToString(bytes.FromString(s, '`+enc+`'), '`+enc+`') === s);
			})()`), enc)
		}
	})

	expectErrors(t, rt, map[string]string{
		`bytes.ToString([0x41], 'utf16le')`:             "odd length",
		`bytes.ToString([0xc0], 'mutf8')`:               "invalid modified UTF-8 at byte 0",
		`bytes.ToString([0x41, 0x00], 'mutf8')`:         "invalid modified UTF-8 at byte 1", // raw NUL
		`bytes.ToString([0x41, 0xe0, 0x80], 'mutf8')`:   "invalid modified UTF-8 at byte 1",
		`new bytes.Buffer().WriteString('x', 'utf32')`:  "unsupported encoding",
		`new bytes.Buffer().WriteString('€', 'latin1')`: "does not fit in a byte",
	})

	t.Run("failed decode consumes nothing", func(t *testing.T) {
		require.Equal(t, "0 3", eval(t, rt, `(function(){
			const r = new bytes.Reader([0x41, 0x42, 0x43]);
			attempt(() => r.ReadString(3, 'utf16le'));
			return r.Offset() + ' ' + r.Remaining();
		})()`))
	})
}

// 24-bit fields appear in TLS handshakes, MySQL packets and HTTP/2 frames;
// 48-bit ones in MAC addresses and some sequence numbers.
func TestWideIntegers(t *testing.T) {
	rt := newRuntime(t)
	expectAll(t, rt, map[string]string{
		`new bytes.Buffer().WriteU24BE(0x010203).Hex()`:                             "010203",
		`new bytes.Buffer().WriteU24LE(0x010203).Hex()`:                             "030201",
		`new bytes.Buffer().WriteU24BE(0xffffff).Hex()`:                             "ffffff",
		`new bytes.Buffer().WriteU48BE(0x010203040506).Hex()`:                       "010203040506",
		`new bytes.Buffer().WriteU48LE(0x010203040506).Hex()`:                       "060504030201",
		`new bytes.Buffer().WriteU48BE(0xffffffffffffn).Hex()`:                      "ffffffffffff",
		`new bytes.Reader([1, 2, 3]).ReadU24BE()`:                                   fmt.Sprint(0x010203),
		`new bytes.Reader([1, 2, 3]).ReadU24LE()`:                                   fmt.Sprint(0x030201),
		`new bytes.Reader([1, 2, 3, 4, 5, 6]).ReadU48BE()`:                          fmt.Sprint(0x010203040506),
		`new bytes.Reader([1, 2, 3, 4, 5, 6]).ReadU48LE()`:                          fmt.Sprint(0x060504030201),
		`typeof new bytes.Reader([0xff, 0xff, 0xff, 0xff, 0xff, 0xff]).ReadU48BE()`: "number",
		// a TLS handshake header: type, then a 24-bit length patched afterwards
		`(function(){
			const b = new bytes.Buffer().WriteU8(1);
			const at = b.Reserve('u24be');
			b.Write([0xaa, 0xbb, 0xcc, 0xdd]);
			b.PatchLength(at, 'u24be');
			return b.Hex();
		})()`: "01000004aabbccdd",
		`(function(){
			const b = new bytes.Buffer();
			const at = b.Reserve('u48le');
			b.PatchPack(at, 'u48le', 0x0a0b0c);
			return b.Hex();
		})()`: "0c0b0a000000",
	})
	expectErrors(t, rt, map[string]string{
		`new bytes.Buffer().WriteU24BE(0x1000000)`:       "out of range [0, 16777215]",
		`new bytes.Buffer().WriteU24LE(-1)`:              "out of range",
		`new bytes.Buffer().WriteU48BE(2 ** 48)`:         "out of range",
		`new bytes.Buffer().WriteU24BE('x')`:             "expected an integer",
		`new bytes.Reader([1, 2]).ReadU24BE()`:           "cannot read 3 bytes at offset 0: only 2 remaining",
		`new bytes.Buffer([1]).PatchPack(0, 'u24be', 1)`: "cannot write 3 bytes at offset 0",
	})
}

// Length-prefixed fields: Java writeUTF, TLV records, SSH strings, Redis
// bulk lengths, and so on.
func TestLengthPrefixed(t *testing.T) {
	rt := newRuntime(t)
	expectAll(t, rt, map[string]string{
		// a payload that does not fit leaves no prefix behind
		`(function(){
			const b = new bytes.Buffer().Fill(64 * 1024 * 1024 - 3);
			const before = b.Len();
			try { b.WritePrefixed('B', 'abcd'); } catch (e) { return String(b.Len() === before); }
			return 'no error';
		})()`: "true",
		`new bytes.Buffer().WritePrefixed('>H', 'hello').Hex()`:                                "000568656c6c6f",
		`new bytes.Buffer().WritePrefixed('B', [0xde, 0xad]).Hex()`:                            "02dead",
		`new bytes.Buffer().WritePrefixed('<I', 'hi', 'utf16le').Hex()`:                        "0400000068006900",
		`new bytes.Buffer().WritePrefixed('>I', new Uint8Array(0)).Hex()`:                      "00000000",
		`new bytes.Buffer().WritePrefixed('u24be', 'abc').Hex()`:                               "000003616263",
		`new bytes.Buffer().WritePrefixed('>H', '\0', 'mutf8').Hex()`:                          "0002c080",
		`new bytes.Buffer().WritePrefixed('>H', new bytes.Buffer('AB')).Hex()`:                 "00024142",
		`hex(new bytes.Reader([0, 2, 0xde, 0xad, 9]).ReadPrefixedBytes('>H'))`:                 "dead",
		`new bytes.Reader([5, 104, 101, 108, 108, 111]).ReadPrefixedString('B')`:               "hello",
		`new bytes.Reader([4, 0, 0, 0, 0x68, 0, 0x69, 0]).ReadPrefixedString('<I', 'utf16le')`: "hi",
		`new bytes.Reader([0, 0, 1, 0x41]).ReadPrefixedString('u24be')`:                        "A",
		`(function(){
			const b = new bytes.Buffer().WritePrefixed('>H', 'java.lang.String').WritePrefixed('B', [7]);
			const r = new bytes.Reader(b.Bytes());
			return r.ReadPrefixedString('>H') + ' ' + hex(r.ReadPrefixedBytes('B')) + ' ' + r.EOF();
		})()`: "java.lang.String 07 true",
	})
	expectErrors(t, rt, map[string]string{
		`new bytes.Buffer().WritePrefixed('B', 'x'.repeat(256))`: "length 256 does not fit format",
		`new bytes.Buffer().WritePrefixed('>HH', 'x')`:           "exactly one field",
		`new bytes.Buffer().WritePrefixed('>f', 'x')`:            "must be an integer field",
		`new bytes.Reader([0, 9, 1]).ReadPrefixedBytes('>H')`:    "cannot read 9 bytes at offset 2",
		`new bytes.Reader([0xff]).ReadPrefixedBytes('b')`:        "cannot be negative",
	})

	t.Run("short data consumes nothing", func(t *testing.T) {
		require.Equal(t, "0 0", eval(t, rt, `(function(){
			const r = new bytes.Reader([0, 9, 1]);
			const a = r.Offset();
			attempt(() => r.ReadPrefixedBytes('>H'));
			attempt(() => r.ReadPrefixedString('>H'));
			return a + ' ' + r.Offset();
		})()`))
	})
}

// Mark/Rewind/Commit let a parser try one layout and fall back to another.
func TestReaderMarks(t *testing.T) {
	rt := newRuntime(t)
	expectAll(t, rt, map[string]string{
		`new bytes.Reader([1, 2]).Has(2)`:  "true",
		`new bytes.Reader([1, 2]).Has(3)`:  "false",
		`new bytes.Reader([1, 2]).Has(-1)`: "false",
		`new bytes.Reader([]).Has(0)`:      "true",
		`(function(){
			const r = new bytes.Reader([0, 1, 2, 3]);
			r.Mark();
			r.ReadU16BE();
			r.Rewind();
			return r.Offset();
		})()`: "0",
		`(function(){
			const r = new bytes.Reader([0, 1, 2, 3]);
			r.Mark();
			r.ReadU16BE();
			r.Commit();
			return r.Offset();
		})()`: "2",
		// nested: inner rewind returns to the inner mark, outer to the outer
		`(function(){
			const r = new bytes.Reader([0, 1, 2, 3]);
			const out = [];
			out.push(r.Mark());
			r.Skip(1);
			out.push(r.Mark());
			r.Skip(2);
			r.Rewind(); out.push(r.Offset());
			r.Rewind(); out.push(r.Offset());
			return out.join(',');
		})()`: "0,1,1,0",
		// speculative parse: try a 4-byte header, fall back to 2 bytes
		`(function(){
			const r = new bytes.Reader([0xab, 0xcd]);
			r.Mark();
			try { r.ReadU32BE(); r.Commit(); return 'u32'; }
			catch (e) { r.Rewind(); return 'u16 ' + r.ReadU16BE().toString(16); }
		})()`: "u16 abcd",
	})
	expectErrors(t, rt, map[string]string{
		`new bytes.Reader([1]).Rewind()`:                                    "no matching Mark",
		`new bytes.Reader([1]).Commit()`:                                    "no matching Mark",
		`const r = new bytes.Reader([1]); r.Mark(); r.Commit(); r.Commit()`: "no matching Mark",
	})
}

func TestBigIntConversion(t *testing.T) {
	rt := newRuntime(t)
	expectAll(t, rt, map[string]string{
		`bytes.ToBigInt([1, 0])`:       "256",
		`bytes.ToBigInt([1, 0], 'le')`: "1",
		`typeof bytes.ToBigInt([])`:    "bigint",
		`bytes.ToBigInt([])`:           "0",
		`bytes.ToBigInt(new Uint8Array(16).fill(0xff)) === 2n ** 128n - 1n`: "true",
		`hex(bytes.FromBigInt(65537n))`:                                     "010001",
		`hex(bytes.FromBigInt(65537))`:                                      "010001",
		`hex(bytes.FromBigInt(0))`:                                          "",
		`hex(bytes.FromBigInt(65537n, 4))`:                                  "00010001",
		`hex(bytes.FromBigInt(65537n, 4, 'le'))`:                            "01000100",
		`hex(bytes.FromBigInt(65537n, 0, 'le'))`:                            "010001",
		`hex(bytes.FromBigInt(0x0102n, 0, 'le'))`:                           "0201",
		// round trips in both byte orders
		`(function(){
			const n = 0x0123456789abcdef0123456789abcdefn;
			return bytes.ToBigInt(bytes.FromBigInt(n, 20, 'le'), 'le') === n && bytes.ToBigInt(bytes.FromBigInt(n)) === n;
		})()`: "true",
	})
	expectErrors(t, rt, map[string]string{
		`bytes.FromBigInt(-1n)`:         "must not be negative",
		`bytes.FromBigInt(65537n, 2)`:   "needs 3 bytes and does not fit in 2",
		`bytes.FromBigInt(1, -1)`:       "size cannot be negative",
		`bytes.FromBigInt(1, 1 << 30)`:  "exceeds",
		`bytes.FromBigInt('1')`:         "expected an integer",
		`bytes.ToBigInt([1], 'middle')`: "unsupported endian",
	})
}

func TestReaderAlign(t *testing.T) {
	rt := newRuntime(t)
	expectAll(t, rt, map[string]string{
		`(function(){
			const r = new bytes.Reader([1, 0, 0, 0, 2, 0, 0, 0, 3]);
			r.ReadU8(); r.Align(4);
			const a = r.ReadU32LE();
			r.Align(4); // already aligned
			return a + ' ' + r.Offset();
		})()`: "2 8",
		// NDR style: a 2-byte field then a 4-byte aligned one
		`(function(){
			const b = new bytes.Buffer().WriteU16LE(7).Align(4).WriteU32LE(9);
			const r = new bytes.Reader(b.Bytes());
			return r.ReadU16LE() + ' ' + r.Align(4).ReadU32LE();
		})()`: "7 9",
	})
	expectErrors(t, rt, map[string]string{
		`new bytes.Reader([1]).Align(0)`:                             "alignment must be positive",
		`const r = new bytes.Reader([1, 2]); r.ReadU8(); r.Align(4)`: "cannot read 3 bytes at offset 1",
	})
}
