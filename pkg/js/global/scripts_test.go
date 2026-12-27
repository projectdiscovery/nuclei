package global

import (
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/goja"
	"github.com/projectdiscovery/goja_nodejs/console"
	"github.com/projectdiscovery/goja_nodejs/require"
	_ "github.com/projectdiscovery/nuclei/v3/pkg/js/generated/go/libbytes"
	_ "github.com/projectdiscovery/nuclei/v3/pkg/js/generated/go/libstructs"
	jsutils "github.com/projectdiscovery/nuclei/v3/pkg/js/utils"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

func TestScriptsRuntime(t *testing.T) {
	defaultImports = ""
	runtime := goja.New()

	registry := new(require.Registry)
	registry.Enable(runtime)
	console.Enable(runtime)

	err := RegisterNativeScripts(runtime)
	if err != nil {
		t.Fatal(err)
	}
	value, err := runtime.RunString("dump_json({a: 1, b: 2})")
	if err != nil {
		t.Fatal(err)
	}
	_ = value
}

// newHelpersRuntime prepares a runtime the way the javascript compiler does:
// require enabled, the runtime in the call context and helper scripts loaded.
func newHelpersRuntime(t *testing.T) *goja.Runtime {
	t.Helper()
	runtime := goja.New()
	runtime.SetContextValue(jsutils.RuntimeContextKey, runtime)
	new(require.Registry).Enable(runtime)
	console.Enable(runtime)
	if err := RegisterNativeScripts(runtime); err != nil {
		t.Fatal(err)
	}
	_, err := runtime.RunString(`
		const hex = (u) => Array.from(u).map(b => b.toString(16).padStart(2, '0')).join('');
		const attempt = (fn) => { try { fn(); return 'no error'; } catch (e) { return String(e); } };
	`)
	if err != nil {
		t.Fatal(err)
	}
	return runtime
}

func evalString(t *testing.T, runtime *goja.Runtime, code string) string {
	t.Helper()
	v, err := runtime.RunString(code)
	if err != nil {
		t.Fatalf("%s: %v", code, err)
	}
	return v.String()
}

func TestToBytesAndRand(t *testing.T) {
	runtime := newHelpersRuntime(t)
	for code, want := range map[string]string{
		`hex(ToBytes('ab'))`:                 "6162",
		`hex(ToBytes('ab', 'cd'))`:           "61626364",
		`hex(ToBytes(['a', 'b']))`:           "6162", // arrays of strings still concatenate
		`hex(ToBytes(null, 'a', undefined))`: "61",   // null and undefined are still skipped
		`ToBytes('x') instanceof Uint8Array`: "true",
		// previously every number became decimal text ("65255")
		`hex(ToBytes([0x41, 0xff]))`:      "41ff",
		`hex(ToBytes(0x41, 'b', [0xff]))`: "4162ff",
		// previously each byte of a Uint8Array became decimal text
		`hex(ToBytes(new Uint8Array([0xff, 0x00])))`: "ff00",
		`hex(ToBytes('é'))`:                          "c3a9",
		`ToString(ToBytes('hi'))`:                    "hi",
		`Rand(16) instanceof Uint8Array`:             "true",
		`Rand(16).length`:                            "16",
		`Rand(0).length`:                             "0",
		`hex(Rand(16)) !== hex(Rand(16))`:            "true",
	} {
		if got := evalString(t, runtime, code); got != want {
			t.Errorf("%s = %q, want %q", code, got, want)
		}
	}
	for code, msg := range map[string]string{
		`ToBytes([256])`: "invalid ToBytes argument: index 0: index 0: value 256 is out of byte range",
		`ToBytes({})`:    "invalid ToBytes argument: index 0: expected bytes",
		`Rand(-1)`:       "random byte count cannot be negative", // previously a Go panic
		`Rand(1 << 30)`:  "exceeds",
	} {
		got := evalString(t, runtime, `attempt(() => `+code+`)`)
		if !strings.Contains(got, msg) {
			t.Errorf("%s: got %q, want error containing %q", code, got, msg)
		}
	}
}

func TestTextEncoderDecoder(t *testing.T) {
	runtime := newHelpersRuntime(t)
	for code, want := range map[string]string{
		`hex(new TextEncoder().encode('éA'))`:                            "c3a941",
		`new TextEncoder().encode('x') instanceof Uint8Array`:            "true",
		`new TextEncoder().encode().length`:                              "0",
		`new TextEncoder().encoding`:                                     "utf-8",
		`new TextDecoder().decode(new Uint8Array([0xc3, 0xa9])) === 'é'`: "true",
		`new TextDecoder('UTF-8').decode([104, 105])`:                    "hi",
		`new TextDecoder().decode(new Uint8Array([104, 105]).buffer)`:    "hi",
		`new TextDecoder().decode()`:                                     "",
		// invalid UTF-8 becomes U+FFFD, as in browsers
		`new TextDecoder().decode(new Uint8Array([0xff])).charCodeAt(0).toString(16)`: "fffd",
		`new TextDecoder().decode(new TextEncoder().encode('round trip ✓'))`:          "round trip ✓",
		`attempt(() => new TextDecoder('latin1'))`:                                    "RangeError: TextDecoder: unsupported encoding 'latin1' (supported: utf-8, utf-16le, utf-16be; use bytes.ToString(data, 'latin1') for binary data)",
		`attempt(() => new TextDecoder('constructor')).startsWith('RangeError')`:      "true",
		`attempt(() => new TextDecoder('__proto__')).startsWith('RangeError')`:        "true",
		// UTF-16, as in SMB, MSSQL and NTLM fields
		`new TextDecoder('utf-16le').encoding`:                                         "utf-16le",
		`new TextDecoder('UTF-16').encoding`:                                           "utf-16le",
		`new TextDecoder('utf-16be').encoding`:                                         "utf-16be",
		`new TextDecoder('utf-16le').decode([0x68, 0, 0x69, 0])`:                       "hi",
		`new TextDecoder('ucs-2').decode(new Uint8Array([0x68, 0, 0x69, 0]).buffer)`:   "hi",
		`new TextDecoder('utf-16be').decode([0, 0x68, 0, 0x69])`:                       "hi",
		`new TextDecoder('utf-16le').decode([0x3d, 0xd8, 0x00, 0xde]) === '\u{1F600}'`: "true",
		// a byte order mark is skipped; a dangling odd byte becomes U+FFFD
		`new TextDecoder('utf-16le').decode([0xff, 0xfe, 0x41, 0])`:                                       "A",
		`new TextDecoder().decode([0xef, 0xbb, 0xbf, 0x41])`:                                              "A",
		`new TextDecoder('utf-16le').decode([0x41, 0, 0x42]) === 'A\ufffd'`:                               "true",
		`new TextDecoder('utf-16le').decode()`:                                                            "",
		`(function(){ textDecoderLabels = {'utf-8': 'utf-16be'}; return new TextDecoder().encoding; })()`: "utf-8",
	} {
		if got := evalString(t, runtime, code); got != want {
			t.Errorf("%s = %q, want %q", code, got, want)
		}
	}

	// scripts may still declare their own TextEncoder (e.g. a polyfill)
	evalString(t, runtime, `class TextEncoder { encode() { return 'own'; } }; 1`)
	if got := evalString(t, runtime, `new TextEncoder().encode()`); got != "own" {
		t.Errorf("script-defined TextEncoder was not used, got %q", got)
	}
}

// atob and btoa are not browser compatible (they decode to and encode from
// UTF-8 strings), but binary data passed through them unmodified keeps every
// byte. CVE-2025-53770, CVE-2025-53771 and CVE-2026-58644 rely on this to
// rewrite a .NET gadget: atob -> Buffer.WriteString -> Buffer.String -> btoa.
func TestAtobBtoaPreserveBinaryPassThrough(t *testing.T) {
	runtime := newHelpersRuntime(t)
	// 0xff and 0xcb 0x47 are invalid UTF-8, as in the gadgets
	got := evalString(t, runtime, `(function(){
		const bytes = require('nuclei/bytes');
		const original = bytes.ToBase64([0x00, 0xff, 0xff, 0xcb, 0x47, 0x41, 0x80]);
		const buf = new bytes.Buffer();
		buf.WriteString(atob(original));
		return [bytes.ToHex(buf.Bytes()), btoa(buf.String()) === original].join('|');
	})()`)
	if got != "00ffffcb474180|true" {
		t.Fatalf("binary pass through = %q", got)
	}
	if got := evalString(t, runtime, `btoa('hello') + ':' + atob('aGVsbG8=')`); got != "aGVsbG8=:hello" {
		t.Fatalf("text = %q", got)
	}
}

func TestSleepAndPerformanceNow(t *testing.T) {
	runtime := newHelpersRuntime(t)
	got := evalString(t, runtime, `(function(){
		const a = performance.now();
		sleep(60);
		const b = performance.now();
		return [typeof a, b - a >= 55, b - a < 2000, performance.now() >= b].join('|');
	})()`)
	if got != "number|true|true|true" {
		t.Fatalf("sleep/performance.now = %q", got)
	}
	if got := evalString(t, runtime, `attempt(() => sleep(-1))`); !strings.Contains(got, "cannot be negative") {
		t.Fatalf("sleep(-1) = %q", got)
	}
	if got := evalString(t, runtime, `attempt(() => sleep(9223372036855))`); !strings.Contains(got, "too large") {
		t.Fatalf("sleep overflow = %q", got)
	}

	// a script timeout ends a long sleep instead of waiting for it
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	runtime.SetContext(ctx)
	start := time.Now()
	got = evalString(t, runtime, `attempt(() => sleep(10000))`)
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("sleep was not interrupted, took %s", elapsed)
	}
	if !strings.Contains(got, "sleep interrupted") {
		t.Fatalf("interrupted sleep = %q", got)
	}
}

// isUDPPortOpen previously returned true for every port because a UDP dial
// always succeeds.
func TestIsUDPPortOpen(t *testing.T) {
	executionID := "global-" + t.Name()
	if err := protocolstate.Init(&types.Options{ExecutionId: executionID}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { protocolstate.Close(executionID) })
	runtime := newHelpersRuntime(t)
	runtime.SetContextValue("executionId", executionID)

	// a closed port: bind one and release it once the other two ports are
	// allocated, so neither of them can reuse it
	closed, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := closed.LocalAddr().(*net.UDPAddr).Port

	// an open port that never answers, and one that answers
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = silent.Close() })
	answering, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = answering.Close() })
	_ = closed.Close()
	go func() {
		buf := make([]byte, 64)
		for {
			_, from, err := answering.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = answering.WriteTo([]byte("pong"), from)
		}
	}()

	port := func(c net.PacketConn) string { return fmt.Sprint(c.LocalAddr().(*net.UDPAddr).Port) }
	for _, tc := range []struct{ code, want string }{
		{fmt.Sprintf(`isUDPPortOpen('127.0.0.1', '%d', 1)`, closedPort), "false"},
		{fmt.Sprintf(`isUDPPortOpen('127.0.0.1', '%s', 1)`, port(silent)), "true"},
		{fmt.Sprintf(`isUDPPortOpen('127.0.0.1', '%s', 1)`, port(answering)), "true"},
	} {
		if got := evalString(t, runtime, tc.code); got != tc.want {
			t.Errorf("%s = %s, want %s", tc.code, got, tc.want)
		}
	}
	if got := evalString(t, runtime, `attempt(() => isUDPPortOpen('', '53'))`); !strings.Contains(got, "isUDPPortOpen: host or port is empty") {
		t.Errorf("empty host = %q", got)
	}

	// a timeout whose duration overflows is refused, like sleep
	if got := evalString(t, runtime, fmt.Sprintf(`attempt(() => isUDPPortOpen('127.0.0.1', '%s', 9223372037))`, port(silent))); !strings.Contains(got, "timeout is too large") {
		t.Errorf("overflowing timeout = %q", got)
	}

	// a cancelled script ends the probe at once, with an error, not true
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	runtime.SetContext(ctx)
	defer runtime.SetContext(context.Background())
	start := time.Now()
	got := evalString(t, runtime, fmt.Sprintf(`attempt(() => isUDPPortOpen('127.0.0.1', '%s', 10))`, port(silent)))
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("isUDPPortOpen was not interrupted, took %s", elapsed)
	}
	if !strings.Contains(got, "isUDPPortOpen interrupted") {
		t.Fatalf("interrupted isUDPPortOpen = %q", got)
	}
}

func TestRandInt(t *testing.T) {
	runtime := newHelpersRuntime(t)
	for code, want := range map[string]string{
		`Number.isInteger(RandInt()) && RandInt() >= 0`: "true",
		// results stay exactly representable: the top of the range is allowed
		`RandInt(9007199254740991, 9007199254740992) === Number.MAX_SAFE_INTEGER`:                                                     "true",
		`(function(){ for (let i = 0; i < 500; i++) { if (RandInt() > Number.MAX_SAFE_INTEGER) return 'too big'; } return 'ok'; })()`: "ok",
		// bounds are [0, max) and [min, max)
		`(function(){ for (let i = 0; i < 2000; i++) { const n = RandInt(3); if (n < 0 || n >= 3) return n; } return 'ok'; })()`:            "ok",
		`(function(){ for (let i = 0; i < 2000; i++) { const n = RandInt(-2, 2); if (n < -2 || n >= 2) return n; } return 'ok'; })()`:       "ok",
		`(function(){ for (let i = 0; i < 2000; i++) { const n = RandInt(1024, 1025); if (n !== 1024) return n; } return 'ok'; })()`:        "ok",
		`(function(){ const seen = new Set(); for (let i = 0; i < 2000; i++) seen.add(RandInt(4)); return [...seen].sort().join(','); })()`: "0,1,2,3",
	} {
		if got := evalString(t, runtime, code); got != want {
			t.Errorf("%s = %q, want %q", code, got, want)
		}
	}
	for code, msg := range map[string]string{
		`RandInt(0)`:       "max (0) must be greater than min (0)",
		`RandInt(5, 5)`:    "must be greater than min",
		`RandInt(5, 1)`:    "must be greater than min",
		`RandInt(1, 2, 3)`: "at most 2 arguments",
		// beyond 2^53 a result could round to the excluded upper bound
		`RandInt(9007199254740994, 9007199254740996)`: "within +-2^53",
		`RandInt(-9007199254740994, 0)`:               "within +-2^53",
	} {
		got := evalString(t, runtime, `attempt(() => `+code+`)`)
		if !strings.Contains(got, msg) {
			t.Errorf("%s: got %q, want error containing %q", code, got, msg)
		}
	}
}

// 64-bit reads return BigInt, which JSON.stringify rejects by default.
func TestBigIntJSON(t *testing.T) {
	runtime := newHelpersRuntime(t)
	for code, want := range map[string]string{
		`JSON.stringify({ id: 18446744073709551615n, n: 1 })`:            `{"id":"18446744073709551615","n":1}`,
		`JSON.stringify([1n, -2n])`:                                      `["1","-2"]`,
		`Object.keys(BigInt.prototype).length`:                           "0",
		`(function(){ for (const k in 5n) return k; return 'none'; })()`: "none",
	} {
		if got := evalString(t, runtime, code); got != want {
			t.Errorf("%s = %q, want %q", code, got, want)
		}
	}
}
