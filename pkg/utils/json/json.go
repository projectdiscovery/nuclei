// sonic compiles its fast paths only for the Go versions it has adopted, and
// prints a warning from init on any other toolchain before falling back to
// encoding/json. Mirroring its constraint here keeps that fallback silent: on a
// Go version sonic does not support we never link it and use encoding/json
// directly. Raise the upper bound when sonic adds support for a new Go version.
//go:build !gofuzz && (linux || darwin || windows) && (amd64 || arm64) && go1.17 && !go1.28

package json

import (
	stdjson "encoding/json"
	"io"
	"runtime"

	"github.com/bytedance/sonic"
	"golang.org/x/sys/cpu" //nolint:depguard // CPU feature detection for sonic; already a direct dependency
)

var (
	api          = sonic.ConfigStd
	apiUseNumber = sonic.Config{
		EscapeHTML:       true,
		SortMapKeys:      true,
		CompactMarshaler: true,
		CopyString:       true,
		ValidateString:   true,
		UseNumber:        true,
	}.Froze()
)

// Number represents a JSON number literal.
type Number = stdjson.Number

// Exported functions from the [sonic.API].
var (
	Marshal            = api.Marshal
	Unmarshal          = api.Unmarshal
	UnmarshalUseNumber = apiUseNumber.Unmarshal
	MarshalIndent      = api.MarshalIndent
	NewDecoder         = api.NewDecoder
	NewEncoder         = api.NewEncoder
)

// Encoder is a JSON encoder.
type Encoder = sonic.Encoder

// Decoder is a JSON decoder.
type Decoder = sonic.Decoder

// SetConfig sets the configuration for the JSON package.
func SetConfig(config *sonic.Config) {
	api = config.Froze()
}

// init falls back to encoding/json on a CPU that sonic's native code can't run
// on. That code executes PCLMULQDQ and SSSE3 instructions, and its AVX2 variant
// POPCNT, without checking for them, so on a Nehalem or Core 2 the first stream
// decode dies with SIGILL, and on a K10, which also lacks SSSE3, so does
// encoding a large integer (bytedance/sonic#983).
func init() { //nolint:gochecknoinits // rebinds the exported funcs once, before any importer runs
	if !sonicCPUSupported(runtime.GOARCH, cpu.X86.HasPCLMULQDQ, cpu.X86.HasSSSE3, cpu.X86.HasPOPCNT) {
		useEncodingJSON()
	}
}

// useEncodingJSON rebinds the exported functions to encoding/json.
func useEncodingJSON() {
	Marshal = stdjson.Marshal
	Unmarshal = stdjson.Unmarshal
	UnmarshalUseNumber = stdUnmarshalUseNumber
	MarshalIndent = stdjson.MarshalIndent
	NewDecoder = func(r io.Reader) Decoder { return stdjson.NewDecoder(r) }
	NewEncoder = func(w io.Writer) Encoder { return stdjson.NewEncoder(w) }
}

// sonicCPUSupported reports whether sonic's native code can run on a CPU with
// the given architecture and x86 features.
func sonicCPUSupported(goarch string, pclmulqdq, ssse3, popcnt bool) bool {
	return goarch != "amd64" || (pclmulqdq && ssse3 && popcnt)
}
