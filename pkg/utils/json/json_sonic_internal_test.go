//go:build !gofuzz && (linux || darwin || windows) && (amd64 || arm64) && go1.17 && !go1.28

package json

import (
	stdjson "encoding/json"
	"strings"
	"testing"
)

func TestSonicCPUSupported(t *testing.T) {
	t.Parallel()

	const amd64 = "amd64"

	tests := []struct {
		name      string
		goarch    string
		pclmulqdq bool
		ssse3     bool
		popcnt    bool
		want      bool
	}{
		{"amd64 Westmere or newer", amd64, true, true, true, true},
		{"amd64 Nehalem lacks PCLMULQDQ", amd64, false, true, true, false},
		{"amd64 Core 2 lacks PCLMULQDQ and POPCNT", amd64, false, true, false, false},
		{"amd64 K10 lacks PCLMULQDQ and SSSE3", amd64, false, false, true, false},
		{"amd64 VM masks SSSE3", amd64, true, false, true, false},
		{"amd64 VM masks POPCNT", amd64, true, true, false, false},
		{"arm64 ignores x86 features", "arm64", false, false, false, true},
	}

	for _, test := range tests {
		got := sonicCPUSupported(test.goarch, test.pclmulqdq, test.ssse3, test.popcnt)
		if got != test.want {
			t.Errorf("%s: sonicCPUSupported(%q, %v, %v, %v) = %v, want %v",
				test.name, test.goarch, test.pclmulqdq, test.ssse3, test.popcnt, got, test.want)
		}
	}
}

// bindEncodingJSON calls useEncodingJSON and restores the exported functions
// when the test ends. Tests that use it must not run in parallel.
func bindEncodingJSON(t *testing.T) {
	t.Helper()

	marshal, unmarshal, unmarshalUseNumber := Marshal, Unmarshal, UnmarshalUseNumber
	marshalIndent, newDecoder, newEncoder := MarshalIndent, NewDecoder, NewEncoder

	t.Cleanup(func() {
		Marshal, Unmarshal, UnmarshalUseNumber = marshal, unmarshal, unmarshalUseNumber
		MarshalIndent, NewDecoder, NewEncoder = marshalIndent, newDecoder, newEncoder
	})

	useEncodingJSON()
}

//nolint:paralleltest // rebinds the exported function variables
func TestUseEncodingJSONStreams(t *testing.T) {
	bindEncodingJSON(t)

	if dec := NewDecoder(strings.NewReader("{}")); !isType[*stdjson.Decoder](dec) {
		t.Errorf("NewDecoder returned %T, want *encoding/json.Decoder", dec)
	}

	if enc := NewEncoder(&strings.Builder{}); !isType[*stdjson.Encoder](enc) {
		t.Errorf("NewEncoder returned %T, want *encoding/json.Encoder", enc)
	}
}

//nolint:paralleltest // rebinds the exported function variables
func TestUseEncodingJSONRoundTrip(t *testing.T) {
	bindEncodingJSON(t)

	data, err := Marshal(map[string]any{"id": 1})
	if err != nil || string(data) != `{"id":1}` {
		t.Fatalf("Marshal = %q, %v, want {\"id\":1}", data, err)
	}

	indented, err := MarshalIndent(map[string]any{"id": 1}, "", " ")
	if err != nil || string(indented) != "{\n \"id\": 1\n}" {
		t.Fatalf("MarshalIndent = %q, %v", indented, err)
	}

	var decoded map[string]any

	err = Unmarshal(data, &decoded)
	if err != nil || decoded["id"] != float64(1) {
		t.Fatalf("Unmarshal = %v, %v, want id 1", decoded, err)
	}

	var withNumber map[string]any

	err = UnmarshalUseNumber([]byte(`{"id":12345678901234567890}`), &withNumber)
	if err != nil || withNumber["id"] != Number("12345678901234567890") {
		t.Fatalf("UnmarshalUseNumber = %v, %v, want the exact number", withNumber, err)
	}
}

//nolint:paralleltest // rebinds the exported function variables
func TestUseEncodingJSONRejectsTrailingData(t *testing.T) {
	bindEncodingJSON(t)

	for _, input := range []string{`{"id":1} trailing`, `{"id":1}{}`} {
		var trailing map[string]any

		err := UnmarshalUseNumber([]byte(input), &trailing)
		if err == nil {
			t.Errorf("UnmarshalUseNumber(%q) = nil, want a trailing-data error", input)
		}
	}
}

// isType reports whether v holds a value of type T.
func isType[T any](v any) bool {
	_, ok := v.(T)

	return ok
}
