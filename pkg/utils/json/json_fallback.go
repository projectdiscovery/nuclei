//go:build gofuzz || !(linux || darwin || windows) || !(amd64 || arm64) || !go1.17 || go1.28

package json

import (
	stdjson "encoding/json"

	"github.com/goccy/go-json"
)

// Number represents a JSON number literal.
type Number = stdjson.Number

// Exported functions from the [json] package.
var (
	Marshal       = json.Marshal
	Unmarshal     = json.Unmarshal
	MarshalIndent = json.MarshalIndent
	NewDecoder    = json.NewDecoder
	NewEncoder    = json.NewEncoder
)

// UnmarshalUseNumber parses JSON-encoded data while decoding numbers into
// Number instead of float64, and rejects trailing tokens after the value.
var UnmarshalUseNumber = stdUnmarshalUseNumber

// Encoder is a JSON encoder.
type Encoder = json.Encoder

// Decoder is a JSON decoder.
type Decoder = json.Decoder
