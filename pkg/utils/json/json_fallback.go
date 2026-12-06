//go:build gofuzz || !(linux || darwin || windows) || !(amd64 || arm64) || !go1.17 || go1.28

package json

import (
	"bytes"
	stdjson "encoding/json"
	"fmt"
	"io"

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
func UnmarshalUseNumber(data []byte, v interface{}) error {
	dec := stdjson.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if tok, err := dec.Token(); !(tok == nil && err == io.EOF) {
		if err != nil && err != io.EOF {
			return err
		}
		return fmt.Errorf("unexpected trailing JSON token %v", tok)
	}
	return nil
}

// Encoder is a JSON encoder.
type Encoder = json.Encoder

// Decoder is a JSON decoder.
type Decoder = json.Decoder
