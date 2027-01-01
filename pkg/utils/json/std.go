package json

import (
	"bytes"
	stdjson "encoding/json"
	"errors"
	"fmt"
	"io"
)

var errTrailingToken = errors.New("unexpected trailing JSON token")

// stdUnmarshalUseNumber parses JSON-encoded data while decoding numbers into
// Number instead of float64, and rejects trailing tokens after the value.
func stdUnmarshalUseNumber(data []byte, v any) error {
	dec := stdjson.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()

	err := dec.Decode(v)
	if err != nil {
		return err //nolint:wrapcheck // pass encoding/json errors through unchanged, as before the move
	}

	tok, err := dec.Token()
	if tok == nil && err == io.EOF {
		return nil
	}

	if err != nil {
		return err //nolint:wrapcheck // pass encoding/json errors through unchanged, as before the move
	}

	return fmt.Errorf("%w %v", errTrailingToken, tok)
}
