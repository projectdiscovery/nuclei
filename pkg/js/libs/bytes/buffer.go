package bytes

import (
	"encoding/hex"
	"fmt"
	"math"

	"github.com/projectdiscovery/goja"
	"github.com/projectdiscovery/nuclei/v3/pkg/js/libs/structs"
	"github.com/projectdiscovery/nuclei/v3/pkg/js/utils"
)

type (
	// Buffer is a bytes/Uint8Array type in javascript
	// @example
	// ```javascript
	// const bytes = require('nuclei/bytes');
	// const bytes = new bytes.Buffer();
	// ```
	// @example
	// ```javascript
	// const bytes = require('nuclei/bytes');
	// // optionally it can accept existing byte/Uint8Array as input
	// const bytes = new bytes.Buffer([1, 2, 3]);
	// ```
	Buffer struct {
		buf []byte
	}
)

// NewBuffer creates a new buffer from a byte slice, Uint8Array, ArrayBuffer, or JS byte array.
func NewBuffer(call goja.ConstructorCall, runtime *goja.Runtime) *goja.Object {
	if len(call.Arguments) == 0 || goja.IsUndefined(call.Argument(0)) || goja.IsNull(call.Argument(0)) {
		return utils.LinkConstructor(call, runtime, &Buffer{})
	}
	buf, err := toBytes(call.Argument(0).Export())
	if err != nil {
		utils.NewNucleiJS(runtime).Throw("%s", err.Error())
	}
	return utils.LinkConstructor(call, runtime, &Buffer{buf: buf})
}

func toBytes(v any) ([]byte, error) {
	switch data := v.(type) {
	case []byte:
		out := make([]byte, len(data))
		copy(out, data)
		return out, nil
	case goja.ArrayBuffer:
		src := data.Bytes()
		out := make([]byte, len(src))
		copy(out, src)
		return out, nil
	case []interface{}:
		out := make([]byte, len(data))
		for i, elem := range data {
			b, ok := toByte(elem)
			if !ok {
				return nil, fmt.Errorf("invalid byte value at index %d (%T)", i, elem)
			}
			out[i] = b
		}
		return out, nil
	default:
		return nil, fmt.Errorf("invalid argument type: expected an array of bytes, Uint8Array or ArrayBuffer, got %T", v)
	}
}

func toByte(v any) (byte, bool) {
	switch n := v.(type) {
	case int64:
		if n < 0 || n > 255 {
			return 0, false
		}
		return byte(n), true
	case int:
		if n < 0 || n > 255 {
			return 0, false
		}
		return byte(n), true
	case int8:
		if n < 0 {
			return 0, false
		}
		return byte(n), true
	case int16:
		if n < 0 || n > 255 {
			return 0, false
		}
		return byte(n), true
	case int32:
		if n < 0 || n > 255 {
			return 0, false
		}
		return byte(n), true
	case uint:
		if n > 255 {
			return 0, false
		}
		return byte(n), true
	case uint8:
		return byte(n), true
	case uint16:
		if n > 255 {
			return 0, false
		}
		return byte(n), true
	case uint32:
		if n > 255 {
			return 0, false
		}
		return byte(n), true
	case uint64:
		if n > 255 {
			return 0, false
		}
		return byte(n), true
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) || n != math.Trunc(n) || n < 0 || n > 255 {
			return 0, false
		}
		return byte(n), true
	default:
		return 0, false
	}
}

// Write appends the given data to the buffer.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const buffer = new bytes.Buffer();
// buffer.Write([1, 2, 3]);
// ```
func (b *Buffer) Write(data []byte) *Buffer {
	b.buf = append(b.buf, data...)
	return b
}

// WriteString appends the given string data to the buffer.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const buffer = new bytes.Buffer();
// buffer.WriteString('hello');
// ```
func (b *Buffer) WriteString(data string) *Buffer {
	b.buf = append(b.buf, []byte(data)...)
	return b
}

// Bytes returns the byte representation of the buffer.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const buffer = new bytes.Buffer();
// buffer.WriteString('hello');
// log(buffer.Bytes());
// ```
func (b *Buffer) Bytes() []byte {
	return b.buf
}

// String returns the string representation of the buffer.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const buffer = new bytes.Buffer();
// buffer.WriteString('hello');
// log(buffer.String());
// ```
func (b *Buffer) String() string {
	return string(b.buf)
}

// Len returns the length of the buffer.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const buffer = new bytes.Buffer();
// buffer.WriteString('hello');
// log(buffer.Len());
// ```
func (b *Buffer) Len() int {
	return len(b.buf)
}

// Hex returns the hex representation of the buffer.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const buffer = new bytes.Buffer();
// buffer.WriteString('hello');
// log(buffer.Hex());
// ```
func (b *Buffer) Hex() string {
	return hex.EncodeToString(b.buf)
}

// Hexdump returns the hexdump representation of the buffer.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const buffer = new bytes.Buffer();
// buffer.WriteString('hello');
// log(buffer.Hexdump());
// ```
func (b *Buffer) Hexdump() string {
	return hex.Dump(b.buf)
}

// Pack uses structs.Pack and packs given data and appends it to the buffer.
// it packs the data according to the given format.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const buffer = new bytes.Buffer();
// buffer.Pack('I', 123);
// ```
func (b *Buffer) Pack(formatStr string, msg any) error {
	bin, err := structs.Pack(formatStr, msg)
	if err != nil {
		return err
	}
	b.Write(bin)
	return nil
}
