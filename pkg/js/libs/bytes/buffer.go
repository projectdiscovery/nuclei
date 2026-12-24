package bytes

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"

	"github.com/projectdiscovery/goja"
	jsutils "github.com/projectdiscovery/nuclei/v3/pkg/js/utils"
	"github.com/projectdiscovery/nuclei/v3/pkg/js/utils/structfmt"
)

type (
	// Buffer is a growable byte buffer used to build binary messages.
	// Every write method returns the buffer so calls can be chained.
	// @example
	// ```javascript
	// const bytes = require('nuclei/bytes');
	// const buf = new bytes.Buffer();
	// ```
	// @example
	// ```javascript
	// const bytes = require('nuclei/bytes');
	// // optionally it accepts initial bytes (Uint8Array, number[], ArrayBuffer, Buffer or string)
	// const buf = new bytes.Buffer([1, 2, 3]);
	// ```
	// @example
	// ```javascript
	// const bytes = require('nuclei/bytes');
	// // build a length prefixed message: [u32 length][u16 type][body]
	// const msg = new bytes.Buffer();
	// const at = msg.Reserve('>I');
	// msg.WriteU16BE(1).WriteString('hello');
	// msg.PatchLength(at, '>I');
	// ```
	Buffer struct {
		buf []byte
	}
)

func init() {
	jsutils.RegisterBytesExtractor(func(v any) ([]byte, bool) {
		if b, ok := v.(*Buffer); ok && b != nil {
			return b.buf, true
		}
		return nil, false
	})
}

// NewBuffer creates a new buffer, optionally initialized with bytes. An
// undefined or null argument creates an empty buffer.
func NewBuffer(call goja.ConstructorCall, runtime *goja.Runtime) *goja.Object {
	b := &Buffer{}
	if len(call.Arguments) > 0 && !goja.IsUndefined(call.Argument(0)) && !goja.IsNull(call.Argument(0)) {
		data, err := jsutils.ToBytes(call.Argument(0))
		if err != nil {
			jsutils.NewNucleiJS(runtime).Throw("bytes.Buffer: %s", err)
		}
		b.buf = data
	}
	return jsutils.LinkConstructor(call, runtime, b)
}

// Write appends bytes to the buffer. It accepts a Uint8Array, an array of
// numbers in the range 0-255, an ArrayBuffer, another Buffer or a string
// (written as UTF-8). Values outside the byte range are rejected.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const buffer = new bytes.Buffer();
// buffer.Write([1, 2, 3]).Write(new Uint8Array([0xff]));
// ```
func (b *Buffer) Write(data jsutils.BytesLike) (*Buffer, error) {
	raw, err := jsutils.ToBytes(data)
	if err != nil {
		return nil, err
	}
	return b.append(raw)
}

// WriteString appends the given string, as UTF-8 by default or in the given
// encoding (latin1, ascii, utf16le, utf16be, mutf8, hex, base64).
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const buffer = new bytes.Buffer();
// buffer.WriteString('hello');
// buffer.WriteString('WORKGROUP', 'utf16le');
// ```
func (b *Buffer) WriteString(data string, encoding ...string) (*Buffer, error) {
	raw, err := encodeString(data, encoding)
	if err != nil {
		return nil, err
	}
	return b.append(raw)
}

// WriteU24LE appends an unsigned 24-bit little endian integer.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const buffer = new bytes.Buffer();
// buffer.WriteU24LE(0x010203); // 03 02 01
// ```
func (b *Buffer) WriteU24LE(value any) (*Buffer, error) { return b.packWide(value, "u24le") }

// WriteU24BE appends an unsigned 24-bit big endian integer (e.g. TLS
// handshake lengths).
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const buffer = new bytes.Buffer();
// buffer.WriteU24BE(0x010203); // 01 02 03
// ```
func (b *Buffer) WriteU24BE(value any) (*Buffer, error) { return b.packWide(value, "u24be") }

// WriteU48LE appends an unsigned 48-bit little endian integer.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const buffer = new bytes.Buffer();
// buffer.WriteU48LE(1);
// ```
func (b *Buffer) WriteU48LE(value any) (*Buffer, error) { return b.packWide(value, "u48le") }

// WriteU48BE appends an unsigned 48-bit big endian integer.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const buffer = new bytes.Buffer();
// buffer.WriteU48BE(1);
// ```
func (b *Buffer) WriteU48BE(value any) (*Buffer, error) { return b.packWide(value, "u48be") }

// WritePrefixed appends data preceded by its length, encoded with a single
// integer field format such as 'B', '>H', '<I' or 'u24be'. Strings are
// written as UTF-8 unless an encoding is given.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const buffer = new bytes.Buffer();
// buffer.WritePrefixed('>H', 'java.lang.String');           // Java writeUTF style
// buffer.WritePrefixed('<I', 'admin', 'utf16le');
// buffer.WritePrefixed('B', [0xde, 0xad]);
// ```
func (b *Buffer) WritePrefixed(format string, data jsutils.BytesLike, encoding ...string) (*Buffer, error) {
	var payload []byte
	var err error
	if s, ok := exportedString(data); ok {
		payload, err = encodeString(s, encoding)
	} else {
		payload, err = jsutils.ToBytes(data)
	}
	if err != nil {
		return nil, err
	}
	field, err := structfmt.ParseIntField(format)
	if err != nil {
		return nil, err
	}
	prefix, err := field.Pack(int64(len(payload)))
	if err != nil {
		return nil, fmt.Errorf("length %d does not fit format %q: %w", len(payload), format, err)
	}
	// one append, so a size error leaves no prefix without its payload
	return b.append(append(prefix[:len(prefix):len(prefix)], payload...))
}

// WriteLatin1 appends a binary string: every character becomes one byte, so
// "\xff" is written as the single byte 0xff. Characters above \xff are
// rejected.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const buffer = new bytes.Buffer();
// buffer.WriteLatin1('\xff\x00\x80');
// ```
func (b *Buffer) WriteLatin1(data string) (*Buffer, error) {
	raw, err := latin1Encode(data)
	if err != nil {
		return nil, err
	}
	return b.append(raw)
}

// WriteHex decodes a hex string (whitespace is ignored) and appends it.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const buffer = new bytes.Buffer();
// buffer.WriteHex('de ad be ef');
// ```
func (b *Buffer) WriteHex(data string) (*Buffer, error) {
	raw, err := decodeHex(data)
	if err != nil {
		return nil, err
	}
	return b.append(raw)
}

// WriteCString appends the given string as UTF-8 followed by a NUL byte.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const buffer = new bytes.Buffer();
// buffer.WriteCString('admin');
// ```
func (b *Buffer) WriteCString(data string) (*Buffer, error) {
	return b.append(append([]byte(data), 0))
}

// WriteU8 appends an unsigned 8-bit integer.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const buffer = new bytes.Buffer();
// buffer.WriteU8(0xff);
// ```
func (b *Buffer) WriteU8(value any) (*Buffer, error) { return b.pack("B", value) }

// WriteI8 appends a signed 8-bit integer.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const buffer = new bytes.Buffer();
// buffer.WriteI8(-1);
// ```
func (b *Buffer) WriteI8(value any) (*Buffer, error) { return b.pack("b", value) }

// WriteU16LE appends an unsigned 16-bit little endian integer.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const buffer = new bytes.Buffer();
// buffer.WriteU16LE(0x0102);
// ```
func (b *Buffer) WriteU16LE(value any) (*Buffer, error) { return b.pack("<H", value) }

// WriteU16BE appends an unsigned 16-bit big endian integer.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const buffer = new bytes.Buffer();
// buffer.WriteU16BE(0x0102);
// ```
func (b *Buffer) WriteU16BE(value any) (*Buffer, error) { return b.pack(">H", value) }

// WriteI16LE appends a signed 16-bit little endian integer.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const buffer = new bytes.Buffer();
// buffer.WriteI16LE(-2);
// ```
func (b *Buffer) WriteI16LE(value any) (*Buffer, error) { return b.pack("<h", value) }

// WriteI16BE appends a signed 16-bit big endian integer.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const buffer = new bytes.Buffer();
// buffer.WriteI16BE(-2);
// ```
func (b *Buffer) WriteI16BE(value any) (*Buffer, error) { return b.pack(">h", value) }

// WriteU32LE appends an unsigned 32-bit little endian integer.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const buffer = new bytes.Buffer();
// buffer.WriteU32LE(0xdeadbeef);
// ```
func (b *Buffer) WriteU32LE(value any) (*Buffer, error) { return b.pack("<I", value) }

// WriteU32BE appends an unsigned 32-bit big endian integer.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const buffer = new bytes.Buffer();
// buffer.WriteU32BE(0xdeadbeef);
// ```
func (b *Buffer) WriteU32BE(value any) (*Buffer, error) { return b.pack(">I", value) }

// WriteI32LE appends a signed 32-bit little endian integer.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const buffer = new bytes.Buffer();
// buffer.WriteI32LE(-2);
// ```
func (b *Buffer) WriteI32LE(value any) (*Buffer, error) { return b.pack("<i", value) }

// WriteI32BE appends a signed 32-bit big endian integer.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const buffer = new bytes.Buffer();
// buffer.WriteI32BE(-2);
// ```
func (b *Buffer) WriteI32BE(value any) (*Buffer, error) { return b.pack(">i", value) }

// WriteU64LE appends an unsigned 64-bit little endian integer. Values beyond
// 2^53 must be passed as BigInt.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const buffer = new bytes.Buffer();
// buffer.WriteU64LE(0xfffffffffffffffen);
// ```
func (b *Buffer) WriteU64LE(value any) (*Buffer, error) { return b.pack("<Q", value) }

// WriteU64BE appends an unsigned 64-bit big endian integer. Values beyond
// 2^53 must be passed as BigInt.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const buffer = new bytes.Buffer();
// buffer.WriteU64BE(1);
// ```
func (b *Buffer) WriteU64BE(value any) (*Buffer, error) { return b.pack(">Q", value) }

// WriteI64LE appends a signed 64-bit little endian integer.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const buffer = new bytes.Buffer();
// buffer.WriteI64LE(-1n);
// ```
func (b *Buffer) WriteI64LE(value any) (*Buffer, error) { return b.pack("<q", value) }

// WriteI64BE appends a signed 64-bit big endian integer.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const buffer = new bytes.Buffer();
// buffer.WriteI64BE(-1);
// ```
func (b *Buffer) WriteI64BE(value any) (*Buffer, error) { return b.pack(">q", value) }

// WriteF32LE appends a 32-bit little endian float.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const buffer = new bytes.Buffer();
// buffer.WriteF32LE(1.5);
// ```
func (b *Buffer) WriteF32LE(value any) (*Buffer, error) { return b.pack("<f", value) }

// WriteF32BE appends a 32-bit big endian float.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const buffer = new bytes.Buffer();
// buffer.WriteF32BE(1.5);
// ```
func (b *Buffer) WriteF32BE(value any) (*Buffer, error) { return b.pack(">f", value) }

// WriteF64LE appends a 64-bit little endian float.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const buffer = new bytes.Buffer();
// buffer.WriteF64LE(1.5);
// ```
func (b *Buffer) WriteF64LE(value any) (*Buffer, error) { return b.pack("<d", value) }

// WriteF64BE appends a 64-bit big endian float.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const buffer = new bytes.Buffer();
// buffer.WriteF64BE(1.5);
// ```
func (b *Buffer) WriteF64BE(value any) (*Buffer, error) { return b.pack(">d", value) }

// WriteUvarint appends an unsigned LEB128 / protobuf varint.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const buffer = new bytes.Buffer();
// buffer.WriteUvarint(300); // ac 02
// ```
func (b *Buffer) WriteUvarint(value any) (*Buffer, error) {
	n, err := structfmt.Integer(value)
	if err != nil {
		return nil, err
	}
	if n.Sign() < 0 || !n.IsUint64() {
		return nil, fmt.Errorf("value %s is out of range for an unsigned varint", n)
	}
	return b.append(binary.AppendUvarint(nil, n.Uint64()))
}

// WriteVarint appends a signed zigzag varint (protobuf sint64).
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const buffer = new bytes.Buffer();
// buffer.WriteVarint(-1); // 01
// ```
func (b *Buffer) WriteVarint(value any) (*Buffer, error) {
	n, err := structfmt.Integer(value)
	if err != nil {
		return nil, err
	}
	if !n.IsInt64() {
		return nil, fmt.Errorf("value %s is out of range for a signed varint", n)
	}
	return b.append(binary.AppendVarint(nil, n.Int64()))
}

// Fill appends count copies of a byte (0 when not given).
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const buffer = new bytes.Buffer();
// buffer.Fill(1000, 0x41); // 'A' * 1000
// ```
func (b *Buffer) Fill(count int, value ...any) (*Buffer, error) {
	if err := jsutils.CheckAllocation(int64(count), "fill count"); err != nil {
		return nil, err
	}
	fill, err := fillByte(value)
	if err != nil {
		return nil, err
	}
	data := make([]byte, count)
	for i := range data {
		data[i] = fill
	}
	return b.append(data)
}

// Align pads the buffer with a byte (0 when not given) until its length is
// a multiple of boundary.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const buffer = new bytes.Buffer();
// buffer.WriteString('abc').Align(4); // 61 62 63 00
// ```
func (b *Buffer) Align(boundary int, value ...any) (*Buffer, error) {
	if boundary <= 0 {
		return nil, fmt.Errorf("align boundary must be positive (got %d)", boundary)
	}
	pad := (boundary - len(b.buf)%boundary) % boundary
	return b.Fill(pad, value...)
}

// Pack packs values according to a struct format (see structs.Pack) and
// appends them.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const buffer = new bytes.Buffer();
// buffer.Pack('>HI', [1, 2]);
// ```
func (b *Buffer) Pack(format string, values any) (*Buffer, error) {
	data, err := structfmt.PackArgs(format, values)
	if err != nil {
		return nil, err
	}
	return b.append(data)
}

// Reserve appends zero bytes for a field of the given struct format (e.g.
// '>I') or wide integer ('u24be', 'u24le', 'u48be', 'u48le') and returns its
// offset, to be filled later with PatchLength or PatchPack.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const buffer = new bytes.Buffer();
// const at = buffer.Reserve('>H');
// ```
func (b *Buffer) Reserve(format string) (int, error) {
	size := 0
	if w, ok := structfmt.WideField(format); ok {
		size = w.Size
	} else {
		f, err := structfmt.Parse(format)
		if err != nil {
			return 0, err
		}
		size = f.Size()
	}
	offset := len(b.buf)
	if _, err := b.append(make([]byte, size)); err != nil {
		return 0, err
	}
	return offset, nil
}

// PatchLength writes, at offset, the number of bytes that follow the field
// (optionally plus adjust) using a single integer struct format such as
// '>I'. Use it with Reserve to fill in length prefixes.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const buffer = new bytes.Buffer();
// const at = buffer.Reserve('>I');
// buffer.WriteString('payload');
// buffer.PatchLength(at, '>I');    // 7
// // or, when the length includes the 4 byte field itself
// buffer.PatchLength(at, '>I', 4); // 11
// ```
func (b *Buffer) PatchLength(offset int, format string, adjust ...int) (*Buffer, error) {
	field, err := structfmt.ParseIntField(format)
	if err != nil {
		return nil, fmt.Errorf("length %w", err)
	}
	length := len(b.buf) - offset - field.Size
	for _, a := range adjust {
		length += a
	}
	data, err := field.Pack(int64(length))
	if err != nil {
		return nil, err
	}
	return b.patch(offset, data)
}

// PatchPack packs values with a struct format and writes them at offset,
// overwriting existing bytes.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const buffer = new bytes.Buffer();
// buffer.Fill(4);
// buffer.PatchPack(0, '>H', 0xbeef);
// ```
func (b *Buffer) PatchPack(offset int, format string, values any) (*Buffer, error) {
	if w, ok := structfmt.WideField(format); ok {
		data, err := structfmt.PackWide(values, w.Size, w.BigEndian)
		if err != nil {
			return nil, err
		}
		return b.patch(offset, data)
	}
	data, err := structfmt.PackArgs(format, values)
	if err != nil {
		return nil, err
	}
	return b.patch(offset, data)
}

// Patch writes bytes at offset, overwriting existing bytes.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const buffer = new bytes.Buffer([0, 0, 0]);
// buffer.Patch(1, [0xff]);
// ```
func (b *Buffer) Patch(offset int, data jsutils.BytesLike) (*Buffer, error) {
	raw, err := jsutils.ToBytes(data)
	if err != nil {
		return nil, err
	}
	return b.patch(offset, raw)
}

// Bytes returns a copy of the buffer contents as a Uint8Array.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const buffer = new bytes.Buffer();
// buffer.WriteString('hello');
// log(buffer.Bytes());
// ```
func (b *Buffer) Bytes(ctx context.Context) (jsutils.Uint8Array, error) {
	return jsutils.BytesToValue(ctx, b.buf)
}

// String returns the buffer contents decoded as UTF-8.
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

// Len returns the number of bytes in the buffer.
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

// Hex returns the buffer contents as a lowercase hex string.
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

// Hexdump returns a hexdump of the buffer contents.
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

// Reset empties the buffer.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const buffer = new bytes.Buffer([1, 2]);
// buffer.Reset();
// ```
func (b *Buffer) Reset() *Buffer {
	b.buf = b.buf[:0]
	return b
}

// Truncate keeps only the first n bytes of the buffer.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const buffer = new bytes.Buffer([1, 2, 3]);
// buffer.Truncate(1);
// ```
func (b *Buffer) Truncate(n int) (*Buffer, error) {
	if n < 0 || n > len(b.buf) {
		return nil, fmt.Errorf("truncate length %d is outside buffer of length %d", n, len(b.buf))
	}
	b.buf = b.buf[:n]
	return b, nil
}

func (b *Buffer) packWide(value any, name string) (*Buffer, error) {
	w, _ := structfmt.WideField(name)
	data, err := structfmt.PackWide(value, w.Size, w.BigEndian)
	if err != nil {
		return nil, err
	}
	return b.append(data)
}

// exportedString reports whether a javascript value is a string.
func exportedString(value jsutils.BytesLike) (string, bool) {
	if value == nil {
		return "", false
	}
	s, ok := value.Export().(string)
	return s, ok
}

// pack appends a single typed field; unsigned fields also accept negative
// values in the signed range (see wrapUnsigned).
func (b *Buffer) pack(format string, value any) (*Buffer, error) {
	data, err := packInt(format, value)
	if err != nil {
		return nil, err
	}
	return b.append(data)
}

func (b *Buffer) append(data []byte) (*Buffer, error) {
	if err := jsutils.CheckAllocation(int64(len(b.buf))+int64(len(data)), "buffer size"); err != nil {
		return nil, err
	}
	b.buf = append(b.buf, data...)
	return b, nil
}

func (b *Buffer) patch(offset int, data []byte) (*Buffer, error) {
	// compare without offset+len(data), which overflows for huge offsets
	if offset < 0 || offset > len(b.buf) || len(data) > len(b.buf)-offset {
		return nil, fmt.Errorf("cannot write %d bytes at offset %d of buffer with length %d", len(data), offset, len(b.buf))
	}
	copy(b.buf[offset:], data)
	return b, nil
}

func fillByte(value []any) (byte, error) {
	if len(value) == 0 {
		return 0, nil
	}
	n, err := structfmt.Integer(value[0])
	if err != nil {
		return 0, err
	}
	if !n.IsInt64() || n.Int64() < 0 || n.Int64() > 255 {
		return 0, fmt.Errorf("fill value %s is out of byte range 0-255", n)
	}
	return byte(n.Int64()), nil
}
