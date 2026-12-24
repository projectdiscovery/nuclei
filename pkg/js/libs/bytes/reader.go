package bytes

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"

	"github.com/projectdiscovery/goja"
	jsutils "github.com/projectdiscovery/nuclei/v3/pkg/js/utils"
	"github.com/projectdiscovery/nuclei/v3/pkg/js/utils/structfmt"
)

type (
	// Reader reads binary data sequentially from a byte array, keeping track
	// of the current offset. Reads past the end throw an error that includes
	// the offset and the number of bytes remaining.
	// @example
	// ```javascript
	// const bytes = require('nuclei/bytes');
	// const r = new bytes.Reader([0, 0, 0, 5, 104, 101, 108, 108, 111]);
	// const len = r.ReadU32BE();
	// const body = r.ReadString(len); // 'hello'
	// ```
	Reader struct {
		data  []byte
		pos   int
		marks []int
	}
)

func init() {
	jsutils.RegisterBytesExtractor(func(v any) ([]byte, bool) {
		if r, ok := v.(*Reader); ok && r != nil {
			return r.data[r.pos:], true
		}
		return nil, false
	})
}

// NewReader creates a reader over a copy of the given bytes (Uint8Array,
// number[], ArrayBuffer, Buffer or string).
func NewReader(call goja.ConstructorCall, runtime *goja.Runtime) *goja.Object {
	data, err := jsutils.ToBytes(call.Argument(0))
	if err != nil {
		jsutils.NewNucleiJS(runtime).Throw("bytes.Reader: %s", err)
	}
	return jsutils.LinkConstructor(call, runtime, &Reader{data: data})
}

// Len returns the total number of bytes in the reader.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const r = new bytes.Reader([1, 2, 3]);
// log(r.Len()); // 3
// ```
func (r *Reader) Len() int { return len(r.data) }

// Offset returns the current read offset.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const r = new bytes.Reader([1, 2, 3]);
// r.ReadU8();
// log(r.Offset()); // 1
// ```
func (r *Reader) Offset() int { return r.pos }

// Remaining returns the number of unread bytes.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const r = new bytes.Reader([1, 2, 3]);
// r.ReadU8();
// log(r.Remaining()); // 2
// ```
func (r *Reader) Remaining() int { return len(r.data) - r.pos }

// EOF returns true when every byte has been read.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const r = new bytes.Reader([1]);
// while (!r.EOF()) log(r.ReadU8());
// ```
func (r *Reader) EOF() bool { return r.pos >= len(r.data) }

// Seek moves the read offset to an absolute position.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const r = new bytes.Reader([1, 2, 3]);
// r.Seek(2);
// ```
func (r *Reader) Seek(offset int) (*Reader, error) {
	if offset < 0 || offset > len(r.data) {
		return nil, fmt.Errorf("seek offset %d is outside data of length %d", offset, len(r.data))
	}
	r.pos = offset
	return r, nil
}

// Skip advances the read offset by n bytes.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const r = new bytes.Reader([1, 2, 3]);
// r.Skip(2);
// ```
func (r *Reader) Skip(n int) (*Reader, error) {
	if _, err := r.take(n); err != nil {
		return nil, err
	}
	return r, nil
}

// ReadBytes reads n bytes.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const r = new bytes.Reader([1, 2, 3]);
// const two = r.ReadBytes(2);
// ```
func (r *Reader) ReadBytes(ctx context.Context, n int) (jsutils.Uint8Array, error) {
	data, err := r.take(n)
	if err != nil {
		return nil, err
	}
	return jsutils.BytesToValue(ctx, data)
}

// Peek returns the next n bytes without advancing.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const r = new bytes.Reader([1, 2, 3]);
// const next = r.Peek(1);
// ```
func (r *Reader) Peek(ctx context.Context, n int) (jsutils.Uint8Array, error) {
	if err := r.need(n); err != nil {
		return nil, err
	}
	return jsutils.BytesToValue(ctx, r.data[r.pos:r.pos+n])
}

// Rest reads every remaining byte.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const r = new bytes.Reader([1, 2, 3]);
// r.ReadU8();
// const rest = r.Rest(); // [2, 3]
// ```
func (r *Reader) Rest(ctx context.Context) (jsutils.Uint8Array, error) {
	data, _ := r.take(r.Remaining())
	return jsutils.BytesToValue(ctx, data)
}

// ReadString reads n bytes and decodes them as UTF-8, or in the given
// encoding (latin1, ascii, utf16le, utf16be, mutf8, hex, base64).
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const r = new bytes.Reader('hello');
// log(r.ReadString(5));
// ```
func (r *Reader) ReadString(n int, encoding ...string) (string, error) {
	start := r.pos
	data, err := r.take(n)
	if err != nil {
		return "", err
	}
	s, err := decodeString(data, encoding)
	if err != nil {
		r.pos = start
		return "", err
	}
	return s, nil
}

// ReadPrefixedBytes reads a length field with the given format ('B', '>H',
// '<I', 'u24be', ...) and then that many bytes. On error nothing is
// consumed.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const r = new bytes.Reader([0, 2, 0xde, 0xad]);
// const body = r.ReadPrefixedBytes('>H'); // Uint8Array [0xde, 0xad]
// ```
func (r *Reader) ReadPrefixedBytes(ctx context.Context, format string) (jsutils.Uint8Array, error) {
	data, err := r.readPrefixed(format)
	if err != nil {
		return nil, err
	}
	return jsutils.BytesToValue(ctx, data)
}

// ReadPrefixedString reads a length field with the given format and then a
// string of that many bytes, as UTF-8 or in the given encoding. On error
// nothing is consumed.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const r = new bytes.Reader([0, 5, 104, 101, 108, 108, 111]);
// log(r.ReadPrefixedString('>H')); // 'hello'
// ```
func (r *Reader) ReadPrefixedString(format string, encoding ...string) (string, error) {
	start := r.pos
	data, err := r.readPrefixed(format)
	if err != nil {
		return "", err
	}
	s, err := decodeString(data, encoding)
	if err != nil {
		r.pos = start
		return "", err
	}
	return s, nil
}

// ReadU24LE reads an unsigned 24-bit little endian integer.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const r = new bytes.Reader([3, 2, 1]);
// log(r.ReadU24LE()); // 0x010203
// ```
func (r *Reader) ReadU24LE() (any, error) { return r.readWide("u24le") }

// ReadU24BE reads an unsigned 24-bit big endian integer (e.g. TLS handshake
// lengths).
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const r = new bytes.Reader([1, 2, 3]);
// log(r.ReadU24BE()); // 0x010203
// ```
func (r *Reader) ReadU24BE() (any, error) { return r.readWide("u24be") }

// ReadU48LE reads an unsigned 48-bit little endian integer.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const r = new bytes.Reader([1, 0, 0, 0, 0, 0]);
// log(r.ReadU48LE()); // 1
// ```
func (r *Reader) ReadU48LE() (any, error) { return r.readWide("u48le") }

// ReadU48BE reads an unsigned 48-bit big endian integer.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const r = new bytes.Reader([0, 0, 0, 0, 0, 1]);
// log(r.ReadU48BE()); // 1
// ```
func (r *Reader) ReadU48BE() (any, error) { return r.readWide("u48be") }

// Align skips to the next offset that is a multiple of n (counted from the
// start of the data), as NDR and XDR padding need.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const r = new bytes.Reader([1, 0, 0, 0, 2, 0, 0, 0]);
// r.ReadU8();
// r.Align(4);
// log(r.ReadU32LE()); // 2
// ```
func (r *Reader) Align(n int) (*Reader, error) {
	if n < 1 {
		return nil, fmt.Errorf("alignment must be positive (got %d)", n)
	}
	if rem := r.pos % n; rem != 0 {
		return r.Skip(n - rem)
	}
	return r, nil
}

// Has reports whether at least n more bytes can be read.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const r = new bytes.Reader([1, 2]);
// log(r.Has(2), r.Has(3)); // true false
// ```
func (r *Reader) Has(n int) bool { return n >= 0 && n <= r.Remaining() }

// Mark saves the current offset so a speculative parse can be undone with
// Rewind or kept with Commit. Marks nest. It returns the saved offset.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const r = new bytes.Reader([0, 1, 2, 3]);
// r.Mark();
// try { r.ReadU32BE(); r.Commit(); } catch (e) { r.Rewind(); }
// ```
func (r *Reader) Mark() int {
	r.marks = append(r.marks, r.pos)
	return r.pos
}

// Rewind returns to the offset saved by the most recent Mark and drops
// that mark.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const r = new bytes.Reader([0, 1]);
// r.Mark();
// r.ReadU16BE();
// r.Rewind(); // back at offset 0
// ```
func (r *Reader) Rewind() (*Reader, error) {
	if len(r.marks) == 0 {
		return nil, fmt.Errorf("rewind: no matching Mark")
	}
	r.pos = r.marks[len(r.marks)-1]
	r.marks = r.marks[:len(r.marks)-1]
	return r, nil
}

// Commit drops the most recent Mark, keeping the current offset.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const r = new bytes.Reader([0, 1]);
// r.Mark();
// r.ReadU16BE();
// r.Commit(); // stays at offset 2
// ```
func (r *Reader) Commit() (*Reader, error) {
	if len(r.marks) == 0 {
		return nil, fmt.Errorf("commit: no matching Mark")
	}
	r.marks = r.marks[:len(r.marks)-1]
	return r, nil
}

// ReadLatin1 reads n bytes as a binary string (one character per byte),
// which preserves every byte value.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const r = new bytes.Reader([0xff, 0x41]);
// log(r.ReadLatin1(2)); // '\xffA'
// ```
func (r *Reader) ReadLatin1(n int) (string, error) {
	data, err := r.take(n)
	return latin1Decode(data), err
}

// ReadHex reads n bytes and returns them as a hex string.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const r = new bytes.Reader([0xde, 0xad]);
// log(r.ReadHex(2)); // 'dead'
// ```
func (r *Reader) ReadHex(n int) (string, error) {
	data, err := r.take(n)
	return hex.EncodeToString(data), err
}

// ReadCString reads a NUL terminated string, consuming the NUL.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const r = new bytes.Reader([104, 105, 0, 1]);
// log(r.ReadCString()); // 'hi'
// ```
func (r *Reader) ReadCString() (string, error) {
	idx := bytes.IndexByte(r.data[r.pos:], 0)
	if idx < 0 {
		return "", fmt.Errorf("no NUL terminator after offset %d", r.pos)
	}
	s := string(r.data[r.pos : r.pos+idx])
	r.pos += idx + 1
	return s, nil
}

// ReadUntil reads up to the next occurrence of delimiter and returns the
// bytes before it; the delimiter is consumed but not returned.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const r = new bytes.Reader('HTTP/1.1 200 OK\r\nServer: x\r\n');
// const status = bytes.ToString(r.ReadUntil('\r\n'));
// ```
func (r *Reader) ReadUntil(ctx context.Context, delimiter jsutils.BytesLike) (jsutils.Uint8Array, error) {
	delim, err := jsutils.ToBytes(delimiter)
	if err != nil {
		return nil, err
	}
	if len(delim) == 0 {
		return nil, fmt.Errorf("delimiter cannot be empty")
	}
	idx := bytes.Index(r.data[r.pos:], delim)
	if idx < 0 {
		return nil, fmt.Errorf("delimiter not found after offset %d", r.pos)
	}
	data := r.data[r.pos : r.pos+idx]
	r.pos += idx + len(delim)
	return jsutils.BytesToValue(ctx, data)
}

// ReadU8 reads an unsigned 8-bit integer.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const r = new bytes.Reader([255]);
// log(r.ReadU8()); // 255
// ```
func (r *Reader) ReadU8() (any, error) { return r.readField("B") }

// ReadI8 reads a signed 8-bit integer.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const r = new bytes.Reader([255]);
// log(r.ReadI8()); // -1
// ```
func (r *Reader) ReadI8() (any, error) { return r.readField("b") }

// ReadU16LE reads an unsigned 16-bit little endian integer.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const r = new bytes.Reader([1, 0]);
// log(r.ReadU16LE()); // 1
// ```
func (r *Reader) ReadU16LE() (any, error) { return r.readField("<H") }

// ReadU16BE reads an unsigned 16-bit big endian integer.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const r = new bytes.Reader([0, 1]);
// log(r.ReadU16BE()); // 1
// ```
func (r *Reader) ReadU16BE() (any, error) { return r.readField(">H") }

// ReadI16LE reads a signed 16-bit little endian integer.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const r = new bytes.Reader([254, 255]);
// log(r.ReadI16LE()); // -2
// ```
func (r *Reader) ReadI16LE() (any, error) { return r.readField("<h") }

// ReadI16BE reads a signed 16-bit big endian integer.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const r = new bytes.Reader([255, 254]);
// log(r.ReadI16BE()); // -2
// ```
func (r *Reader) ReadI16BE() (any, error) { return r.readField(">h") }

// ReadU32LE reads an unsigned 32-bit little endian integer.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const r = new bytes.Reader([1, 0, 0, 0]);
// log(r.ReadU32LE()); // 1
// ```
func (r *Reader) ReadU32LE() (any, error) { return r.readField("<I") }

// ReadU32BE reads an unsigned 32-bit big endian integer.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const r = new bytes.Reader([0, 0, 0, 1]);
// log(r.ReadU32BE()); // 1
// ```
func (r *Reader) ReadU32BE() (any, error) { return r.readField(">I") }

// ReadI32LE reads a signed 32-bit little endian integer.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const r = new bytes.Reader([254, 255, 255, 255]);
// log(r.ReadI32LE()); // -2
// ```
func (r *Reader) ReadI32LE() (any, error) { return r.readField("<i") }

// ReadI32BE reads a signed 32-bit big endian integer.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const r = new bytes.Reader([255, 255, 255, 254]);
// log(r.ReadI32BE()); // -2
// ```
func (r *Reader) ReadI32BE() (any, error) { return r.readField(">i") }

// ReadU64LE reads an unsigned 64-bit little endian integer. Values beyond
// 2^53 are returned as BigInt.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const r = new bytes.Reader([1, 0, 0, 0, 0, 0, 0, 0]);
// log(r.ReadU64LE()); // 1
// ```
func (r *Reader) ReadU64LE() (any, error) { return r.readField("<Q") }

// ReadU64BE reads an unsigned 64-bit big endian integer. Values beyond
// 2^53 are returned as BigInt.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const r = new bytes.Reader([0, 0, 0, 0, 0, 0, 0, 1]);
// log(r.ReadU64BE()); // 1
// ```
func (r *Reader) ReadU64BE() (any, error) { return r.readField(">Q") }

// ReadI64LE reads a signed 64-bit little endian integer.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const r = new bytes.Reader([255, 255, 255, 255, 255, 255, 255, 255]);
// log(r.ReadI64LE()); // -1
// ```
func (r *Reader) ReadI64LE() (any, error) { return r.readField("<q") }

// ReadI64BE reads a signed 64-bit big endian integer.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const r = new bytes.Reader([255, 255, 255, 255, 255, 255, 255, 255]);
// log(r.ReadI64BE()); // -1
// ```
func (r *Reader) ReadI64BE() (any, error) { return r.readField(">q") }

// ReadF32LE reads a 32-bit little endian float.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const r = new bytes.Reader([0, 0, 0xc0, 0x3f]);
// log(r.ReadF32LE()); // 1.5
// ```
func (r *Reader) ReadF32LE() (any, error) { return r.readField("<f") }

// ReadF32BE reads a 32-bit big endian float.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const r = new bytes.Reader([0x3f, 0xc0, 0, 0]);
// log(r.ReadF32BE()); // 1.5
// ```
func (r *Reader) ReadF32BE() (any, error) { return r.readField(">f") }

// ReadF64LE reads a 64-bit little endian float.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const r = new bytes.Reader([0, 0, 0, 0, 0, 0, 0xf8, 0x3f]);
// log(r.ReadF64LE()); // 1.5
// ```
func (r *Reader) ReadF64LE() (any, error) { return r.readField("<d") }

// ReadF64BE reads a 64-bit big endian float.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const r = new bytes.Reader([0x3f, 0xf8, 0, 0, 0, 0, 0, 0]);
// log(r.ReadF64BE()); // 1.5
// ```
func (r *Reader) ReadF64BE() (any, error) { return r.readField(">d") }

// ReadUvarint reads an unsigned LEB128 / protobuf varint.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const r = new bytes.Reader([0xac, 0x02]);
// log(r.ReadUvarint()); // 300
// ```
func (r *Reader) ReadUvarint() (any, error) {
	v, n := binary.Uvarint(r.data[r.pos:])
	if n <= 0 {
		return nil, fmt.Errorf("invalid or truncated varint at offset %d", r.pos)
	}
	r.pos += n
	return toJSNumber(v)
}

// ReadVarint reads a signed zigzag varint (protobuf sint64).
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const r = new bytes.Reader([0x01]);
// log(r.ReadVarint()); // -1
// ```
func (r *Reader) ReadVarint() (any, error) {
	v, n := binary.Varint(r.data[r.pos:])
	if n <= 0 {
		return nil, fmt.Errorf("invalid or truncated varint at offset %d", r.pos)
	}
	r.pos += n
	return toJSNumber(v)
}

// Unpack unpacks values with a struct format (see structs.Unpack) at the
// current offset and advances past them.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const r = new bytes.Reader([0, 1, 0, 0, 0, 2]);
// const [type, length] = r.Unpack('>HI');
// ```
func (r *Reader) Unpack(ctx context.Context, format string) ([]any, error) {
	f, err := structfmt.Parse(format)
	if err != nil {
		return nil, err
	}
	values, err := f.UnpackFrom(r.data, r.pos)
	if err != nil {
		return nil, err
	}
	r.pos += f.Size()
	return jsutils.ToJSValues(ctx, values)
}

func (r *Reader) need(n int) error {
	if n < 0 {
		return fmt.Errorf("read length cannot be negative (got %d)", n)
	}
	if n > r.Remaining() {
		return fmt.Errorf("cannot read %d bytes at offset %d: only %d remaining", n, r.pos, r.Remaining())
	}
	return nil
}

func (r *Reader) take(n int) ([]byte, error) {
	if err := r.need(n); err != nil {
		return nil, err
	}
	data := r.data[r.pos : r.pos+n]
	r.pos += n
	return data, nil
}

// readPrefixed reads a length field and that many bytes, consuming nothing
// on error.
func (r *Reader) readPrefixed(format string) ([]byte, error) {
	field, err := structfmt.ParseIntField(format)
	if err != nil {
		return nil, fmt.Errorf("length %w", err)
	}
	start := r.pos
	raw, err := r.take(field.Size)
	if err != nil {
		return nil, err
	}
	value, err := field.Unpack(raw)
	if err == nil {
		var n int
		if n, err = structfmt.Length(value); err == nil {
			var data []byte
			if data, err = r.take(n); err == nil {
				return data, nil
			}
		}
	}
	r.pos = start
	return nil, err
}

// readWide reads one of the wide unsigned integers (u24le, u48be, ...).
func (r *Reader) readWide(name string) (any, error) {
	w, _ := structfmt.WideField(name)
	data, err := r.take(w.Size)
	if err != nil {
		return nil, err
	}
	return structfmt.UnpackWide(data, w.BigEndian), nil
}

// readField reads a single numeric struct field.
func (r *Reader) readField(format string) (any, error) {
	f, err := structfmt.Parse(format)
	if err != nil {
		return nil, err
	}
	if err := r.need(f.Size()); err != nil {
		return nil, err
	}
	values, err := f.UnpackFrom(r.data, r.pos)
	if err != nil {
		return nil, err
	}
	r.pos += f.Size()
	out, err := jsutils.ToJSValues(context.Background(), values)
	if err != nil {
		return nil, err
	}
	return out[0], nil
}

func toJSNumber(v any) (any, error) {
	out, err := jsutils.ToJSValues(context.Background(), []any{v})
	if err != nil {
		return nil, err
	}
	return out[0], nil
}
