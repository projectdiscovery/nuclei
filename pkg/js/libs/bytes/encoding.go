package bytes

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	jsutils "github.com/projectdiscovery/nuclei/v3/pkg/js/utils"
)

// Supported encodings for FromString and ToString:
//
//	utf8 (default) - text, as used by WriteString and net Send
//	latin1, binary - one byte per character ("\xff" is the byte 0xff); lossless
//	ascii          - like latin1 but limited to 0-127
//	utf16le        - UTF-16 little endian (SMB, Windows); also "ucs2"
//	utf16be        - UTF-16 big endian
//	mutf8          - Java modified UTF-8 (DataOutput.writeUTF, serialization)
//	hex            - hex digits (whitespace ignored when decoding)
//	base64         - standard base64 (padding optional when decoding)
//	base64url      - url-safe base64 without padding
const defaultEncoding = "utf8"

// FromHex decodes a hex string into bytes. Whitespace is ignored.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const data = bytes.FromHex('de ad be ef');
// ```
func FromHex(ctx context.Context, data string) (jsutils.Uint8Array, error) {
	raw, err := decodeHex(data)
	if err != nil {
		return nil, err
	}
	return jsutils.BytesToValue(ctx, raw)
}

// ToHex encodes bytes as a lowercase hex string.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// log(bytes.ToHex([0xde, 0xad])); // 'dead'
// ```
func ToHex(data jsutils.BytesLike) (string, error) {
	raw, err := jsutils.ToBytes(data)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

// FromBase64 decodes standard or url-safe base64, with or without padding.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const data = bytes.FromBase64('3q2+7w==');
// ```
func FromBase64(ctx context.Context, data string) (jsutils.Uint8Array, error) {
	raw, err := decodeBase64(data)
	if err != nil {
		return nil, err
	}
	return jsutils.BytesToValue(ctx, raw)
}

// ToBase64 encodes bytes as standard padded base64.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// log(bytes.ToBase64([0xde, 0xad, 0xbe, 0xef])); // '3q2+7w=='
// ```
func ToBase64(data jsutils.BytesLike) (string, error) {
	raw, err := jsutils.ToBytes(data)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(raw), nil
}

// ToBase64URL encodes bytes as url-safe base64 without padding.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// log(bytes.ToBase64URL([0xfb, 0xff])); // '-_8'
// ```
func ToBase64URL(data jsutils.BytesLike) (string, error) {
	raw, err := jsutils.ToBytes(data)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// FromString encodes a string into bytes using the given encoding
// (utf8 by default; also latin1/binary, ascii, utf16le, utf16be, mutf8, hex,
// base64 and base64url).
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const utf8 = bytes.FromString('é');            // [0xc3, 0xa9]
// const raw = bytes.FromString('\xff\x00', 'latin1'); // [0xff, 0x00]
// ```
func FromString(ctx context.Context, data string, encoding ...string) (jsutils.Uint8Array, error) {
	raw, err := encodeString(data, encoding)
	if err != nil {
		return nil, err
	}
	return jsutils.BytesToValue(ctx, raw)
}

// ToString decodes bytes into a string using the given encoding (utf8 by
// default). Use latin1 to turn arbitrary binary data into a string without
// losing bytes.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// log(bytes.ToString([104, 105]));               // 'hi'
// log(bytes.ToString([0xff, 0x41], 'latin1'));   // '\xffA'
// log(bytes.ToString([0xde, 0xad], 'hex'));      // 'dead'
// ```
func ToString(data jsutils.BytesLike, encoding ...string) (string, error) {
	raw, err := jsutils.ToBytes(data)
	if err != nil {
		return "", err
	}
	return decodeString(raw, encoding)
}

// Concat joins any number of byte values into one Uint8Array.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const all = bytes.Concat([1, 2], new Uint8Array([3]), 'AB');
// ```
func Concat(ctx context.Context, parts ...jsutils.BytesLike) (jsutils.Uint8Array, error) {
	var out []byte
	for i, part := range parts {
		raw, err := jsutils.ToBytes(part)
		if err != nil {
			return nil, fmt.Errorf("argument %d: %w", i, err)
		}
		if err := jsutils.CheckAllocation(int64(len(out)+len(raw)), "concatenated size"); err != nil {
			return nil, err
		}
		out = append(out, raw...)
	}
	return jsutils.BytesToValue(ctx, out)
}

// Equal reports whether two byte values hold the same bytes.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// log(bytes.Equal([1, 2], new Uint8Array([1, 2]))); // true
// ```
func Equal(a, b jsutils.BytesLike) (bool, error) {
	ra, err := jsutils.ToBytes(a)
	if err != nil {
		return false, err
	}
	rb, err := jsutils.ToBytes(b)
	if err != nil {
		return false, err
	}
	return bytes.Equal(ra, rb), nil
}

// IndexOf returns the offset of the first occurrence of needle in haystack
// at or after from (default 0), or -1 when it is not present.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// log(bytes.IndexOf('hello world', 'world')); // 6
// ```
func IndexOf(haystack, needle jsutils.BytesLike, from ...int) (int, error) {
	h, err := jsutils.ToBytes(haystack)
	if err != nil {
		return -1, err
	}
	n, err := jsutils.ToBytes(needle)
	if err != nil {
		return -1, err
	}
	start := 0
	if len(from) > 0 {
		start = from[0]
	}
	if start < 0 || start > len(h) {
		return -1, fmt.Errorf("start offset %d is outside data of length %d", start, len(h))
	}
	idx := bytes.Index(h[start:], n)
	if idx < 0 {
		return -1, nil
	}
	return start + idx, nil
}

// Xor returns data XORed with key, repeating the key as needed.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const masked = bytes.Xor([0x41, 0x42], [0xff]);
// ```
func Xor(ctx context.Context, data, key jsutils.BytesLike) (jsutils.Uint8Array, error) {
	raw, err := jsutils.ToBytes(data)
	if err != nil {
		return nil, err
	}
	k, err := jsutils.ToBytes(key)
	if err != nil {
		return nil, err
	}
	if len(k) == 0 {
		return nil, fmt.Errorf("xor key cannot be empty")
	}
	for i := range raw {
		raw[i] ^= k[i%len(k)]
	}
	return jsutils.BytesToValue(ctx, raw)
}

// Hexdump returns a hexdump of the given bytes.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// log(bytes.Hexdump([0x41, 0x42]));
// ```
func Hexdump(data jsutils.BytesLike) (string, error) {
	raw, err := jsutils.ToBytes(data)
	if err != nil {
		return "", err
	}
	return hex.Dump(raw), nil
}

func normalizeEncoding(encoding []string) string {
	if len(encoding) == 0 || encoding[0] == "" {
		return defaultEncoding
	}
	e := strings.ToLower(strings.ReplaceAll(encoding[0], "-", ""))
	switch e {
	case "utf8":
		return "utf8"
	case "latin1", "binary", "iso88591":
		return "latin1"
	case "utf16le", "ucs2", "utf16":
		return "utf16le"
	case "utf16be":
		return "utf16be"
	case "mutf8", "modifiedutf8", "java":
		return "mutf8"
	}
	return e
}

func encodeString(data string, encoding []string) ([]byte, error) {
	switch e := normalizeEncoding(encoding); e {
	case "utf8":
		return []byte(data), nil
	case "latin1":
		return latin1Encode(data)
	case "ascii":
		for i, r := range data {
			if r > unicode.MaxASCII {
				return nil, fmt.Errorf("character %q at index %d is not ascii", r, i)
			}
		}
		return []byte(data), nil
	case "utf16le":
		return encodeUTF16(data, binary.LittleEndian), nil
	case "utf16be":
		return encodeUTF16(data, binary.BigEndian), nil
	case "mutf8":
		return encodeModifiedUTF8(data), nil
	case "hex":
		return decodeHex(data)
	case "base64", "base64url":
		return decodeBase64(data)
	default:
		return nil, fmt.Errorf("unsupported encoding %q (expected %s)", encoding[0], supportedEncodings)
	}
}

func decodeString(data []byte, encoding []string) (string, error) {
	switch e := normalizeEncoding(encoding); e {
	case "utf8":
		return string(data), nil
	case "latin1":
		return latin1Decode(data), nil
	case "ascii":
		for i, b := range data {
			if b > unicode.MaxASCII {
				return "", fmt.Errorf("byte 0x%02x at index %d is not ascii", b, i)
			}
		}
		return string(data), nil
	case "utf16le":
		return decodeUTF16(data, binary.LittleEndian)
	case "utf16be":
		return decodeUTF16(data, binary.BigEndian)
	case "mutf8":
		return decodeModifiedUTF8(data)
	case "hex":
		return hex.EncodeToString(data), nil
	case "base64":
		return base64.StdEncoding.EncodeToString(data), nil
	case "base64url":
		return base64.RawURLEncoding.EncodeToString(data), nil
	default:
		return "", fmt.Errorf("unsupported encoding %q (expected %s)", encoding[0], supportedEncodings)
	}
}

const supportedEncodings = "utf8, latin1, binary, ascii, utf16le, utf16be, mutf8, hex, base64 or base64url"

func encodeUTF16(data string, order binary.ByteOrder) []byte {
	units := utf16.Encode([]rune(data))
	out := make([]byte, 2*len(units))
	for i, u := range units {
		order.PutUint16(out[2*i:], u)
	}
	return out
}

func decodeUTF16(data []byte, order binary.ByteOrder) (string, error) {
	if len(data)%2 != 0 {
		return "", fmt.Errorf("UTF-16 data has an odd length (%d bytes)", len(data))
	}
	units := make([]uint16, len(data)/2)
	for i := range units {
		units[i] = order.Uint16(data[2*i:])
	}
	return string(utf16.Decode(units)), nil
}

// encodeModifiedUTF8 encodes Java modified UTF-8: NUL is two bytes
// (0xc0 0x80) and characters outside the BMP are encoded as two 3-byte
// surrogates instead of one 4-byte sequence.
func encodeModifiedUTF8(data string) []byte {
	out := make([]byte, 0, len(data))
	for _, u := range utf16.Encode([]rune(data)) {
		switch {
		case u != 0 && u < 0x80:
			out = append(out, byte(u))
		case u < 0x800:
			out = append(out, byte(0xc0|u>>6), byte(0x80|u&0x3f))
		default:
			out = append(out, byte(0xe0|u>>12), byte(0x80|(u>>6)&0x3f), byte(0x80|u&0x3f))
		}
	}
	return out
}

func decodeModifiedUTF8(data []byte) (string, error) {
	units := make([]uint16, 0, len(data))
	for i := 0; i < len(data); {
		b := data[i]
		switch {
		case b < 0x80 && b != 0:
			units = append(units, uint16(b))
			i++
		case b&0xe0 == 0xc0:
			if i+1 >= len(data) || data[i+1]&0xc0 != 0x80 {
				return "", fmt.Errorf("invalid modified UTF-8 at byte %d", i)
			}
			units = append(units, uint16(b&0x1f)<<6|uint16(data[i+1]&0x3f))
			i += 2
		case b&0xf0 == 0xe0:
			if i+2 >= len(data) || data[i+1]&0xc0 != 0x80 || data[i+2]&0xc0 != 0x80 {
				return "", fmt.Errorf("invalid modified UTF-8 at byte %d", i)
			}
			units = append(units, uint16(b&0x0f)<<12|uint16(data[i+1]&0x3f)<<6|uint16(data[i+2]&0x3f))
			i += 3
		default:
			return "", fmt.Errorf("invalid modified UTF-8 at byte %d", i)
		}
	}
	return string(utf16.Decode(units)), nil
}

// latin1Encode maps every character to one byte, rejecting characters above
// U+00FF.
func latin1Encode(data string) ([]byte, error) {
	out := make([]byte, 0, len(data))
	for i, r := range data {
		if r > 0xff {
			return nil, fmt.Errorf("character %q at index %d does not fit in a byte (use utf8 encoding for text)", r, i)
		}
		out = append(out, byte(r))
	}
	return out, nil
}

// latin1Decode maps every byte to the character with the same code point.
func latin1Decode(data []byte) string {
	var sb strings.Builder
	sb.Grow(len(data) * 2)
	for _, b := range data {
		if b < utf8.RuneSelf {
			sb.WriteByte(b)
		} else {
			sb.WriteRune(rune(b))
		}
	}
	return sb.String()
}

func stripSpace(data string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, data)
}

func decodeHex(data string) ([]byte, error) {
	clean := stripSpace(data)
	clean = strings.TrimPrefix(strings.TrimPrefix(clean, "0x"), "0X")
	raw, err := hex.DecodeString(clean)
	if err != nil {
		return nil, fmt.Errorf("invalid hex: %w", err)
	}
	return raw, nil
}

func decodeBase64(data string) ([]byte, error) {
	clean := stripSpace(data)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if raw, err := enc.DecodeString(clean); err == nil {
			return raw, nil
		}
	}
	return nil, fmt.Errorf("invalid base64 input")
}
