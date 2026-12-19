package bytes

import (
	"context"
	"fmt"
	"math/big"
	"strings"

	jsutils "github.com/projectdiscovery/nuclei/v3/pkg/js/utils"
	"github.com/projectdiscovery/nuclei/v3/pkg/js/utils/structfmt"
)

// byteOrder maps an endian name to a struct format prefix (little endian
// when none is given).
func byteOrder(endian []string) (string, error) {
	if len(endian) == 0 || endian[0] == "" {
		return "<", nil
	}
	switch strings.ToLower(endian[0]) {
	case "le", "little", "<":
		return "<", nil
	case "be", "big", "network", ">", "!":
		return ">", nil
	}
	return "", fmt.Errorf("unsupported endian %q (expected 'le' or 'be')", endian[0])
}

// wrapUnsigned maps a negative value in the signed range of bits to its
// two's complement, so results of javascript bitwise operations
// (0x80000000 | n is negative) can be written as unsigned fields.
func wrapUnsigned(value any, bits uint) any {
	n, err := structfmt.Integer(value)
	if err != nil || n.Sign() >= 0 {
		return value
	}
	limit := new(big.Int).Lsh(big.NewInt(1), bits)
	if n.Cmp(new(big.Int).Neg(new(big.Int).Rsh(limit, 1))) < 0 {
		return value // out of range either way; Pack reports it
	}
	return n.Add(n, limit)
}

// unsignedBits returns the width of an unsigned single-field format.
func unsignedBits(format string) uint {
	switch format[len(format)-1] {
	case 'B':
		return 8
	case 'H':
		return 16
	case 'I':
		return 32
	case 'Q':
		return 64
	}
	return 0
}

func packInt(format string, value any) ([]byte, error) {
	if bits := unsignedBits(format); bits > 0 {
		value = wrapUnsigned(value, bits)
	}
	return structfmt.Pack(format, value)
}

// ToBigInt reads bytes as an unsigned integer, big endian unless 'le' is
// given.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const n = bytes.ToBigInt([0x01, 0x00]);       // 256n
// const m = bytes.ToBigInt(modulusLE, 'le');
// ```
func ToBigInt(data jsutils.BytesLike, endian ...string) (*big.Int, error) {
	raw, err := jsutils.ToBytes(data)
	if err != nil {
		return nil, err
	}
	little, err := isLittle(endian, false)
	if err != nil {
		return nil, err
	}
	if little {
		raw = reversed(raw)
	}
	return new(big.Int).SetBytes(raw), nil
}

// FromBigInt writes a non-negative integer as bytes, big endian unless 'le'
// is given. With size the result is padded to exactly size bytes (and it
// throws if the value does not fit); without it (or 0) the minimal length
// is used.
// @example
// ```javascript
// const bytes = require('nuclei/bytes');
// const be = bytes.FromBigInt(65537n);           // 01 00 01
// const le = bytes.FromBigInt(secret, 64, 'le');
// ```
func FromBigInt(ctx context.Context, value any, size int, endian ...string) (jsutils.Uint8Array, error) {
	n, err := structfmt.Integer(value)
	if err != nil {
		return nil, err
	}
	if n.Sign() < 0 {
		return nil, fmt.Errorf("value must not be negative (got %s)", n)
	}
	little, err := isLittle(endian, false)
	if err != nil {
		return nil, err
	}
	raw := n.Bytes()
	if size < 0 {
		return nil, fmt.Errorf("size cannot be negative (got %d)", size)
	}
	if size > 0 {
		if len(raw) > size {
			return nil, fmt.Errorf("value needs %d bytes and does not fit in %d", len(raw), size)
		}
		if err := jsutils.CheckAllocation(int64(size), "integer"); err != nil {
			return nil, err
		}
		raw = n.FillBytes(make([]byte, size))
	}
	if little {
		raw = reversed(raw)
	}
	return jsutils.BytesToValue(ctx, raw)
}

func isLittle(endian []string, fallback bool) (bool, error) {
	if len(endian) == 0 || endian[0] == "" {
		return fallback, nil
	}
	order, err := byteOrder(endian)
	return order == "<", err
}

func reversed(data []byte) []byte {
	out := make([]byte, len(data))
	for i, b := range data {
		out[len(data)-1-i] = b
	}
	return out
}
