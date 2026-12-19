package structs

import (
	"context"

	jsutils "github.com/projectdiscovery/nuclei/v3/pkg/js/utils"
	"github.com/projectdiscovery/nuclei/v3/pkg/js/utils/structfmt"
)

// Pack returns a Uint8Array containing values packed according to the given
// format (see https://docs.python.org/3/library/struct.html).
//
// Format: a byte order marker (< little endian, the default; > or ! big
// endian) followed by fields, each optionally prefixed with a count:
// x pad, c char, b/B int8/uint8, ? bool, h/H int16/uint16, i/I and l/L
// int32/uint32, q/Q int64/uint64, f float32, d float64, Ns N-byte string,
// Np pascal string. Values may be a single value or an array of values.
// 64-bit values beyond 2^53 must be passed as BigInt.
// @example
// ```javascript
// const structs = require('nuclei/structs');
// const packed = structs.Pack('>HI', [1, 0xdeadbeef]);
// ```
// @example
// ```javascript
// const structs = require('nuclei/structs');
// const header = structs.Pack('<4sIQ', ['SMB2', 64, 0xfffffffffffffffen]);
// ```
func Pack(ctx context.Context, format string, values any) (jsutils.Uint8Array, error) {
	data, err := structfmt.PackArgs(format, values)
	if err != nil {
		return nil, err
	}
	return jsutils.BytesToValue(ctx, data)
}

// Unpack unpacks data according to the given format and returns an array of
// values. Data may be longer than the format; extra bytes are ignored.
// Integers outside the safe javascript range are returned as BigInt and
// c, s and p fields are returned as Uint8Array.
// @example
// ```javascript
// const structs = require('nuclei/structs');
// const [length, type] = structs.Unpack('>IH', [0, 0, 0, 16, 0, 1]);
// ```
func Unpack(ctx context.Context, format string, data jsutils.BytesLike) ([]any, error) {
	return UnpackFrom(ctx, format, data, 0)
}

// UnpackFrom unpacks data according to the given format starting at offset.
// @example
// ```javascript
// const structs = require('nuclei/structs');
// const [type] = structs.UnpackFrom('>H', response, 4);
// ```
func UnpackFrom(ctx context.Context, format string, data jsutils.BytesLike, offset int) ([]any, error) {
	raw, err := jsutils.ToBytes(data)
	if err != nil {
		return nil, err
	}
	f, err := structfmt.Parse(format)
	if err != nil {
		return nil, err
	}
	values, err := f.UnpackFrom(raw, offset)
	if err != nil {
		return nil, err
	}
	return jsutils.ToJSValues(ctx, values)
}

// CalcSize returns the number of bytes the given format packs to.
// @example
// ```javascript
// const structs = require('nuclei/structs');
// const size = structs.CalcSize('>HI'); // 6
// ```
func CalcSize(format string) (int, error) {
	return structfmt.CalcSize(format)
}

// StructsCalcSize returns the number of bytes the given format packs to.
// It is kept for compatibility; use CalcSize.
// @example
// ```javascript
// const structs = require('nuclei/structs');
// const size = structs.StructsCalcSize('H');
// ```
func StructsCalcSize(format string) (int, error) {
	return structfmt.CalcSize(format)
}
