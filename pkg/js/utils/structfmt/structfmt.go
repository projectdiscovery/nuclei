// Package structfmt packs and unpacks binary data described by format
// strings modelled on Python's struct module.
//
// A format is a sequence of byte-order markers and fields, optionally
// separated by whitespace. A byte-order marker applies to every field after
// it, until the next marker:
//
//	< @ =  little endian (the default)
//	> !    big endian
//
// Fields may be prefixed with a decimal count. For s and p the count is the
// field length in bytes; for x it is the number of pad bytes; for every other
// field it repeats the field ("4I" is "IIII").
//
//	x  pad byte (no value)
//	c  1 byte (bytes of length 1, or a number 0-255)
//	b  int8           B  uint8
//	?  bool (1 byte)
//	h  int16          H  uint16
//	i  int32          I  uint32
//	l  int32          L  uint32
//	q  int64          Q  uint64
//	f  float32        d  float64
//	s  fixed-length bytes, zero padded or truncated to the count
//	p  pascal string: 1 length byte then data, count bytes in total
//
// Unlike Python, sizes are always standard (no native alignment) and the
// default byte order is little endian.
package structfmt

import (
	"encoding/binary"
	"fmt"
	"math"
	"math/big"
	"reflect"

	"github.com/projectdiscovery/goja"
	jsutils "github.com/projectdiscovery/nuclei/v3/pkg/js/utils"
)

type byteOrder interface {
	binary.ByteOrder
	binary.AppendByteOrder
}

type field struct {
	code  byte
	count int // byte length for s, p and x; 1 otherwise
	order byteOrder
}

// Format is a parsed format string.
type Format struct {
	fields    []field
	size      int
	numValues int
}

var fieldSizes = map[byte]int{
	'c': 1, 'b': 1, 'B': 1, '?': 1,
	'h': 2, 'H': 2,
	'i': 4, 'I': 4, 'l': 4, 'L': 4, 'f': 4,
	'q': 8, 'Q': 8, 'd': 8,
}

// maxValues bounds the number of values in one format; every value is kept
// as a separate field, so a large repeat count must not expand unchecked.
const maxValues = 1 << 20

// Parse parses a format string.
func Parse(format string) (*Format, error) {
	f := &Format{}
	var order byteOrder = binary.LittleEndian
	count := -1
	for i := 0; i < len(format); i++ {
		ch := format[i]
		switch {
		case ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r':
			if count >= 0 {
				return nil, fmt.Errorf("struct format %q: whitespace between count and field at position %d", format, i)
			}
			continue
		case ch >= '0' && ch <= '9':
			if count < 0 {
				count = 0
			}
			count = count*10 + int(ch-'0')
			if count > jsutils.MaxAllocation {
				return nil, fmt.Errorf("struct format %q: count at position %d is too large", format, i)
			}
			continue
		case ch == '<' || ch == '@' || ch == '=':
			if count >= 0 {
				return nil, fmt.Errorf("struct format %q: count given before byte order marker at position %d", format, i)
			}
			order = binary.LittleEndian
			continue
		case ch == '>' || ch == '!':
			if count >= 0 {
				return nil, fmt.Errorf("struct format %q: count given before byte order marker at position %d", format, i)
			}
			order = binary.BigEndian
			continue
		}

		n := count
		if n < 0 {
			n = 1
		}
		count = -1
		switch ch {
		case 'x':
			f.fields = append(f.fields, field{code: ch, count: n, order: order})
			f.size += n
		case 's', 'p':
			if ch == 'p' && n > 256 {
				return nil, fmt.Errorf("struct format %q: pascal string length %d exceeds 256", format, n)
			}
			f.fields = append(f.fields, field{code: ch, count: n, order: order})
			f.size += n
			f.numValues++
		default:
			size, ok := fieldSizes[ch]
			if !ok {
				return nil, fmt.Errorf("struct format %q: unknown format character %q at position %d", format, ch, i)
			}
			// check before expanding: each value becomes one field entry
			if f.size+n*size > jsutils.MaxAllocation {
				return nil, fmt.Errorf("struct format %q: total size exceeds %d bytes", format, jsutils.MaxAllocation)
			}
			if f.numValues+n > maxValues {
				return nil, fmt.Errorf("struct format %q: more than %d values", format, maxValues)
			}
			for j := 0; j < n; j++ {
				f.fields = append(f.fields, field{code: ch, count: 1, order: order})
			}
			f.size += n * size
			f.numValues += n
		}
		if f.size > jsutils.MaxAllocation {
			return nil, fmt.Errorf("struct format %q: total size exceeds %d bytes", format, jsutils.MaxAllocation)
		}
	}
	if count >= 0 {
		return nil, fmt.Errorf("struct format %q: repeat count given without format character", format)
	}
	return f, nil
}

// Size returns the number of bytes the format packs to.
func (f *Format) Size() int { return f.size }

// NumValues returns the number of values the format packs and unpacks.
func (f *Format) NumValues() int { return f.numValues }

// Pack packs values according to the format.
//
// Integer fields accept int64, int, uint64, integral float64, *big.Int and
// bool values and reject values outside the field's range. s, p and c accept
// anything jsutils.ExportedToBytes accepts.
func (f *Format) Pack(values []any) ([]byte, error) {
	if len(values) != f.numValues {
		return nil, fmt.Errorf("struct format expects %d values, got %d", f.numValues, len(values))
	}
	out := make([]byte, 0, f.size)
	idx := 0
	for _, fd := range f.fields {
		if fd.code == 'x' {
			out = append(out, make([]byte, fd.count)...)
			continue
		}
		value := unwrap(values[idx])
		idx++
		var err error
		out, err = packField(out, fd, value)
		if err != nil {
			return nil, fmt.Errorf("value %d (%q): %w", idx-1, fd.code, err)
		}
	}
	return out, nil
}

func packField(out []byte, fd field, value any) ([]byte, error) {
	switch fd.code {
	case 'c':
		if b, err := jsutils.ExportedToBytes(value); err == nil && !isNumber(value) {
			if len(b) != 1 {
				return nil, fmt.Errorf("expected exactly 1 byte, got %d", len(b))
			}
			return append(out, b[0]), nil
		}
		n, err := intInRange(value, 0, 255)
		if err != nil {
			return nil, err
		}
		return append(out, byte(n)), nil
	case 'b':
		n, err := intInRange(value, math.MinInt8, math.MaxInt8)
		return append(out, byte(n)), err
	case 'B':
		n, err := intInRange(value, 0, math.MaxUint8)
		return append(out, byte(n)), err
	case '?':
		b, err := toBool(value)
		if err != nil {
			return nil, err
		}
		if b {
			return append(out, 1), nil
		}
		return append(out, 0), nil
	case 'h':
		n, err := intInRange(value, math.MinInt16, math.MaxInt16)
		return fd.order.AppendUint16(out, uint16(n)), err
	case 'H':
		n, err := intInRange(value, 0, math.MaxUint16)
		return fd.order.AppendUint16(out, uint16(n)), err
	case 'i', 'l':
		n, err := intInRange(value, math.MinInt32, math.MaxInt32)
		return fd.order.AppendUint32(out, uint32(n)), err
	case 'I', 'L':
		n, err := intInRange(value, 0, math.MaxUint32)
		return fd.order.AppendUint32(out, uint32(n)), err
	case 'q':
		n, err := toBigInt(value)
		if err != nil {
			return nil, err
		}
		if !n.IsInt64() {
			return nil, fmt.Errorf("value %s is out of range for int64", n)
		}
		return fd.order.AppendUint64(out, uint64(n.Int64())), nil
	case 'Q':
		n, err := toBigInt(value)
		if err != nil {
			return nil, err
		}
		if n.Sign() < 0 || !n.IsUint64() {
			return nil, fmt.Errorf("value %s is out of range for uint64", n)
		}
		return fd.order.AppendUint64(out, n.Uint64()), nil
	case 'f':
		x, err := toFloat(value)
		if err != nil {
			return nil, err
		}
		if !math.IsInf(x, 0) && !math.IsNaN(x) && math.Abs(x) > math.MaxFloat32 {
			return nil, fmt.Errorf("value %v is too large for float32", x)
		}
		return fd.order.AppendUint32(out, math.Float32bits(float32(x))), nil
	case 'd':
		x, err := toFloat(value)
		if err != nil {
			return nil, err
		}
		return fd.order.AppendUint64(out, math.Float64bits(x)), nil
	case 's':
		b, err := jsutils.ExportedToBytes(value)
		if err != nil {
			return nil, err
		}
		field := make([]byte, fd.count)
		copy(field, b)
		return append(out, field...), nil
	case 'p':
		if fd.count == 0 {
			return out, nil
		}
		b, err := jsutils.ExportedToBytes(value)
		if err != nil {
			return nil, err
		}
		n := min(len(b), fd.count-1, 255)
		field := make([]byte, fd.count)
		field[0] = byte(n)
		copy(field[1:], b[:n])
		return append(out, field...), nil
	}
	return nil, fmt.Errorf("unsupported format character %q", fd.code)
}

// Unpack unpacks data according to the format. Data longer than the format
// size is allowed; the extra bytes are ignored.
//
// Signed integers unpack as int64, unsigned integers as int64 except Q which
// unpacks as uint64, floats as float64, ? as bool and c, s and p as []byte.
func (f *Format) Unpack(data []byte) ([]any, error) {
	return f.UnpackFrom(data, 0)
}

// UnpackFrom unpacks data starting at offset.
func (f *Format) UnpackFrom(data []byte, offset int) ([]any, error) {
	if offset < 0 || offset > len(data) {
		return nil, fmt.Errorf("offset %d is outside data of length %d", offset, len(data))
	}
	if len(data)-offset < f.size {
		return nil, fmt.Errorf("struct format needs %d bytes, only %d available at offset %d", f.size, len(data)-offset, offset)
	}
	buf := data[offset:]
	values := make([]any, 0, f.numValues)
	for _, fd := range f.fields {
		switch fd.code {
		case 'x':
			buf = buf[fd.count:]
			continue
		case 's':
			values = append(values, append([]byte(nil), buf[:fd.count]...))
			buf = buf[fd.count:]
			continue
		case 'p':
			if fd.count == 0 {
				values = append(values, []byte{})
				continue
			}
			n := min(int(buf[0]), fd.count-1)
			values = append(values, append([]byte(nil), buf[1:1+n]...))
			buf = buf[fd.count:]
			continue
		}
		size := fieldSizes[fd.code]
		chunk := buf[:size]
		buf = buf[size:]
		switch fd.code {
		case 'c':
			values = append(values, []byte{chunk[0]})
		case 'b':
			values = append(values, int64(int8(chunk[0])))
		case 'B':
			values = append(values, int64(chunk[0]))
		case '?':
			values = append(values, chunk[0] != 0)
		case 'h':
			values = append(values, int64(int16(fd.order.Uint16(chunk))))
		case 'H':
			values = append(values, int64(fd.order.Uint16(chunk)))
		case 'i', 'l':
			values = append(values, int64(int32(fd.order.Uint32(chunk))))
		case 'I', 'L':
			values = append(values, int64(fd.order.Uint32(chunk)))
		case 'q':
			values = append(values, int64(fd.order.Uint64(chunk)))
		case 'Q':
			values = append(values, fd.order.Uint64(chunk))
		case 'f':
			values = append(values, float64(math.Float32frombits(fd.order.Uint32(chunk))))
		case 'd':
			values = append(values, math.Float64frombits(fd.order.Uint64(chunk)))
		}
	}
	return values, nil
}

// Pack parses format and packs values.
func Pack(format string, values ...any) ([]byte, error) {
	f, err := Parse(format)
	if err != nil {
		return nil, err
	}
	return f.Pack(values)
}

// PackArgs packs a single value or an array of values, as passed from
// javascript (structs.Pack('H', 1) or structs.Pack('HH', [1, 2])).
func PackArgs(format string, values any) ([]byte, error) {
	switch v := values.(type) {
	case []any:
		return Pack(format, v...)
	case nil:
		return Pack(format)
	case []byte:
		// a Uint8Array is one byte string value
		return Pack(format, v)
	default:
		// other slices and arrays (Int32Array exports as []int32) are lists
		// of values, as they were before the codec was rewritten
		if rv := reflect.ValueOf(values); rv.Kind() == reflect.Slice || rv.Kind() == reflect.Array {
			args := make([]any, rv.Len())
			for i := range args {
				args[i] = rv.Index(i).Interface()
			}
			return Pack(format, args...)
		}
		return Pack(format, v)
	}
}

// Unpack parses format and unpacks data.
func Unpack(format string, data []byte) ([]any, error) {
	f, err := Parse(format)
	if err != nil {
		return nil, err
	}
	return f.Unpack(data)
}

// CalcSize returns the number of bytes format packs to.
func CalcSize(format string) (int, error) {
	f, err := Parse(format)
	if err != nil {
		return 0, err
	}
	return f.Size(), nil
}

// unwrap exports javascript primitives held inside go containers. Objects
// are kept so byte conversion can read typed arrays and views.
func unwrap(value any) any {
	if v, ok := value.(goja.Value); ok {
		if _, isObject := v.(*goja.Object); !isObject {
			return v.Export()
		}
	}
	return value
}

func isNumber(value any) bool {
	switch value.(type) {
	case int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, float32, float64, *big.Int:
		return true
	}
	return false
}

func toBigInt(value any) (*big.Int, error) {
	switch v := value.(type) {
	case *big.Int:
		if v == nil {
			return nil, fmt.Errorf("expected an integer, got nil")
		}
		return new(big.Int).Set(v), nil
	case int64:
		return big.NewInt(v), nil
	case int:
		return big.NewInt(int64(v)), nil
	case int32:
		return big.NewInt(int64(v)), nil
	case int16:
		return big.NewInt(int64(v)), nil
	case int8:
		return big.NewInt(int64(v)), nil
	case uint64:
		return new(big.Int).SetUint64(v), nil
	case uint:
		return new(big.Int).SetUint64(uint64(v)), nil
	case uint32:
		return new(big.Int).SetUint64(uint64(v)), nil
	case uint16:
		return new(big.Int).SetUint64(uint64(v)), nil
	case uint8:
		return new(big.Int).SetUint64(uint64(v)), nil
	case bool:
		if v {
			return big.NewInt(1), nil
		}
		return big.NewInt(0), nil
	case float64:
		if v != math.Trunc(v) || math.IsInf(v, 0) || math.IsNaN(v) {
			return nil, fmt.Errorf("value %v is not an integer", v)
		}
		if math.Abs(v) > 1<<53 {
			return nil, fmt.Errorf("value %v is not exactly representable as a number; pass a BigInt instead (e.g. %.0fn)", v, v)
		}
		return big.NewInt(int64(v)), nil
	default:
		return nil, fmt.Errorf("expected an integer, got %T", value)
	}
}

func intInRange(value any, lo, hi int64) (int64, error) {
	n, err := toBigInt(value)
	if err != nil {
		return 0, err
	}
	if !n.IsInt64() || n.Int64() < lo || n.Int64() > hi {
		return 0, fmt.Errorf("value %s is out of range [%d, %d]", n, lo, hi)
	}
	return n.Int64(), nil
}

func toFloat(value any) (float64, error) {
	switch v := value.(type) {
	case float64:
		return v, nil
	case float32:
		return float64(v), nil
	case int64:
		return float64(v), nil
	case int:
		return float64(v), nil
	case int32:
		return float64(v), nil
	case int16:
		return float64(v), nil
	case int8:
		return float64(v), nil
	case uint32:
		return float64(v), nil
	case uint16:
		return float64(v), nil
	case uint8:
		return float64(v), nil
	case *big.Int:
		f, _ := new(big.Float).SetInt(v).Float64()
		return f, nil
	default:
		return 0, fmt.Errorf("expected a number, got %T", value)
	}
}

func toBool(value any) (bool, error) {
	switch v := value.(type) {
	case bool:
		return v, nil
	case int64:
		return v != 0, nil
	case int:
		return v != 0, nil
	case float64:
		return v != 0 && !math.IsNaN(v), nil
	case *big.Int:
		return v.Sign() != 0, nil
	default:
		return false, fmt.Errorf("expected a boolean, got %T", value)
	}
}

// Integer converts a value exported from javascript (number, BigInt or bool)
// into an integer, rejecting fractional and imprecise numbers.
func Integer(value any) (*big.Int, error) {
	return toBigInt(value)
}
