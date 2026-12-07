package structfmt

import (
	"fmt"
	"math"
	"math/big"
	"strings"
)

// Wide describes an unsigned integer width that struct formats lack
// ("u24le", "u24be", "u48le", "u48be").
type Wide struct {
	Size      int
	BigEndian bool
}

var wideFields = map[string]Wide{
	"u24le": {3, false},
	"u24be": {3, true},
	"u48le": {6, false},
	"u48be": {6, true},
}

// WideField reports whether format names a wide unsigned integer.
func WideField(format string) (Wide, bool) {
	w, ok := wideFields[strings.ToLower(strings.TrimSpace(format))]
	return w, ok
}

// PackWide encodes an unsigned integer in size bytes.
func PackWide(value any, size int, bigEndian bool) ([]byte, error) {
	n, err := Integer(value)
	if err != nil {
		return nil, err
	}
	limit := new(big.Int).Lsh(big.NewInt(1), uint(8*size))
	if n.Sign() < 0 || n.Cmp(limit) >= 0 {
		return nil, fmt.Errorf("value %s is out of range [0, %s]", n, new(big.Int).Sub(limit, big.NewInt(1)))
	}
	v := n.Uint64()
	out := make([]byte, size)
	for i := 0; i < size; i++ {
		shift := uint(8 * i)
		if bigEndian {
			out[size-1-i] = byte(v >> shift)
		} else {
			out[i] = byte(v >> shift)
		}
	}
	return out, nil
}

// UnpackWide decodes an unsigned integer of up to 8 bytes.
func UnpackWide(data []byte, bigEndian bool) uint64 {
	var v uint64
	for i := range data {
		b := data[i]
		if !bigEndian {
			b = data[len(data)-1-i]
		}
		v = v<<8 | uint64(b)
	}
	return v
}

// IntField is a single integer field: a struct format with one integer
// field (e.g. ">H") or a wide name (e.g. "u24be"). It is used for length
// prefixes and length patches.
type IntField struct {
	Size   int
	pack   func(value any) ([]byte, error)
	unpack func(data []byte) (any, error)
}

// Pack encodes value in the field.
func (f *IntField) Pack(value any) ([]byte, error) { return f.pack(value) }

// Unpack decodes the field from exactly Size bytes.
func (f *IntField) Unpack(data []byte) (any, error) {
	if len(data) != f.Size {
		return nil, fmt.Errorf("expected %d bytes, got %d", f.Size, len(data))
	}
	return f.unpack(data)
}

// ParseIntField parses a single integer field format.
func ParseIntField(format string) (*IntField, error) {
	if w, ok := WideField(format); ok {
		return &IntField{
			Size:   w.Size,
			pack:   func(value any) ([]byte, error) { return PackWide(value, w.Size, w.BigEndian) },
			unpack: func(data []byte) (any, error) { return UnpackWide(data, w.BigEndian), nil },
		}, nil
	}
	f, err := Parse(format)
	if err != nil {
		return nil, err
	}
	if f.NumValues() != 1 {
		return nil, fmt.Errorf("format %q must contain exactly one field", format)
	}
	probe, err := f.Unpack(make([]byte, f.Size()))
	if err != nil {
		return nil, err
	}
	switch probe[0].(type) {
	case int64, uint64:
	default:
		return nil, fmt.Errorf("format %q must be an integer field", format)
	}
	return &IntField{
		Size: f.Size(),
		pack: func(value any) ([]byte, error) { return f.Pack([]any{value}) },
		unpack: func(data []byte) (any, error) {
			values, err := f.Unpack(data)
			if err != nil {
				return nil, err
			}
			return values[0], nil
		},
	}, nil
}

// Length converts an unpacked integer field to a non-negative length.
func Length(value any) (int, error) {
	var n int64
	switch v := value.(type) {
	case int64:
		n = v
	case uint64:
		if v > uint64(1<<62) {
			return 0, fmt.Errorf("length %d is too large", v)
		}
		n = int64(v)
	default:
		return 0, fmt.Errorf("length format must be an integer field, got %T", value)
	}
	if n < 0 {
		return 0, fmt.Errorf("length cannot be negative (got %d)", n)
	}
	// int is 32 bits on some builds, where the conversion would wrap
	if n > int64(math.MaxInt) {
		return 0, fmt.Errorf("length %d is too large", n)
	}
	return int(n), nil
}
