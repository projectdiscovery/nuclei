package bytes

import (
	"fmt"
	"math/big"
	"strings"

	"github.com/projectdiscovery/nuclei/v3/pkg/js/utils/structfmt"
)

// wideFields are unsigned integer widths that struct formats lack. They can
// be used wherever a single integer field format is accepted (Reserve,
// PatchLength, PatchPack, WritePrefixed, ReadPrefixedBytes).
var wideFields = map[string]struct {
	size      int
	bigEndian bool
}{
	"u24le": {3, false},
	"u24be": {3, true},
	"u48le": {6, false},
	"u48be": {6, true},
}

// intField is a single integer field: a struct format with one integer
// field (e.g. '>H') or a wide name (e.g. 'u24be').
type intField struct {
	size   int
	pack   func(value any) ([]byte, error)
	unpack func(data []byte) (any, error)
}

func intFieldFor(format string) (*intField, error) {
	key := strings.ToLower(strings.TrimSpace(format))
	if w, ok := wideFields[key]; ok {
		return &intField{
			size:   w.size,
			pack:   func(value any) ([]byte, error) { return packWide(value, w.size, w.bigEndian) },
			unpack: func(data []byte) (any, error) { return unpackWide(data, w.bigEndian), nil },
		}, nil
	}
	f, err := structfmt.Parse(format)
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
	return &intField{
		size: f.Size(),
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

// packWide encodes an unsigned integer in size bytes.
func packWide(value any, size int, bigEndian bool) ([]byte, error) {
	n, err := structfmt.Integer(value)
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

func unpackWide(data []byte, bigEndian bool) uint64 {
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

// lengthValue converts an unpacked integer to a non-negative length.
func lengthValue(value any) (int, error) {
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
	return int(n), nil
}
