package utils

import (
	"context"
	"fmt"
	"math"
	"math/big"
	"reflect"
	"sync"

	"github.com/projectdiscovery/goja"
)

// BytesLike is a javascript value that can be converted to bytes with ToBytes.
//
// Accepted values are Uint8Array (and other typed arrays whose values fit in a
// byte), ArrayBuffer, DataView, arrays of integers in the range 0-255,
// nuclei/bytes Buffer objects and strings (encoded as UTF-8).
type BytesLike = goja.Value

// Uint8Array is a javascript Uint8Array value returned to scripts.
type Uint8Array = goja.Value

// MaxAllocation bounds the size of any single byte allocation requested
// by a script (buffer fills, struct counts, receive sizes). It keeps a
// malformed length field or a typo from exhausting memory.
const MaxAllocation = 64 << 20

// RuntimeContextKey is the context key under which the executing goja
// runtime is made available to Go functions called from javascript.
const RuntimeContextKey = "runtime"

var (
	extractorsMu sync.RWMutex
	extractors   []func(any) ([]byte, bool)
)

// RegisterBytesExtractor registers a function that returns the raw bytes of
// a Go value exposed to javascript (for example a nuclei/bytes Buffer), so
// that ToBytes accepts it wherever bytes are expected.
func RegisterBytesExtractor(fn func(any) ([]byte, bool)) {
	extractorsMu.Lock()
	defer extractorsMu.Unlock()
	extractors = append(extractors, fn)
}

// ToBytes converts a javascript value into a copy of its bytes.
func ToBytes(value goja.Value) ([]byte, error) {
	if value == nil || goja.IsUndefined(value) || goja.IsNull(value) {
		return nil, fmt.Errorf("expected bytes (Uint8Array, ArrayBuffer, number[], Buffer or string), got %v", value)
	}
	exported := value.Export()
	// DataView exports as a plain object, so read the bytes it views directly.
	// Typed arrays export as slices and are range checked by ExportedToBytes.
	if _, isObject := exported.(map[string]any); isObject {
		if obj, ok := value.(*goja.Object); ok {
			if view, ok := arrayBufferView(obj); ok {
				return view, nil
			}
		}
	}
	return ExportedToBytes(exported)
}

// arrayBufferView returns a copy of the bytes viewed by obj when it has the
// shape of an ArrayBuffer view (buffer, byteOffset and byteLength).
func arrayBufferView(obj *goja.Object) ([]byte, bool) {
	bufValue, offsetValue, lengthValue := obj.Get("buffer"), obj.Get("byteOffset"), obj.Get("byteLength")
	if bufValue == nil || offsetValue == nil || lengthValue == nil {
		return nil, false
	}
	buf, ok := bufValue.Export().(goja.ArrayBuffer)
	if !ok {
		return nil, false
	}
	data := buf.Bytes()
	start, length := offsetValue.ToInteger(), lengthValue.ToInteger()
	// compare without start+length, which overflows for huge values
	if start < 0 || length < 0 || start > int64(len(data)) || length > int64(len(data))-start {
		return nil, false
	}
	return append([]byte(nil), data[start:start+length]...), true
}

// ExportedToBytes converts an exported javascript value (the result of
// goja.Value.Export) into a copy of its bytes. See BytesLike for the accepted
// values.
func ExportedToBytes(value any) ([]byte, error) {
	switch v := value.(type) {
	case nil:
		return nil, fmt.Errorf("expected bytes (Uint8Array, ArrayBuffer, number[], Buffer or string), got null")
	case goja.Value:
		// javascript values held inside go containers (e.g. arrays returned
		// by go functions and passed back in) are not exported by goja
		return ToBytes(v)
	case []byte:
		return append([]byte(nil), v...), nil
	case string:
		return []byte(v), nil
	case goja.ArrayBuffer:
		return append([]byte(nil), v.Bytes()...), nil
	case []int8:
		out := make([]byte, len(v))
		for i, b := range v {
			out[i] = byte(b)
		}
		return out, nil
	case []any:
		out := make([]byte, len(v))
		for i, item := range v {
			b, err := toByte(item)
			if err != nil {
				return nil, fmt.Errorf("index %d: %w", i, err)
			}
			out[i] = b
		}
		return out, nil
	}

	extractorsMu.RLock()
	for _, extract := range extractors {
		if b, ok := extract(value); ok {
			extractorsMu.RUnlock()
			return append([]byte(nil), b...), nil
		}
	}
	extractorsMu.RUnlock()

	// other typed arrays and go slices of integers
	rv := reflect.ValueOf(value)
	if rv.Kind() == reflect.Slice || rv.Kind() == reflect.Array {
		out := make([]byte, rv.Len())
		for i := 0; i < rv.Len(); i++ {
			b, err := toByte(rv.Index(i).Interface())
			if err != nil {
				return nil, fmt.Errorf("index %d: %w", i, err)
			}
			out[i] = b
		}
		return out, nil
	}
	return nil, fmt.Errorf("expected bytes (Uint8Array, ArrayBuffer, number[], Buffer or string), got %T", value)
}

// FlattenToBytes concatenates a list of values into bytes: numbers are
// single bytes (0-255), strings are UTF-8, nested arrays are flattened with
// the same rules and anything else must be bytes-like. A value that is not
// an array is converted with ExportedToBytes.
func FlattenToBytes(value any) ([]byte, error) {
	return flattenToBytes(value, make(map[sliceKey]bool))
}

type sliceKey struct {
	ptr uintptr
	len int
}

func flattenToBytes(value any, seen map[sliceKey]bool) ([]byte, error) {
	if v, ok := value.(goja.Value); ok {
		exported := v.Export()
		if arr, isArray := exported.([]any); isArray {
			value = arr
		} else {
			return ToBytes(v)
		}
	}
	items, ok := value.([]any)
	if !ok {
		return ExportedToBytes(value)
	}
	key := sliceKey{ptr: reflect.ValueOf(items).Pointer(), len: len(items)}
	if seen[key] {
		return nil, fmt.Errorf("cyclic array")
	}
	seen[key] = true
	defer delete(seen, key)

	out := []byte{}
	for i, item := range items {
		if v, ok := item.(goja.Value); ok {
			exported := v.Export()
			if _, isObject := v.(*goja.Object); !isObject {
				item = exported
			} else if arr, isArray := exported.([]any); isArray {
				// javascript arrays are flattened with the same rules
				item = arr
			}
		}
		var b []byte
		var err error
		switch v := item.(type) {
		case string:
			b = []byte(v)
		case int64, int, float64, *big.Int:
			var n byte
			n, err = toByte(v)
			b = []byte{n}
		case []any:
			b, err = flattenToBytes(v, seen)
		default:
			b, err = ExportedToBytes(item)
		}
		if err != nil {
			return nil, fmt.Errorf("index %d: %w", i, err)
		}
		if err := CheckAllocation(int64(len(out)+len(b)), "data size"); err != nil {
			return nil, err
		}
		out = append(out, b...)
	}
	return out, nil
}

// toByte converts a single array element to a byte, rejecting values that do
// not fit instead of silently truncating them.
func toByte(value any) (byte, error) {
	n, err := toInt64(value)
	if err != nil {
		return 0, err
	}
	if n < 0 || n > 255 {
		return 0, fmt.Errorf("value %d is out of byte range 0-255", n)
	}
	return byte(n), nil
}

func toInt64(value any) (int64, error) {
	switch v := value.(type) {
	case goja.Value:
		return toInt64(v.Export())
	case int64:
		return v, nil
	case int:
		return int64(v), nil
	case int32:
		return int64(v), nil
	case int16:
		return int64(v), nil
	case int8:
		return int64(v), nil
	case uint8:
		return int64(v), nil
	case uint16:
		return int64(v), nil
	case uint32:
		return int64(v), nil
	case uint:
		return toInt64(uint64(v))
	case uint64:
		if v > math.MaxInt64 {
			return 0, fmt.Errorf("value %d is too large", v)
		}
		return int64(v), nil
	case float64:
		if v != math.Trunc(v) || math.IsInf(v, 0) || math.IsNaN(v) {
			return 0, fmt.Errorf("value %v is not an integer", v)
		}
		if v < math.MinInt64 || v >= math.MaxInt64 {
			return 0, fmt.Errorf("value %v is too large", v)
		}
		return int64(v), nil
	case float32:
		return toInt64(float64(v))
	case *big.Int:
		if !v.IsInt64() {
			return 0, fmt.Errorf("value %s is too large", v.String())
		}
		return v.Int64(), nil
	default:
		return 0, fmt.Errorf("expected a number, got %T", value)
	}
}

// RuntimeFromContext returns the goja runtime executing the current script.
func RuntimeFromContext(ctx context.Context) (*goja.Runtime, error) {
	if ctx != nil {
		if rt, ok := ctx.Value(RuntimeContextKey).(*goja.Runtime); ok && rt != nil {
			return rt, nil
		}
	}
	return nil, fmt.Errorf("javascript runtime is not available in this context")
}

// NewUint8Array returns a Uint8Array holding a copy of data.
func NewUint8Array(runtime *goja.Runtime, data []byte) (Uint8Array, error) {
	ctor, ok := goja.AssertConstructor(runtime.Get("Uint8Array"))
	if !ok {
		return nil, fmt.Errorf("the Uint8Array constructor is not available in this runtime")
	}
	buf := runtime.NewArrayBuffer(append(make([]byte, 0, len(data)), data...))
	obj, err := ctor(nil, runtime.ToValue(buf))
	if err != nil {
		return nil, err
	}
	return obj, nil
}

// BytesToValue returns data as a Uint8Array for the runtime in ctx.
func BytesToValue(ctx context.Context, data []byte) (Uint8Array, error) {
	runtime, err := RuntimeFromContext(ctx)
	if err != nil {
		return nil, err
	}
	return NewUint8Array(runtime, data)
}

// CheckAllocation validates a script-requested size.
func CheckAllocation(n int64, what string) error {
	if n < 0 {
		return fmt.Errorf("%s cannot be negative (got %d)", what, n)
	}
	if n > MaxAllocation {
		return fmt.Errorf("%s of %d bytes exceeds the %d byte limit", what, n, MaxAllocation)
	}
	return nil
}

// maxSafeInteger is the largest integer a javascript number holds exactly.
const maxSafeInteger = 1<<53 - 1

// ToJSValues converts unpacked binary values into javascript values:
// integers beyond 2^53 become BigInt (so they are never rounded) and byte
// slices become Uint8Array. float64 and bool values are kept.
func ToJSValues(ctx context.Context, values []any) ([]any, error) {
	out := make([]any, len(values))
	for i, value := range values {
		switch v := value.(type) {
		case int64:
			if v > maxSafeInteger || v < -maxSafeInteger {
				out[i] = big.NewInt(v)
			} else {
				out[i] = v
			}
		case uint64:
			if v > maxSafeInteger {
				out[i] = new(big.Int).SetUint64(v)
			} else {
				out[i] = int64(v)
			}
		case []byte:
			arr, err := BytesToValue(ctx, v)
			if err != nil {
				return nil, err
			}
			out[i] = arr
		case float64, bool:
			out[i] = v
		default:
			return nil, fmt.Errorf("unexpected value of type %T", value)
		}
	}
	return out, nil
}
