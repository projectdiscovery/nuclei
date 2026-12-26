// Package byteconv converts the value a JavaScript template hands to a Go
// method that takes bytes.
//
// goja converts a JavaScript array to a []byte parameter itself, before the
// method runs, and that conversion wraps every element into a byte without an
// error: [256] arrives as 0x00, [-1] as 0xFF and [1.5] as 0x01. A template that
// builds a chunk by arithmetic then operates on different bytes than it wrote,
// and nothing reports it. A method that takes the value as a goja.Value keeps
// the elements as written and converts them here, where an element that cannot
// be a byte is reported.
package byteconv

import (
	"fmt"
	"math"
	"reflect"
	"unsafe"

	"github.com/projectdiscovery/goja"
)

// ToBytes converts a JavaScript value into a copy of its bytes.
//
// A byte array, a string, a Uint8Array, an ArrayBuffer, a DataView and a typed
// array are accepted. Every element of an array has to be a whole number
// between 0 and 255. The result never aliases the input, so a caller cannot
// change the bytes through it.
//
// A goja.Value is read before it is exported, so a DataView and a typed array
// keep the bytes they view and a Go slice returned by a library is converted
// element by element instead of from its memory layout.
func ToBytes(value any) ([]byte, error) {
	if data, ok := value.(goja.Value); ok {
		return valueBytes(data)
	}
	return bytesOf(value)
}

func valueBytes(value goja.Value) ([]byte, error) {
	if value == nil || goja.IsUndefined(value) || goja.IsNull(value) {
		return nil, nil
	}
	if object, ok := value.(*goja.Object); ok {
		if viewed, ok := viewBytes(object); ok {
			return viewed, nil
		}
	}
	exported := value.Export()
	// A Go slice returned by a library reaches Go as a plain slice, not as a
	// typed array. goja used to convert its elements to bytes one by one, so it
	// has to be converted that way here too instead of copying its memory.
	if data, ok, err := goSliceBytes(exported); ok || err != nil {
		return data, err
	}
	return bytesOf(exported)
}

// viewBytes returns a copy of the bytes a DataView or typed array views, and
// reports whether object is one.
func viewBytes(object *goja.Object) ([]byte, bool) {
	tag := object.GetSymbol(goja.SymToStringTag)
	if tag == nil || goja.IsUndefined(tag) || goja.IsNull(tag) {
		return nil, false
	}
	switch tag.String() {
	case "DataView", "Int8Array", "Uint8Array", "Uint8ClampedArray",
		"Int16Array", "Uint16Array", "Int32Array", "Uint32Array",
		"Float16Array", "Float32Array", "Float64Array",
		"BigInt64Array", "BigUint64Array":
	default:
		return nil, false
	}
	buffer, ok := object.Get("buffer").Export().(goja.ArrayBuffer)
	if !ok {
		return nil, false
	}
	offset, length := object.Get("byteOffset").ToInteger(), object.Get("byteLength").ToInteger()
	source := buffer.Bytes()
	if offset < 0 || length < 0 || offset > int64(len(source)) || length > int64(len(source))-offset {
		return nil, false
	}
	out := make([]byte, int(length))
	copy(out, source[int(offset):int(offset)+int(length)])
	return out, true
}

// goSliceBytes converts the elements of a numeric Go slice into bytes,
// rejecting an element outside 0-255.
func goSliceBytes(value any) ([]byte, bool, error) {
	slice := reflect.ValueOf(value)
	if !slice.IsValid() || slice.Kind() != reflect.Slice {
		return nil, false, nil
	}
	out := make([]byte, slice.Len())
	switch slice.Type().Elem().Kind() {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		for i := range out {
			v := slice.Index(i).Int()
			if v < 0 || v > math.MaxUint8 {
				return nil, true, fmt.Errorf("byte %d is %d, outside 0-255", i, v)
			}
			out[i] = byte(v)
		}
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		for i := range out {
			v := slice.Index(i).Uint()
			if v > math.MaxUint8 {
				return nil, true, fmt.Errorf("byte %d is %d, outside 0-255", i, v)
			}
			out[i] = byte(v)
		}
	case reflect.Float32, reflect.Float64:
		for i := range out {
			b, err := floatInRange(slice.Index(i).Float(), i)
			if err != nil {
				return nil, true, err
			}
			out[i] = b
		}
	default:
		return nil, false, nil
	}
	return out, true, nil
}

func bytesOf(value any) ([]byte, error) {
	switch data := value.(type) {
	case nil:
		return nil, nil
	case goja.Value:
		return valueBytes(data)
	case string:
		return []byte(data), nil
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
		for i, element := range data {
			b, err := byteAt(element, i)
			if err != nil {
				return nil, err
			}
			out[i] = b
		}
		return out, nil
	default:
		if data, ok, err := intSliceBytes(value); ok || err != nil {
			return data, err
		}
		// A typed array other than Uint8Array reaches Go as a slice of its
		// element type, and goja's own conversion to []byte read the bytes the
		// slice occupies: an Int16Array([256]) arrives as 00 01, and a
		// Float32Array([1.5]) as 00 00 c0 3f. Keep that, so a template that
		// packs a struct in a typed array still writes the same bytes.
		if data, ok := typedArrayBytes(value); ok {
			return data, nil
		}
		return nil, fmt.Errorf("expected an array of bytes or a string, got %T", value)
	}
}

// intSliceBytes converts a Go slice of int or uint into its byte values.
func intSliceBytes(value any) ([]byte, bool, error) {
	slice := reflect.ValueOf(value)
	if !slice.IsValid() || slice.Kind() != reflect.Slice {
		return nil, false, nil
	}
	out := make([]byte, slice.Len())
	switch slice.Type().Elem().Kind() {
	case reflect.Int:
		for i := range out {
			v := slice.Index(i).Int()
			if v < 0 || v > math.MaxUint8 {
				return nil, true, fmt.Errorf("byte %d is %d, outside 0-255", i, v)
			}
			out[i] = byte(v)
		}
	case reflect.Uint:
		for i := range out {
			v := slice.Index(i).Uint()
			if v > math.MaxUint8 {
				return nil, true, fmt.Errorf("byte %d is %d, outside 0-255", i, v)
			}
			out[i] = byte(v)
		}
	default:
		return nil, false, nil
	}
	return out, true, nil
}

// typedArrayBytes returns a copy of the bytes a typed array occupies, and
// reports whether value is one. A plain JS array is not: its elements are
// checked one by one instead.
func typedArrayBytes(value any) ([]byte, bool) {
	slice := reflect.ValueOf(value)
	if !slice.IsValid() || slice.Kind() != reflect.Slice {
		return nil, false
	}
	switch slice.Type().Elem().Kind() {
	case reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64,
		reflect.Float32, reflect.Float64:
	default:
		return nil, false
	}
	length := slice.Len() * int(slice.Type().Elem().Size())
	if length == 0 {
		return []byte{}, true
	}
	source := unsafe.Slice((*byte)(unsafe.Pointer(slice.Index(0).UnsafeAddr())), length)
	out := make([]byte, length)
	copy(out, source)
	return out, true
}

// byteAt converts one element of an array to a byte.
func byteAt(element any, index int) (byte, error) {
	switch value := element.(type) {
	case int:
		return byteInRange(int64(value), index)
	case int8:
		return byteInRange(int64(value), index)
	case int16:
		return byteInRange(int64(value), index)
	case int32:
		return byteInRange(int64(value), index)
	case int64:
		return byteInRange(value, index)
	case uint:
		return unsignedInRange(uint64(value), index)
	case uint8:
		return value, nil
	case uint16:
		return unsignedInRange(uint64(value), index)
	case uint32:
		return unsignedInRange(uint64(value), index)
	case uint64:
		return unsignedInRange(value, index)
	case float32:
		return floatInRange(float64(value), index)
	case float64:
		return floatInRange(value, index)
	default:
		return 0, fmt.Errorf("byte %d is %T, not a number", index, element)
	}
}

func byteInRange(value int64, index int) (byte, error) {
	if value < 0 || value > math.MaxUint8 {
		return 0, fmt.Errorf("byte %d is %d, outside 0-255", index, value)
	}
	return byte(value), nil
}

func unsignedInRange(value uint64, index int) (byte, error) {
	if value > math.MaxUint8 {
		return 0, fmt.Errorf("byte %d is %d, outside 0-255", index, value)
	}
	return byte(value), nil
}

func floatInRange(value float64, index int) (byte, error) {
	if value != math.Trunc(value) {
		return 0, fmt.Errorf("byte %d is %v, not an integer", index, value)
	}
	if value < 0 || value > math.MaxUint8 {
		return 0, fmt.Errorf("byte %d is %v, outside 0-255", index, value)
	}
	return byte(value), nil
}
