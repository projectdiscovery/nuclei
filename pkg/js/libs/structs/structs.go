package structs

import (
	_ "embed"
	"fmt"
	"reflect"
	"strconv"

	"github.com/projectdiscovery/goja"
	"github.com/projectdiscovery/gostruct"
	"github.com/projectdiscovery/nuclei/v3/pkg/js/utils/byteconv"
)

// StructsUnpack the byte slice (presumably packed by Pack(format, msg)) according to the given format.
// The result is a []interface{} slice even if it contains exactly one item.
// The byte slice must contain not less the amount of data required by the format
// (len(msg) must more or equal CalcSize(format)).
// Ex: structs.Unpack(">I", buff[:nb])
// @example
// ```javascript
// const structs = require('nuclei/structs');
// const result = structs.Unpack('H', [0]);
// ```
func Unpack(format string, msg goja.Value) ([]interface{}, error) {
	data, err := byteconv.ToBytes(msg)
	if err != nil {
		return nil, err
	}
	return unpack(format, data)
}

func unpack(format string, msg []byte) ([]interface{}, error) {
	return gostruct.UnPack(buildFormatSliceFromStringFormat(format), msg)
}

// StructsPack returns a byte slice containing the values of msg slice packed according to the given format.
// The items of msg slice must match the values required by the format exactly.
// Ex: structs.pack("H", 0)
// @example
// ```javascript
// const structs = require('nuclei/structs');
// const packed = structs.Pack('H', [0]);
// ```
func Pack(formatStr string, msg interface{}) ([]byte, error) {
	args := packArguments(msg)
	format := buildFormatSliceFromStringFormat(formatStr)

	// work on a copy so the caller's values are never modified
	values := make([]interface{}, 0, len(args))
	var idxMsg int
	for _, f := range format {
		code, width := formatCode(f)
		switch code {
		case "<", ">", "!":
			continue
		case "b", "B", "h", "H", "i", "I", "l", "L", "q", "Q", "f", "d", "?", "s":
		default:
			return nil, fmt.Errorf("unexpected format token: '%s'", f)
		}
		if code == "s" && width < 0 {
			return nil, fmt.Errorf("format token 's' needs a width, for example '4s'")
		}
		if idxMsg >= len(args) {
			return nil, fmt.Errorf("format %q needs more values than the %d given", formatStr, len(args))
		}
		v, err := normalizePackValue(code, args[idxMsg])
		if err != nil {
			return nil, fmt.Errorf("value %d for '%s': %w", idxMsg, f, err)
		}
		if str, ok := v.(string); ok && width >= 0 && len(str) > width {
			// fixed width strings are truncated, like python's struct.pack
			v = str[:width]
		}
		values = append(values, v)
		idxMsg++
	}
	if idxMsg != len(args) {
		return nil, fmt.Errorf("format %q takes %d values but %d were given", formatStr, idxMsg, len(args))
	}
	return gostruct.Pack(format, values)
}

// packArguments turns the msg argument into the list of values to pack. A
// slice or array (of any element type, except a byte slice which is a single
// string value) is expanded, anything else is a single value.
func packArguments(msg interface{}) []interface{} {
	switch v := msg.(type) {
	case nil:
		return nil
	case []interface{}:
		return v
	case []byte:
		return []interface{}{v}
	}
	rv := reflect.ValueOf(msg)
	if rv.Kind() == reflect.Slice || rv.Kind() == reflect.Array {
		args := make([]interface{}, rv.Len())
		for i := range args {
			args[i] = rv.Index(i).Interface()
		}
		return args
	}
	return []interface{}{msg}
}

// formatCode splits a format token such as "4s" into its code and count. The
// count is -1 when the token has none.
func formatCode(token string) (string, int) {
	i := 0
	for i < len(token) && token[i] >= '0' && token[i] <= '9' {
		i++
	}
	if i == 0 || i == len(token) {
		return token, -1
	}
	n, err := strconv.Atoi(token[:i])
	if err != nil {
		return token, -1
	}
	return token[i:], n
}

// packToInt64 converts the numeric values a javascript runtime hands over
// (int64, float64, ...) into an int64 without narrowing, rejecting
// non-integral floats and values that do not fit an int64.
func packToInt64(v interface{}) (int64, bool) {
	switch n := v.(type) {
	case int:
		return int64(n), true
	case int8:
		return int64(n), true
	case int16:
		return int64(n), true
	case int32:
		return int64(n), true
	case int64:
		return n, true
	case uint:
		if uint64(n) <= 9223372036854775807 {
			return int64(n), true
		}
	case uint8:
		return int64(n), true
	case uint16:
		return int64(n), true
	case uint32:
		return int64(n), true
	case uint64:
		if n <= 9223372036854775807 {
			return int64(n), true
		}
	case float32:
		return floatToInt64(float64(n))
	case float64:
		return floatToInt64(n)
	}
	return 0, false
}

// floatToInt64 converts an integral float to int64, rejecting fractional
// and out-of-range values instead of letting the conversion wrap.
func floatToInt64(f float64) (int64, bool) {
	if f >= -9223372036854775808 && f < 9223372036854775808 && f == float64(int64(f)) {
		return int64(f), true
	}
	return 0, false
}

// packIntBits returns the field width in bits of an integer format code.
func packIntBits(code string) uint {
	switch code {
	case "b", "B":
		return 8
	case "h", "H":
		return 16
	case "i", "I", "l", "L":
		return 32
	default:
		return 64
	}
}

// fitsPackRange reports whether n fits the field width of an integer format
// code, so gostruct never narrows a value silently (e.g. "H" wraps 65536 to
// 0). Both the signed and the unsigned reading of the field are accepted for
// signed and unsigned codes alike, so values returned by Unpack (which reads
// "H" ff ff as -1) and unsigned literals such as 0xff for "b" pack back to the
// same bytes. q and Q span the full int64 range and always fit.
func fitsPackRange(code string, n int64) bool {
	bits := packIntBits(code)
	if bits >= 64 {
		return true
	}
	return n >= -(int64(1)<<(bits-1)) && n <= (int64(1)<<bits)-1
}

// normalizePackValue converts the values a javascript runtime hands over
// (int64, float64, ...) into the types gostruct expects.
func normalizePackValue(code string, v interface{}) (interface{}, error) {
	switch code {
	case "b", "B", "h", "H", "i", "I", "l", "L", "q", "Q":
		n, ok := packToInt64(v)
		if !ok {
			return nil, fmt.Errorf("expected an integer, got %T", v)
		}
		if !fitsPackRange(code, n) {
			return nil, fmt.Errorf("value %d is out of range for format %q", n, code)
		}
		if packIntBits(code) == 32 {
			// gostruct writes i/I/l/L as int32, so passing the int32 bit
			// pattern packs the same bytes and keeps high-bit I/L values
			// such as 0xffffffff packable where int is 32 bits wide
			return int(int32(n)), nil
		}
		iv := int(n)
		if int64(iv) != n {
			// gostruct packs integers from int, so on 32-bit platforms
			// a q/Q value beyond int would narrow silently - reject it
			return nil, fmt.Errorf("value %d is out of range for format %q", n, code)
		}
		return iv, nil
	case "f":
		switch n := v.(type) {
		case float32:
			return n, nil
		case float64:
			return float32(n), nil
		case int:
			return float32(n), nil
		case int8:
			return float32(n), nil
		case int16:
			return float32(n), nil
		case int32:
			return float32(n), nil
		case int64:
			return float32(n), nil
		case uint:
			return float32(n), nil
		case uint8:
			return float32(n), nil
		case uint16:
			return float32(n), nil
		case uint32:
			return float32(n), nil
		case uint64:
			return float32(n), nil
		}
		return nil, fmt.Errorf("expected a number, got %T", v)
	case "d":
		switch n := v.(type) {
		case float32:
			return float64(n), nil
		case float64:
			return n, nil
		case int:
			return float64(n), nil
		case int8:
			return float64(n), nil
		case int16:
			return float64(n), nil
		case int32:
			return float64(n), nil
		case int64:
			return float64(n), nil
		case uint:
			return float64(n), nil
		case uint8:
			return float64(n), nil
		case uint16:
			return float64(n), nil
		case uint32:
			return float64(n), nil
		case uint64:
			return float64(n), nil
		}
		return nil, fmt.Errorf("expected a number, got %T", v)
	case "?":
		if b, ok := v.(bool); ok {
			return b, nil
		}
		return nil, fmt.Errorf("expected a boolean, got %T", v)
	case "s":
		switch str := v.(type) {
		case string:
			return str, nil
		case []byte:
			return string(str), nil
		}
		return nil, fmt.Errorf("expected a string, got %T", v)
	}
	return v, nil
}

// StructsCalcSize returns the number of bytes needed to pack the values according to the given format.
// Ex: structs.CalcSize("H")
// @example
// ```javascript
// const structs = require('nuclei/structs');
// const size = structs.CalcSize('H');
// ```
func StructsCalcSize(format string) (int, error) {
	return gostruct.CalcSize(buildFormatSliceFromStringFormat(format))
}

func buildFormatSliceFromStringFormat(format string) []string {
	var formats []string
	temp := ""

	for _, c := range format {
		if c >= '0' && c <= '9' {
			temp += string(c)
		} else {
			if temp != "" {
				formats = append(formats, temp+string(c))
				temp = ""
			} else {
				formats = append(formats, string(c))
			}
		}
	}
	if temp != "" {
		formats = append(formats, temp)
	}
	return formats
}
