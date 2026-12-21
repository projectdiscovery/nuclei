package output

import (
	"fmt"
	"math"
	"reflect"
	"strconv"

	json "github.com/projectdiscovery/nuclei/v3/pkg/utils/json"
)

// formatJSON formats the output for json based formatting
func (w *StandardWriter) formatJSON(output *ResultEvent) ([]byte, error) {
	// Normalize on the shared event: the exporters that run after the writer
	// (mongo, for one) cannot encode map[interface{}]interface{} values, and
	// this must not depend on -omit-raw.
	if len(output.Info.Metadata) > 0 {
		output.Info.Metadata = sanitizeMetadataForJSON(output.Info.Metadata)
	}
	if len(output.Metadata) > 0 {
		output.Metadata = sanitizeMetadataForJSON(output.Metadata)
	}
	if !w.jsonReqResp { // don't show request-response in json if not asked
		// The event is shared with the issue trackers and exporters that run
		// after the writer, so only the encoded copy may lose them.
		trimmed := *output
		trimmed.Request = ""
		trimmed.Response = ""
		// the curl command is a rendering of the raw request, headers and all
		trimmed.CURLCommand = ""
		output = &trimmed
	}
	return json.Marshal(output)
}

// sanitizeMetadataForJSON normalizes any map[interface{}]interface{} or nested
// collections in metadata to map[string]interface{}, ensuring JSON encoders
// (such as sonic or standard encoding/json) can serialize them without error (#7971).
func sanitizeMetadataForJSON(m map[string]interface{}) map[string]interface{} {
	if len(m) == 0 {
		return m
	}
	sanitized := sanitizeJSONValue(m)
	if res, ok := sanitized.(map[string]interface{}); ok {
		return res
	}
	return m
}

// sanitizeNonFiniteMetadata replaces non-finite floats with text and leaves
// everything else alone, keys included: the screen and markdown renderers tell
// an int key 1 apart from a string key "1", so converting keys here would drop
// one of them before they see the map. Only the JSON encoder needs string keys,
// and formatJSON does that conversion on its own.
//
// The pass runs for every result, so a metadata value that needs no change is
// returned as it is and the copy is only made along the path that changed.
func sanitizeNonFiniteMetadata(m map[string]interface{}) map[string]interface{} {
	if len(m) == 0 {
		return m
	}

	var sanitized map[string]interface{}
	for k, v := range m {
		value, changed := sanitizeNonFiniteValue(v)
		if !changed {
			continue
		}
		if sanitized == nil {
			sanitized = make(map[string]interface{}, len(m))
			for key, item := range m {
				sanitized[key] = item
			}
		}
		sanitized[k] = value
	}
	if sanitized == nil {
		return m
	}
	return sanitized
}

// sanitizeNonFiniteValue returns v with non-finite floats written as text, and
// whether anything changed. An unchanged value is the caller's own value, so
// the common case copies nothing; a changed one is rebuilt in a single pass,
// because a map with a NaN key cannot be copied and then patched: NaN is not
// equal to itself, so the patch would add an entry instead of replacing one.
func sanitizeNonFiniteValue(v interface{}) (interface{}, bool) {
	switch typed := v.(type) {
	case map[interface{}]interface{}:
		changed := false
		for _, val := range typed {
			if _, itemChanged := sanitizeNonFiniteValue(val); itemChanged {
				changed = true
				break
			}
		}
		if !changed {
			return v, false
		}
		converted := make(map[interface{}]interface{}, len(typed))
		for key, val := range typed {
			value, _ := sanitizeNonFiniteValue(val)
			converted[key] = value
		}
		return converted, true
	case map[string]interface{}:
		changed := false
		for _, val := range typed {
			if _, itemChanged := sanitizeNonFiniteValue(val); itemChanged {
				changed = true
				break
			}
		}
		if !changed {
			return v, false
		}
		converted := make(map[string]interface{}, len(typed))
		for key, val := range typed {
			value, _ := sanitizeNonFiniteValue(val)
			converted[key] = value
		}
		return converted, true
	case []interface{}:
		changed := false
		for _, val := range typed {
			if _, itemChanged := sanitizeNonFiniteValue(val); itemChanged {
				changed = true
				break
			}
		}
		if !changed {
			return v, false
		}
		converted := make([]interface{}, len(typed))
		for i, val := range typed {
			value, _ := sanitizeNonFiniteValue(val)
			converted[i] = value
		}
		return converted, true
	case float64:
		if safe := jsonSafeFloat(typed); safe != typed {
			return safe, true
		}
		return v, false
	case float32:
		if safe := jsonSafeFloat32(typed); safe != typed {
			return safe, true
		}
		return v, false
	default:
		// The types metadata carries most often cannot hold a float, so they
		// skip the reflection walk entirely.
		switch v.(type) {
		case string, bool, int, int64, uint64, []byte, []string, map[string]string:
			return v, false
		}
		if converted, changed := sanitizeReflectValue(reflect.ValueOf(v)); changed {
			return converted, true
		}
		return v, false
	}
}

// sanitizeReflectValue walks a value the explicit cases above do not cover: a
// typed container such as []float64, [4]float32 or map[string]float64 holds a
// non-finite float that no recursion over []interface{} reaches. It returns the
// rebuilt value and whether anything changed; an unchanged value is left to the
// caller, so the common case allocates nothing.
func sanitizeReflectValue(rv reflect.Value) (interface{}, bool) {
	if !valueNeedsSanitizing(rv) {
		return nil, false
	}

	switch rv.Kind() {
	case reflect.Interface:
		return sanitizeNonFiniteValue(rv.Elem().Interface())
	case reflect.Slice, reflect.Array:
		converted := make([]interface{}, rv.Len())
		for i := 0; i < rv.Len(); i++ {
			converted[i] = sanitizeReflectElement(rv.Index(i))
		}
		return converted, true
	case reflect.Map:
		keys := rv.MapKeys()
		converted := make(map[interface{}]interface{}, len(keys))
		for _, key := range keys {
			converted[key.Interface()] = sanitizeReflectElement(rv.MapIndex(key))
		}
		return converted, true
	case reflect.Float64:
		return jsonSafeFloat(rv.Float()), true
	case reflect.Float32:
		return jsonSafeFloat32(float32(rv.Float())), true
	default:
		return nil, false
	}
}

// sanitizeReflectElement returns the element as it should be written, keeping
// the value untouched when it needs no change.
func sanitizeReflectElement(rv reflect.Value) interface{} {
	if !valueNeedsSanitizing(rv) {
		return rv.Interface()
	}
	converted, changed := sanitizeReflectValue(rv)
	if !changed {
		return rv.Interface()
	}
	return converted
}

// valueNeedsSanitizing reports whether a value holds a non-finite float, at any
// depth, without allocating.
func valueNeedsSanitizing(rv reflect.Value) bool {
	if !rv.IsValid() {
		return false
	}
	switch rv.Kind() {
	case reflect.Float32, reflect.Float64:
		value := rv.Float()
		return math.IsNaN(value) || math.IsInf(value, 0)
	case reflect.Interface:
		if rv.IsNil() {
			return false
		}
		return valueNeedsSanitizing(rv.Elem())
	case reflect.Slice, reflect.Array:
		for i := 0; i < rv.Len(); i++ {
			if valueNeedsSanitizing(rv.Index(i)) {
				return true
			}
		}
	case reflect.Map:
		for _, key := range rv.MapKeys() {
			if valueNeedsSanitizing(rv.MapIndex(key)) {
				return true
			}
		}
	}
	return false
}

func sanitizeJSONValue(v interface{}) interface{} {
	switch typed := v.(type) {
	case map[interface{}]interface{}:
		converted := make(map[string]interface{}, len(typed))
		for k, val := range typed {
			converted[fmt.Sprint(k)] = sanitizeJSONValue(val)
		}
		return converted
	case map[string]interface{}:
		converted := make(map[string]interface{}, len(typed))
		for k, val := range typed {
			converted[k] = sanitizeJSONValue(val)
		}
		return converted
	case []interface{}:
		converted := make([]interface{}, len(typed))
		for i, val := range typed {
			converted[i] = sanitizeJSONValue(val)
		}
		return converted
	default:
		if converted, changed := stringifyKeysValue(reflect.ValueOf(v)); changed {
			return converted
		}
		return v
	}
}

// stringifyKeysValue rebuilds a typed container with string keys, which is what
// the JSON encoder needs. Non-finite floats are not its business: the write
// path has already replaced them before this runs.
func stringifyKeysValue(rv reflect.Value) (interface{}, bool) {
	if !rv.IsValid() {
		return nil, false
	}
	switch rv.Kind() {
	case reflect.Interface:
		return stringifyKeysValue(rv.Elem())
	case reflect.Slice, reflect.Array:
		converted := make([]interface{}, rv.Len())
		for i := 0; i < rv.Len(); i++ {
			if value, changed := stringifyKeysValue(rv.Index(i)); changed {
				converted[i] = value
			} else {
				converted[i] = rv.Index(i).Interface()
			}
		}
		return converted, true
	case reflect.Map:
		keys := rv.MapKeys()
		converted := make(map[string]interface{}, len(keys))
		for _, key := range keys {
			if value, changed := stringifyKeysValue(rv.MapIndex(key)); changed {
				converted[fmt.Sprint(key.Interface())] = value
			} else {
				converted[fmt.Sprint(key.Interface())] = rv.MapIndex(key).Interface()
			}
		}
		return converted, true
	default:
		return nil, false
	}
}

// jsonSafeFloat32 is jsonSafeFloat for a float32 value. A finite float32 is
// returned untouched: widening it to float64 changes how it prints, so
// float32(0.1) would come out as 0.10000000149011612 where it used to be 0.1.
func jsonSafeFloat32(f float32) interface{} {
	if math.IsNaN(float64(f)) || math.IsInf(float64(f), 0) {
		return jsonSafeFloat(float64(f))
	}
	return f
}

// jsonSafeFloat keeps NaN and infinities, which encoding/json rejects, as text
// so one such value cannot drop the whole finding. YAML decodes `.nan` and
// `.inf` in template metadata to these values, and the markdown report already
// writes them the same way (#8945).
func jsonSafeFloat(f float64) interface{} {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return strconv.FormatFloat(f, 'g', -1, 64)
	}
	return f
}
