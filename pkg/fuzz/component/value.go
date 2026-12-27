package component

import (
	stdjson "encoding/json"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/leslie-qiwa/flat"
	"github.com/logrusorgru/aurora/v4"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/fuzz/dataformat"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/json"
)

// Value is a value component containing a single
// parameter for the component
//
// It is a type of container that is used to represent
// all the data values that are used in a request.
type Value struct {
	data       string
	parsed     dataformat.KV
	dataFormat string
	encoder    dataformat.DataFormat
	// decoded holds the parsed XML values before any were set
	decoded map[string]interface{}
}

// NewValue returns a new value component
func NewValue(data string) *Value {
	if data == "" {
		return &Value{}
	}
	v := &Value{data: data}

	// Do any dataformat decoding on the data if needed
	decodedDataformat, err := dataformat.Decode(data)
	if err == nil && decodedDataformat != nil {
		v.SetParsed(decodedDataformat.Data, decodedDataformat.DataFormat)
	}
	return v
}

// Clones current state of this value
func (v *Value) Clone() *Value {
	return &Value{
		data:       v.data,
		parsed:     v.parsed.Clone(),
		dataFormat: v.dataFormat,
		encoder:    v.encoder,
		decoded:    v.decoded,
	}
}

// String returns the string representation of the value
func (v *Value) String() string {
	return v.data
}

// Parsed returns the parsed value
func (v *Value) Parsed() dataformat.KV {
	return v.parsed
}

// SetParsed sets the parsed value map
func (v *Value) SetParsed(data dataformat.KV, dataFormat string) {
	v.dataFormat = dataFormat
	v.decoded = nil
	if data.OrderedMap != nil {
		v.parsed = data
		return
	}
	parsed := data.Map
	flattened, err := flat.Flatten(parsed, flatOpts)
	if err == nil {
		v.parsed = dataformat.KVMap(flattened)
	} else {
		v.parsed = dataformat.KVMap(parsed)
	}
	if dataFormat == dataformat.XMLDataFormat {
		v.decoded = maps.Clone(v.parsed.Map)
	}
}

// storedValue returns value in the form it is kept for key. The XML encoder
// escapes plain string values and writes RawXML as is. Markup payloads, and
// markup appended to the decoded value such as an analyzer probe, are kept as
// RawXML with the decoded part escaped. Setting the decoded value back restores
// the escaped form.
func (v *Value) storedValue(key, value string) interface{} {
	if v.dataFormat != dataformat.XMLDataFormat {
		return value
	}
	decoded := v.decoded[key]
	if list, ok := decoded.([]interface{}); ok && len(list) > 0 {
		decoded = list[len(list)-1]
	}
	if decoded == value {
		return value
	}
	if original, ok := decoded.(string); ok && strings.HasPrefix(value, original) {
		if suffix := value[len(original):]; dataformat.IsXMLMarkup(suffix) {
			return dataformat.RawXML(v.Escape(key, original) + suffix)
		}
	}
	if dataformat.IsXMLMarkup(value) {
		return dataformat.RawXML(value)
	}
	return value
}

// Escape returns value, decoded from key, in the form the encoder writes it,
// so it can be joined with a payload that is written as is.
func (v *Value) Escape(key, value string) string {
	if v.dataFormat != dataformat.XMLDataFormat {
		return value
	}
	name := key[strings.LastIndex(key, flatOpts.Delimiter)+1:]
	attribute := strings.HasPrefix(name, "-")
	escaped := dataformat.EscapeXML(value, attribute)
	if !attribute {
		return escaped
	}
	// an apostrophe only ends an attribute the document put in single quotes.
	// Escaping it in a double-quoted attribute hid the payload from the
	// analyzer, which looks for the value the target reflects as it was sent.
	path := strings.ReplaceAll(key, flatOpts.Delimiter, dataformat.XMLPathSeparator)
	if quote, ok := dataformat.XMLAttributeQuote(v.parsed, path); ok && quote != '\'' {
		return escaped
	}
	return strings.ReplaceAll(escaped, "'", "&#39;")
}

// EscapePayload escapes a payload joined with decoded values unless the payload
// is markup, which is kept as is.
func (v *Value) EscapePayload(key, value string) string {
	if v.dataFormat != dataformat.XMLDataFormat || dataformat.IsXMLMarkup(value) {
		return value
	}
	return v.Escape(key, value)
}

// SetParsedValue sets the parsed value for a key
// in the parsed map
func (v *Value) SetParsedValue(key, value string) bool {
	return v.setParsedValue(key, value, v.storedValue(key, value))
}

// SetRawParsedValue sets value for key the way SetParsedValue does, except
// that an XML value is always kept as raw XML. It is used for values already
// in the form the encoder writes, such as a payload joined with escaped parts
// of the decoded value.
func (v *Value) SetRawParsedValue(key, value string) bool {
	var stored interface{} = value
	if v.dataFormat == dataformat.XMLDataFormat {
		stored = dataformat.RawXML(value)
	}
	return v.setParsedValue(key, value, stored)
}

// SetParsedRestoredValue puts a decoded value back under key exactly as it was
// decoded. A repeated XML element is yielded as a list of maps, and its string
// form is not the element: restoring it that way writes "map[...]" into the
// document for every request that follows.
func (v *Value) SetParsedRestoredValue(key string, value interface{}) bool {
	if key == "" {
		return false
	}
	v.parsed.Set(key, value)
	return true
}

func (v *Value) setParsedValue(key, value string, stored interface{}) bool {
	if key == "" {
		return false
	}

	origValue := v.parsed.Get(key)
	if origValue == nil {
		v.parsed.Set(key, stored)
		return true
	}

	// an XML element with nothing in it is yielded as a fuzz point and takes the
	// value in place of its content; other formats keep their containers as is
	if _, ok := origValue.(map[string]interface{}); ok && v.dataFormat == dataformat.XMLDataFormat {
		v.parsed.Set(key, stored)
		return true
	}

	// TODO(dwisiswant0): I'm sure that this can be simplified because
	// `dataformat.KV.*` is a type of `mapsutil.*` where the value is `any`. So,
	// it looks like we won't type conversion here or even have its own methods
	// inside `dataformat.KV`.

	// If the value is a list, append to it
	// otherwise replace it
	switch v := origValue.(type) {
	case []interface{}:
		// update last value on a copy, the slice is shared with every
		// clone of this value and with the request it was parsed from
		v = slices.Clone(v)
		if len(v) > 0 {
			v[len(v)-1] = stored
		}
		origValue = v
	case string, dataformat.RawXML:
		origValue = stored
	case json.Number:
		if !isValidJSONNumber(value) {
			return false
		}
		origValue = json.Number(value)
	case int, int32, int64, float32, float64:
		parsed, err := strconv.ParseInt(value, 10, 64)
		if err != nil {
			return false
		}
		origValue = parsed
	case bool:
		parsed, err := strconv.ParseBool(value)
		if err != nil {
			return false
		}
		origValue = parsed
	default:
		// explicitly check for typed slice
		if val, ok := IsTypedSlice(v); ok {
			if len(val) > 0 {
				val[len(val)-1] = value
			}
			origValue = val
		} else {
			// make it default warning instead of error
			gologger.DefaultLogger.Print().Msgf("[%v] unknown type %T for value %s", aurora.BrightYellow("WARN"), v, v)
		}
	}
	v.parsed.Set(key, origValue)
	return true
}

// Delete removes a key from the parsed value
func (v *Value) Delete(key string) bool {
	return v.parsed.Delete(key)
}

// Encode encodes the value into a string
// using the dataformat and encoding
func (v *Value) encode(data dataformat.KV) (string, error) {
	if v.encoder != nil {
		return v.encoder.Encode(data)
	}
	return dataformat.Encode(data, v.dataFormat)
}

func (v *Value) Encode() (string, error) {
	toEncodeStr := v.data
	if v.parsed.OrderedMap != nil {
		// flattening orderedmap not supported
		if v.dataFormat != "" {
			dataformatStr, err := v.encode(v.parsed)
			if err != nil {
				return "", err
			}
			toEncodeStr = dataformatStr
		}
		return toEncodeStr, nil
	}

	nested, err := flat.Unflatten(v.parsed.Map, flatOpts)
	if err != nil {
		return "", err
	}
	if v.dataFormat != "" {
		dataformatStr, err := v.encode(dataformat.KVMap(nested))
		if err != nil {
			return "", err
		}
		toEncodeStr = dataformatStr
	}
	return toEncodeStr, nil
}

// In go, []int, []string are not implicitly converted to []interface{}
// when using type assertion and they need to be handled separately.
func IsTypedSlice(v interface{}) ([]interface{}, bool) {
	if reflect.ValueOf(v).Kind() == reflect.Slice {
		// iterate and convert to []interface{}
		slice := reflect.ValueOf(v)
		interfaceSlice := make([]interface{}, slice.Len())
		for i := 0; i < slice.Len(); i++ {
			interfaceSlice[i] = slice.Index(i).Interface()
		}
		return interfaceSlice, true
	}
	return nil, false
}

// isValidJSONNumber reports whether s matches the RFC 8259 JSON number grammar.
func isValidJSONNumber(s string) bool {
	if s == "" {
		return false
	}
	first, last := s[0], s[len(s)-1]
	startsLikeNumber := first == '-' || ('0' <= first && first <= '9')
	endsWithDigit := '0' <= last && last <= '9'
	return startsLikeNumber && endsWithDigit && stdjson.Valid([]byte(s))
}
