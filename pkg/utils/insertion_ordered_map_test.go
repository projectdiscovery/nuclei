package utils

import (
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/utils/json"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/yaml"
	"github.com/stretchr/testify/require"
)

func TestUnmarshalInsertionOrderedMapYAML(t *testing.T) {
	var data = `a1: test
a2: value
a3: new`

	var value InsertionOrderedStringMap
	err := yaml.Unmarshal([]byte(data), &value)
	require.NoError(t, err, "could not unmarshal map")

	var items []string
	value.ForEach(func(key string, value interface{}) {
		items = append(items, key)
	})
	require.Equal(t, []string{"a1", "a2", "a3"}, items, "could not get ordered keys")
}

func TestUnmarshalInsertionOrderedMapYAMLNonStringKeys(t *testing.T) {
	for _, data := range []string{"1: one\nfoo: bar", "true: one", "1.5: one"} {
		var value InsertionOrderedStringMap
		require.NotPanics(t, func() {
			err := yaml.Unmarshal([]byte(data), &value)
			require.Error(t, err, "non-string key should be rejected: %q", data)
			require.Contains(t, err.Error(), "keys must be strings")
		})
	}

	// quoted keys are strings and keep working
	var value InsertionOrderedStringMap
	require.NoError(t, yaml.Unmarshal([]byte("\"1\": one\nfoo: bar"), &value))
	var keys []string
	value.ForEach(func(key string, _ interface{}) {
		keys = append(keys, key)
	})
	require.Equal(t, []string{"1", "foo"}, keys)
}

func TestUnmarshalInsertionOrderedMapRedecode(t *testing.T) {
	// Decoding into a map that already holds entries must replace the whole
	// map: values are rebuilt, so keys left over from the first decode would
	// be visited by ForEach with nil values while Len counts only the new
	// entries (issue 8121).
	var m InsertionOrderedStringMap
	require.NoError(t, yaml.Unmarshal([]byte("a1: one"), &m))
	require.NoError(t, yaml.Unmarshal([]byte("b1: two"), &m))

	var visited []string
	m.ForEach(func(key string, data interface{}) {
		visited = append(visited, key)
		require.NotNil(t, data, "stale key %q survived the second decode", key)
	})
	require.Equal(t, []string{"b1"}, visited)
	require.Equal(t, 1, m.Len())
}

func TestUnmarshalInsertionOrderedMapRedecodeJSON(t *testing.T) {
	var m InsertionOrderedStringMap
	require.NoError(t, json.Unmarshal([]byte(`{"a1":"one"}`), &m))
	require.NoError(t, json.Unmarshal([]byte(`{"b1":"two"}`), &m))

	var visited []string
	m.ForEach(func(key string, data interface{}) {
		visited = append(visited, key)
		require.NotNil(t, data, "stale key %q survived the second decode", key)
	})
	require.Equal(t, []string{"b1"}, visited)
	require.Equal(t, 1, m.Len())
}

func TestUnmarshalInsertionOrderedMapRedecodeKeepsCopies(t *testing.T) {
	var original InsertionOrderedStringMap
	require.NoError(t, yaml.Unmarshal([]byte("a1: one\na2: two"), &original))

	copied := original
	require.NoError(t, yaml.Unmarshal([]byte("b1: three"), &copied))

	var visited []string
	original.ForEach(func(key string, data interface{}) {
		visited = append(visited, key)
		require.NotNil(t, data, "key %q of the original map lost its value", key)
	})
	require.Equal(t, []string{"a1", "a2"}, visited)
}

// JSON decoding must keep the declared key order: template variables evaluate
// in declared order and each can reference the ones before it, so a reordered
// decode is corruption, not cosmetics. Decoding into a Go map loses the order
// nondeterministically, so decode many times.
func TestUnmarshalInsertionOrderedMapJSONKeepsDeclaredOrder(t *testing.T) {
	const data = `{"zz": "base", "aa": "{{zz}}-suffix", "mm": "1"}`
	for i := 0; i < 50; i++ {
		var value InsertionOrderedStringMap
		require.NoError(t, value.UnmarshalJSON([]byte(data)))

		var items []string
		value.ForEach(func(key string, _ interface{}) {
			items = append(items, key)
		})
		require.Equal(t, []string{"zz", "aa", "mm"}, items)
	}
}

// A duplicate key keeps its first position and takes the last value, the same
// outcome a map decode produced.
func TestUnmarshalInsertionOrderedMapJSONDuplicateKey(t *testing.T) {
	var value InsertionOrderedStringMap
	require.NoError(t, value.UnmarshalJSON([]byte(`{"a": "1", "b": "2", "a": "3"}`)))

	var items []string
	values := map[string]interface{}{}
	value.ForEach(func(key string, data interface{}) {
		items = append(items, key)
		values[key] = data
	})
	require.Equal(t, []string{"a", "b"}, items)
	require.Equal(t, "3", values["a"])
	require.Equal(t, "2", values["b"])
}

// Non-object JSON and trailing data are rejected, as a map decode rejected them.
func TestUnmarshalInsertionOrderedMapJSONRejectsNonObject(t *testing.T) {
	for _, data := range []string{`[1,2]`, `"x"`, `{"a": "1"} {"b": "2"}`} {
		var value InsertionOrderedStringMap
		require.Error(t, value.UnmarshalJSON([]byte(data)), data)
	}
}

// Value conversion matches the map decode: numbers become their shortest
// decimal form, strings pass through, arrays stay slices.
func TestUnmarshalInsertionOrderedMapJSONValueConversion(t *testing.T) {
	var value InsertionOrderedStringMap
	require.NoError(t, value.UnmarshalJSON([]byte(`{"s": "text", "n": 1.5, "i": 2, "list": ["a", "b"]}`)))

	values := map[string]interface{}{}
	value.ForEach(func(key string, data interface{}) {
		values[key] = data
	})
	require.Equal(t, "text", values["s"])
	require.Equal(t, "1.5", values["n"])
	require.Equal(t, "2", values["i"])
	require.Equal(t, []interface{}{"a", "b"}, values["list"])
}
