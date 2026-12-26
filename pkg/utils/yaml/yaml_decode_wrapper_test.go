package yaml

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestUnmarshalStrictRejectsUnknownFields(t *testing.T) {
	var value struct {
		Name string `yaml:"name"`
	}

	err := UnmarshalStrict([]byte("name: test\nunknown: value\n"), &value)
	require.Error(t, err)
	require.Contains(t, err.Error(), "unknown")
}

func TestUnmarshalStrictRejectsDuplicateFields(t *testing.T) {
	var value struct {
		Name string `yaml:"name"`
	}

	err := UnmarshalStrict([]byte("name: first\nname: second\n"), &value)
	require.Error(t, err)
	require.Contains(t, err.Error(), "already")
}

func TestUnmarshalLaxAllowsDuplicateFields(t *testing.T) {
	var value struct {
		Name string `yaml:"name"`
	}

	err := Unmarshal([]byte("name: first\nname: second\n"), &value)
	require.NoError(t, err)
	require.Equal(t, "second", value.Name)
}

func TestDecoderLaxAllowsDuplicateFields(t *testing.T) {
	var value struct {
		Name string `yaml:"name"`
	}

	err := NewDecoder(strings.NewReader("name: first\nname: second\n")).Decode(&value)
	require.NoError(t, err)
	require.Equal(t, "second", value.Name)
}

func TestUnmarshalPreservesYAMLv2NestedInterfaceMapShape(t *testing.T) {
	var value map[string]interface{}

	err := Unmarshal([]byte("payload:\n  low:\n    - one\n"), &value)
	require.NoError(t, err)

	nested, ok := value["payload"].(map[interface{}]interface{})
	require.True(t, ok, "nested interface map should keep yaml.v2 map[interface{}]interface{} shape")
	require.Equal(t, []interface{}{"one"}, nested["low"])
}

func TestMapSlicePreservesOrder(t *testing.T) {
	var value MapSlice

	err := Unmarshal([]byte("first: one\nsecond: two\nthird: three\n"), &value)
	require.NoError(t, err)
	require.Len(t, value, 3)
	require.Equal(t, "first", value[0].Key)
	require.Equal(t, "second", value[1].Key)
	require.Equal(t, "third", value[2].Key)
	require.Equal(t, "one", value[0].Value)
	require.Equal(t, "two", value[1].Value)
	require.Equal(t, "three", value[2].Value)
}

// TestUnmarshalRejectsKeyWrittenWithTwoTypes guards the duplicate-key collapse:
// 1 and "1" are two keys in YAML, and the lax pass used to treat the second as a
// repeat of the first, so one of the two values disappeared from the decoded
// mapping with nothing in the output to say a value was lost. A key that is
// genuinely repeated (same type, same value) still keeps its last value.
func TestUnmarshalRejectsKeyWrittenWithTwoTypes(t *testing.T) {
	var mapping map[interface{}]interface{}
	err := Unmarshal([]byte("1: int\n\"1\": string\n"), &mapping)
	require.Error(t, err)
	require.Contains(t, err.Error(), "written twice with different types")
	require.Contains(t, err.Error(), "int")
	require.Contains(t, err.Error(), "string")
	require.Contains(t, err.Error(), "line 2")

	var boolMapping map[interface{}]interface{}
	err = Unmarshal([]byte("true: bool\n\"true\": string\n"), &boolMapping)
	require.Error(t, err)
	require.Contains(t, err.Error(), "written twice with different types")
}

// TestUnmarshalCollapsesRepeatedKey keeps the lax duplicate-key behavior the
// wrapper exists for: the same key written twice keeps the last value.
func TestUnmarshalCollapsesRepeatedKey(t *testing.T) {
	var mapping map[interface{}]interface{}
	require.NoError(t, Unmarshal([]byte("key: first\nkey: second\n"), &mapping))
	require.Len(t, mapping, 1)
	require.Equal(t, "second", mapping["key"])
}
