package yaml

import (
	"bytes"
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

func TestUnmarshalLaxRejectsDuplicateKeysWithDifferentTypes(t *testing.T) {
	for _, input := range []string{
		"1: int\n\"1\": string\n",
		"true: bool\n\"true\": string\n",
	} {
		var value map[interface{}]interface{}
		err := Unmarshal([]byte(input), &value)
		require.Error(t, err)
		require.Contains(t, err.Error(), "already defined")
	}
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

// TestUnmarshalCollapsesRepeatedKey keeps the lax duplicate-key behavior the
// wrapper exists for: the same key written twice keeps the last value.
func TestUnmarshalCollapsesRepeatedKey(t *testing.T) {
	var mapping map[interface{}]interface{}
	require.NoError(t, Unmarshal([]byte("key: first\nkey: second\n"), &mapping))
	require.Len(t, mapping, 1)
	require.Equal(t, "second", mapping["key"])
}

// TestDecodeAndValidateStrictResolvesRepeatedKeys guards the two halves of a
// strict decode: an unknown key is refused, a repeated one is not. yaml.v3 refuses
// a duplicate before KnownFields says anything, and the project's own sample
// reporting config repeats a key, so the last value has to win as it did before.
func TestDecodeAndValidateStrictResolvesRepeatedKeys(t *testing.T) {
	type filter struct {
		Severity []string `yaml:"severity"`
	}
	type config struct {
		AllowList *filter `yaml:"allow-list"`
	}

	repeated := []byte("allow-list:\n  severity: [high]\nallow-list:\n  severity: [low]\n")
	decoded := &config{}
	require.NoError(t, DecodeAndValidateStrict(bytes.NewReader(repeated), decoded))
	require.NotNil(t, decoded.AllowList)
	require.Equal(t, []string{"low"}, decoded.AllowList.Severity, "the last value of a repeated key wins")

	unknown := []byte("allow-lists:\n  severity: [high]\n")
	require.ErrorContains(t, DecodeAndValidateStrict(bytes.NewReader(unknown), &config{}), "allow-lists")

	// A repeated key and an unknown one in the same document: the repeat is
	// resolved first and the document is then decoded strictly, so the unknown key
	// is still refused. Without the strict setting on that second decode the
	// unknown key is dropped silently and nothing else here fails.
	repeatedAndUnknown := []byte("allow-list:\n  severity: [high]\nallow-list:\n  severity: [low]\nallow-lists:\n  severity: [high]\n")
	require.ErrorContains(t, DecodeAndValidateStrict(bytes.NewReader(repeatedAndUnknown), &config{}), "allow-lists")
}

// TestDecodeAndValidateStrictKeepsTheOriginalDocument guards what the normalized
// decode would lose: an unknown field is reported on the line the user wrote it,
// and an alias keeps the target it names when the document defines no repeated
// key, because such a document is decoded as written.
func TestDecodeAndValidateStrictKeepsTheOriginalDocument(t *testing.T) {
	type filter struct {
		Severity []string `yaml:"severity"`
	}
	type config struct {
		AllowList *filter `yaml:"allow-list"`
		DenyList  *filter `yaml:"deny-list"`
	}

	// the unknown key sits on line 3 of the input as written
	err := DecodeAndValidateStrict(strings.NewReader("\n\nmarkdow:\n  directory: out\n"), &struct {
		Markdown struct {
			Directory string `yaml:"directory"`
		} `yaml:"markdown"`
	}{})
	require.ErrorContains(t, err, "line 3")

	aliased := []byte("allow-list: &f\n  severity: [high]\ndeny-list: *f\n")
	decoded := &config{}
	require.NoError(t, DecodeAndValidateStrict(bytes.NewReader(aliased), decoded))
	require.Equal(t, []string{"high"}, decoded.AllowList.Severity)
	require.Equal(t, []string{"high"}, decoded.DenyList.Severity, "the alias keeps the target it names")
}

// TestDecodeAndValidateStrictValidatesTheStruct guards the validation step on the
// path that reads the document as written: it returned success without running
// the struct validation, so a document that decoded but failed its validate tags
// was accepted.
func TestDecodeAndValidateStrictValidatesTheStruct(t *testing.T) {
	type config struct {
		Name  string `yaml:"name" validate:"required"`
		Extra string `yaml:"extra"`
	}

	// it decodes cleanly, and only the validate tag can refuse it
	require.ErrorContains(t, DecodeAndValidateStrict(strings.NewReader("extra: set\n"), &config{}), "validation failed")
	require.NoError(t, DecodeAndValidateStrict(strings.NewReader("name: value\n"), &config{}))
}
