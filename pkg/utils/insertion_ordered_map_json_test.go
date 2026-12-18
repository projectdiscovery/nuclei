package utils

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestInsertionOrderedStringMapUnmarshalJSONKeepsOrder(t *testing.T) {
	doc := "{"
	var want []string
	for i := 0; i < 20; i++ {
		key := fmt.Sprintf("k%02d", 19-i)
		if i > 0 {
			doc += ","
		}
		doc += fmt.Sprintf("%q:%d", key, i)
		want = append(want, key)
	}
	doc += "}"

	for run := 0; run < 20; run++ {
		var m InsertionOrderedStringMap
		require.NoError(t, m.UnmarshalJSON([]byte(doc)))

		var got []string
		m.ForEach(func(key string, _ interface{}) { got = append(got, key) })
		require.Equal(t, want, got)
	}
}

func TestInsertionOrderedStringMapUnmarshalJSONValues(t *testing.T) {
	var m InsertionOrderedStringMap
	require.NoError(t, m.UnmarshalJSON([]byte(`{"a":1,"b":true,"c":null,"d":"x","a":2,"e":[1]}`)))

	got := map[string]interface{}{}
	var order []string
	m.ForEach(func(key string, v interface{}) { got[key] = v; order = append(order, key) })
	require.Equal(t, []string{"a", "b", "c", "d", "e"}, order)
	require.Equal(t, "2", got["a"])
	require.Equal(t, "true", got["b"])
	require.Equal(t, "", got["c"])
	require.Equal(t, []interface{}{float64(1)}, got["e"])

	require.Error(t, m.UnmarshalJSON([]byte(`[1]`)))
	require.Error(t, m.UnmarshalJSON([]byte(`{"a":`)))
}

func TestInsertionOrderedStringMapUnmarshalJSONTrailingData(t *testing.T) {
	var m InsertionOrderedStringMap

	// Like encoding/json, data after the top-level value is an error.
	for _, doc := range []string{
		`{"a":"b"}extra`,
		`{"a":"b"}{"c":1}`,
		`null null`,
		`null 42`,
	} {
		require.Error(t, m.UnmarshalJSON([]byte(doc)), doc)
	}

	// Leading and trailing whitespace is fine.
	for _, doc := range []string{
		"{\"a\":\"b\"} \n\t ",
		"  {\"a\":\"b\"}  ",
		"null",
		" null\n",
	} {
		require.NoError(t, m.UnmarshalJSON([]byte(doc)), doc)
	}
}
