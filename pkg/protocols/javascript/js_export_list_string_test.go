package javascript

import (
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/js/compiler"
	"github.com/stretchr/testify/require"
)

// The single-event paths carry a whole exported list as its JSON, so an element
// the script already encoded is part of that JSON rather than a quoted string:
// a struct element stays an object whose fields a matcher can read.
func TestListStringKeepsAnEncodedElementAsJSON(t *testing.T) {
	t.Parallel()

	list := []interface{}{compiler.ExportedJSON(`{"name":"b"}`), "alpha", nil}
	encoded, err := listString(list)
	require.NoError(t, err)
	require.JSONEq(t, `[{"name":"b"},"alpha",null]`, encoded)
}

// A byte slice is a value with structure, not text: it goes through the JSON
// encoder like any other non-string element, so the event carries the same
// base64 form encoding/json gives it instead of the raw bytes.
func TestListElementStringEncodesAByteSlice(t *testing.T) {
	t.Parallel()

	element, err := listElementString([]byte{65, 66})
	require.NoError(t, err)
	require.Equal(t, `"QUI="`, element)
}

// A value JSON cannot encode, such as an object that refers to itself, is an
// error. Formatting it instead would walk the cycle until the process dies.
func TestListElementStringRefusesASelfReferencingValue(t *testing.T) {
	t.Parallel()

	cyclic := map[string]interface{}{}
	cyclic["self"] = cyclic

	_, err := listElementString(cyclic)
	require.Error(t, err)

	_, err = listString([]interface{}{cyclic})
	require.Error(t, err)
}
