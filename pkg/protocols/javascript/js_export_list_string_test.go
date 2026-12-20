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
	require.JSONEq(t, `[{"name":"b"},"alpha",null]`, listString(list))
}
