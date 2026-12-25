package http

import (
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/stretchr/testify/require"
)

// A later response that carries a null must not leave the value an earlier
// response extracted: the name is cleared, so a later step that uses {{token}}
// is unresolved instead of sending the value from the previous response.
func TestExpandDynamicValueContextsClearsANulledValue(t *testing.T) {
	parent := dynamicValueContext{
		values:   map[string]interface{}{"token": "abc"},
		previous: output.InternalEvent{},
		history:  map[int][]string{},
	}

	contexts := expandDynamicValueContexts(parent, map[string][]string{"token": {}}, false)

	require.Len(t, contexts, 1)
	require.NotContains(t, contexts[0].values, "token", "a null must clear the value an earlier response extracted")
}

// The clearing must not touch a name the response did carry: a value extracted
// again still replaces the earlier one.
func TestExpandDynamicValueContextsKeepsAnExtractedValue(t *testing.T) {
	parent := dynamicValueContext{
		values:   map[string]interface{}{"token": "abc"},
		previous: output.InternalEvent{},
		history:  map[int][]string{},
	}

	contexts := expandDynamicValueContexts(parent, map[string][]string{"token": {"xyz"}}, false)

	require.Len(t, contexts, 1)
	require.Equal(t, "xyz", contexts[0].values["token"])
}
