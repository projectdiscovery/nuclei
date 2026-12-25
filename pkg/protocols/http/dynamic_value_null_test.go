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

// The clear marker has to survive the merge that carries it from the extractor
// to the context. generators.MergeMapsMany writes a key only while iterating
// its values, so a name with no values used to disappear there and the value an
// earlier response extracted stayed in place.
func TestMergeExtractedDynamicValuesKeepsAClearMarker(t *testing.T) {
	merged := mergeExtractedDynamicValues(nil, map[string][]string{"token": {}})

	require.Contains(t, merged, "token")
	require.Empty(t, merged["token"])
}

// A name that carries a value still merges the way it did, newest first.
func TestMergeExtractedDynamicValuesKeepsValues(t *testing.T) {
	merged := mergeExtractedDynamicValues(
		map[string][]string{"token": {"old"}},
		map[string][]string{"token": {"new"}, "other": {"x"}},
	)

	require.Equal(t, []string{"new", "old"}, merged["token"])
	require.Equal(t, []string{"x"}, merged["other"])
}

// The callbacks arrive from the final response back through its redirects, so a
// null in an older redirect must not clear the value the final response
// produced.
func TestMergeExtractedDynamicValuesKeepsTheFinalResponsesValue(t *testing.T) {
	merged := mergeExtractedDynamicValues(
		map[string][]string{"token": {"abc"}},
		map[string][]string{"token": {}},
	)

	require.Equal(t, []string{"abc"}, merged["token"])
}

// The other way round, a clear from the final response is not undone by a value
// an older redirect carried.
func TestMergeExtractedDynamicValuesKeepsAFinalClear(t *testing.T) {
	merged := mergeExtractedDynamicValues(
		map[string][]string{"token": {}},
		map[string][]string{"token": {"older"}},
	)

	require.Contains(t, merged, "token")
	require.Empty(t, merged["token"])
}
