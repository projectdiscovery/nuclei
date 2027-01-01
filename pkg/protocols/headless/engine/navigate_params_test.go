package engine

import (
	"testing"

	"github.com/stretchr/testify/require"

	urlutil "github.com/projectdiscovery/utils/url"
)

// The target's query parameters come ahead of the template action's, so on a
// duplicate name the target's value is the first one the server reads,
// matching the HTTP protocol's request builder.
func TestMergeNavigateParamsTargetFirst(t *testing.T) {
	actionURL, err := urlutil.ParseURL("https://example.com/login?next=/admin&lang=en", true)
	require.NoError(t, err)
	inputURL, err := urlutil.ParseURL("https://example.com/login?next=/home", true)
	require.NoError(t, err)

	mergeNavigateParams(actionURL, inputURL)

	require.Equal(t, "next=/home&next=/admin&lang=en", actionURL.Params.Encode())
	require.Equal(t, "https://example.com/login?next=/home&next=/admin&lang=en", actionURL.String())
	// the shared input URL is never mutated
	require.Equal(t, "next=/home", inputURL.Params.Encode())
}

// Rule: target query parameters are placed first and the template action's are
// appended after them. Duplicate names are kept, not collapsed, and the target's
// value is the first occurrence, so first-value servers read the target's.
func TestMergeNavigateParamsDuplicateValuesRule(t *testing.T) {
	tests := []struct {
		name     string
		action   string
		input    string
		expected string
		first    string
		all      []string
	}{
		{
			name:     "same name on both keeps both, target first",
			action:   "https://example.com/p?id=template",
			input:    "https://example.com/p?id=target",
			expected: "id=target&id=template",
			first:    "target",
			all:      []string{"target", "template"},
		},
		{
			name:     "duplicates within each side keep their order",
			action:   "https://example.com/p?id=t1&id=t2",
			input:    "https://example.com/p?id=a1&id=a2",
			expected: "id=a1&id=a2&id=t1&id=t2",
			first:    "a1",
			all:      []string{"a1", "a2", "t1", "t2"},
		},
		{
			name:     "identical value on both is not collapsed",
			action:   "https://example.com/p?id=same",
			input:    "https://example.com/p?id=same",
			expected: "id=same&id=same",
			first:    "same",
			all:      []string{"same", "same"},
		},
		{
			name:     "target without query leaves the template's unchanged",
			action:   "https://example.com/p?id=template",
			input:    "https://example.com/p",
			expected: "id=template",
			first:    "template",
			all:      []string{"template"},
		},
		{
			name:     "template without query takes the target's",
			action:   "https://example.com/p",
			input:    "https://example.com/p?id=target",
			expected: "id=target",
			first:    "target",
			all:      []string{"target"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			actionURL, err := urlutil.ParseURL(tt.action, true)
			require.NoError(t, err)
			inputURL, err := urlutil.ParseURL(tt.input, true)
			require.NoError(t, err)
			inputBefore := inputURL.Params.Encode()

			mergeNavigateParams(actionURL, inputURL)

			require.Equal(t, tt.expected, actionURL.Params.Encode())
			require.Equal(t, tt.first, actionURL.Params.Get("id"))
			require.Equal(t, tt.all, actionURL.Params.GetAll("id"))
			require.Equal(t, inputBefore, inputURL.Params.Encode())
		})
	}
}

// The input URL is shared by every action of a page, so merging for several
// navigations must neither accumulate values on it nor alias its parameters.
func TestMergeNavigateParamsSharedInputNotMutated(t *testing.T) {
	inputURL, err := urlutil.ParseURL("https://example.com/p?id=target", true)
	require.NoError(t, err)

	for range 3 {
		actionURL, err := urlutil.ParseURL("https://example.com/p?id=template", true)
		require.NoError(t, err)
		mergeNavigateParams(actionURL, inputURL)
		require.Equal(t, "id=target&id=template", actionURL.Params.Encode())

		// changing the merged URL must not leak into the shared input
		actionURL.Params.Add("extra", "1")
		require.Equal(t, "id=target", inputURL.Params.Encode())
	}
}
