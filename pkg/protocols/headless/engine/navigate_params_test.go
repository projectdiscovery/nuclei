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
