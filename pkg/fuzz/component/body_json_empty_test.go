package component

import (
	"io"
	"strings"
	"testing"

	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

// an empty JSON object is not rewritten when a sibling key is fuzzed
func TestBodyJSONEmptyObjectKept(t *testing.T) {
	req, err := retryablehttp.NewRequest("POST", "https://example.com", strings.NewReader(`{"a":{},"b":"1"}`))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")

	body := New(RequestBodyComponent)
	_, err = body.Parse(req)
	require.NoError(t, err)

	require.NoError(t, body.SetValue("a", "X"))
	require.NoError(t, body.SetValue("a", ""))

	rebuilt, err := body.Rebuild()
	require.NoError(t, err)
	out, err := io.ReadAll(rebuilt.Body)
	require.NoError(t, err)
	require.JSONEq(t, `{"a":{},"b":"1"}`, string(out))
}
