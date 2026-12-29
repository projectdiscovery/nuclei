package component

import (
	"strings"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/utils/httpbody"
	"github.com/projectdiscovery/retryablehttp-go"
)

// TestParseSharesTheRequestBody pins that parsing a body component does not copy
// the body. The body of a built request is already in memory, so the parsed
// value has to alias those bytes: reading them again and turning them into a
// string made two copies of the whole body per parse, and for a large body that
// was the largest part of what applying a fuzz rule allocated.
func TestParseSharesTheRequestBody(t *testing.T) {
	req, err := retryablehttp.NewRequest("POST", "http://127.0.0.1/echo", nil)
	require.NoError(t, err)
	httpbody.SetString(req, strings.Repeat("a", 4096))
	req.Header.Set("Content-Type", "text/plain")

	parsed := NewBody()
	ok, err := parsed.Parse(req)
	require.NoError(t, err)
	require.True(t, ok, "the body component parsed the request")

	body, err := httpbody.View(req)
	require.NoError(t, err)
	require.NotEmpty(t, body)

	if unsafe.StringData(parsed.value.String()) != unsafe.SliceData(body) {
		t.Fatalf("the parsed body copied the request body instead of sharing it")
	}
}
