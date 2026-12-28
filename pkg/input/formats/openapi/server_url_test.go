package openapi

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/input/formats"
	"github.com/projectdiscovery/nuclei/v3/pkg/input/types"
)

// parseSpec runs the parser over spec and returns the request URLs it
// generated and the error it returned.
func parseSpec(t *testing.T, spec string) ([]string, error) {
	t.Helper()
	parser := New()
	parser.SetOptions(formats.InputFormatOptions{})
	var urls []string
	err := parser.Parse(strings.NewReader(spec), func(rr *types.RequestResponse) bool {
		urls = append(urls, rr.URL.String())
		return false
	}, "spec.yaml")
	return urls, err
}

// OAS allows a relative server URL such as "/v1", which only resolves against
// the location the document is served from. A document read from a file has no
// such location, so every request built from it would carry no host. That used
// to generate nothing and report success.
func TestRelativeServerURLIsReported(t *testing.T) {
	urls, err := parseSpec(t, `openapi: 3.0.0
info: {title: t, version: "1"}
servers: [{url: "/v1"}]
paths:
  /items:
    get:
      responses:
        "200": {description: ok}
`)
	require.Empty(t, urls)
	require.Error(t, err, "a document whose only server is relative names no host")
	require.Contains(t, err.Error(), "no servers with a host")
}

// A relative server does not stop the absolute servers of the same document.
func TestRelativeServerURLIsSkippedNextToAnAbsoluteOne(t *testing.T) {
	urls, err := parseSpec(t, `openapi: 3.0.0
info: {title: t, version: "1"}
servers:
  - {url: "/v1"}
  - {url: "https://api.example.com/v2"}
paths:
  /items:
    get:
      responses:
        "200": {description: ok}
`)
	require.NoError(t, err)
	require.Equal(t, []string{"https://api.example.com/v2/items"}, urls)
}

// An absolute server URL is unchanged.
func TestAbsoluteServerURLIsUsed(t *testing.T) {
	urls, err := parseSpec(t, `openapi: 3.0.0
info: {title: t, version: "1"}
servers: [{url: "https://api.example.com/v1/"}]
paths:
  /items:
    get:
      responses:
        "200": {description: ok}
`)
	require.NoError(t, err)
	require.Equal(t, []string{"https://api.example.com/v1/items"}, urls)
}
