package openapi

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/input/formats"
	"github.com/projectdiscovery/nuclei/v3/pkg/input/types"
)

// generateFormRequest parses a spec whose request body is the given content
// block and returns the raw request it generates.
func generateFormRequest(t *testing.T, content string) string {
	t.Helper()
	spec := `openapi: 3.0.0
info: {title: t, version: "1"}
servers: [{url: "http://example.com"}]
paths:
  /search:
    post:
      requestBody:
        required: true
        content:
` + content + `
      responses:
        "200": {description: ok}
`
	parser := New()
	parser.SetOptions(formats.InputFormatOptions{})
	var raw string
	err := parser.Parse(strings.NewReader(spec), func(rr *types.RequestResponse) bool {
		raw = rr.Request.Raw
		return false
	}, "spec.yaml")
	require.NoError(t, err)
	require.NotEmpty(t, raw, "the spec generates a request")
	return raw
}

func bodyOf(t *testing.T, raw string) string {
	t.Helper()
	parts := strings.SplitN(raw, "\r\n\r\n", 2)
	require.Len(t, parts, 2, "the request has a body")
	return parts[1]
}

// A form field whose schema is an array carries one key per item, which is what
// style form with explode sends and what a form parser reads back. Printing the
// slice sends "[alpha beta]" as a single value.
func TestFormURLEncodedArrayPropertyIsSentPerItem(t *testing.T) {
	raw := generateFormRequest(t, `          application/x-www-form-urlencoded:
            schema:
              type: object
              properties:
                q: {type: string, example: nuclei}
                tags: {type: array, items: {type: string}, example: [alpha, beta]}
`)
	body := bodyOf(t, raw)
	require.Equal(t, "q=nuclei&tags=alpha&tags=beta", body)
}

// The same for a multipart form: one part per item.
func TestMultipartArrayPropertyIsSentPerItem(t *testing.T) {
	raw := generateFormRequest(t, `          multipart/form-data:
            schema:
              type: object
              properties:
                q: {type: string, example: nuclei}
                tags: {type: array, items: {type: string}, example: [alpha, beta]}
`)
	body := bodyOf(t, raw)
	require.Contains(t, body, "name=\"tags\"\r\n\r\nalpha\r\n")
	require.Contains(t, body, "name=\"tags\"\r\n\r\nbeta\r\n")
	require.NotContains(t, body, "[alpha beta]")
}

// A single-item array keeps its one value, without the brackets.
func TestFormURLEncodedSingleItemArrayHasNoBrackets(t *testing.T) {
	raw := generateFormRequest(t, `          application/x-www-form-urlencoded:
            schema:
              type: object
              properties:
                tags: {type: array, items: {type: string}, example: [only]}
`)
	require.Equal(t, "tags=only", bodyOf(t, raw))
}

// A scalar property is unchanged.
func TestFormURLEncodedScalarPropertyIsUnchanged(t *testing.T) {
	raw := generateFormRequest(t, `          application/x-www-form-urlencoded:
            schema:
              type: object
              properties:
                q: {type: string, example: nuclei}
`)
	require.Equal(t, "q=nuclei", bodyOf(t, raw))
}
