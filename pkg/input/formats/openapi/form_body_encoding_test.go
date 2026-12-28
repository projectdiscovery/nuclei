package openapi

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/input/formats"
	"github.com/projectdiscovery/nuclei/v3/pkg/input/types"
)

// generateEncodedFormRequest parses a spec whose form body carries the given
// property schema and encoding block, and returns the body of the request.
func generateEncodedFormRequest(t *testing.T, mediaType, properties, encoding string) string {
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
          ` + mediaType + `:
            schema:
              type: object
              properties:
` + properties + `            encoding:
` + encoding + `
      responses:
        "200": {description: ok}
`
	parser := New()
	parser.SetOptions(formats.InputFormatOptions{})
	var body string
	err := parser.Parse(strings.NewReader(spec), func(rr *types.RequestResponse) bool {
		parts := strings.SplitN(rr.Request.Raw, "\r\n\r\n", 2)
		if len(parts) == 2 {
			body = parts[1]
		}
		return false
	}, "spec.yaml")
	require.NoError(t, err)
	require.NotEmpty(t, body, "the document generates a request with a body")
	return body
}

// A property whose encoding sets explode false carries one comma-joined value,
// not one key per item.
func TestFormURLEncodedArrayWithExplodeFalse(t *testing.T) {
	body := generateEncodedFormRequest(t, "application/x-www-form-urlencoded",
		`                tags: {type: array, items: {type: string}, example: [alpha, beta]}
`,
		`                tags: {explode: false}
`)
	require.Equal(t, "tags=alpha%2Cbeta", body)
}

// A property whose encoding names another style joins with that separator.
func TestFormURLEncodedArrayWithSpaceDelimited(t *testing.T) {
	body := generateEncodedFormRequest(t, "application/x-www-form-urlencoded",
		`                tags: {type: array, items: {type: string}, example: [alpha, beta]}
`,
		`                tags: {style: spaceDelimited}
`)
	require.Equal(t, "tags=alpha+beta", body)
}

// Without an encoding entry the key is repeated per item, which is the OpenAPI
// default for a form body.
func TestFormURLEncodedArrayWithoutEncodingRepeats(t *testing.T) {
	body := generateEncodedFormRequest(t, "application/x-www-form-urlencoded",
		`                tags: {type: array, items: {type: string}, example: [alpha, beta]}
`,
		`                {}
`)
	require.Equal(t, "tags=alpha&tags=beta", body)
}

// An array whose schema is binary is sent as one file part per item.
func TestMultipartBinaryArrayIsSentPerItem(t *testing.T) {
	body := generateEncodedFormRequest(t, "multipart/form-data",
		`                files: {type: array, format: binary, example: [alpha, beta]}
`,
		`                {}
`)
	require.Equal(t, 2, strings.Count(body, "Content-Disposition: form-data; name=\"files\""), "one file part per item, got %q", body)
	require.NotContains(t, body, "[alpha beta]")
}
