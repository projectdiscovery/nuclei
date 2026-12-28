package openapi

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/input/formats"
	"github.com/projectdiscovery/nuclei/v3/pkg/input/types"
)

// parsePathSpec parses a document with one path parameter of the given example
// and returns the generated request's URL and raw request.
func parsePathSpec(t *testing.T, path, parameter string) (string, string) {
	t.Helper()
	spec := `openapi: 3.0.0
info: {title: t, version: "1"}
servers: [{url: "http://example.com"}]
paths:
  ` + path + `:
    get:
      parameters:
        - ` + parameter + `
      responses:
        "200": {description: ok}
`
	parser := New()
	parser.SetOptions(formats.InputFormatOptions{})
	var (
		url string
		raw string
	)
	err := parser.Parse(strings.NewReader(spec), func(rr *types.RequestResponse) bool {
		url = rr.URL.String()
		raw = rr.Request.Raw
		return false
	}, "spec.yaml")
	require.NoError(t, err)
	require.NotEmpty(t, raw, "the document generates a request")
	return url, raw
}

// A path parameter's value is data. A slash inside it belongs to the value, so
// it is sent escaped and the request still targets the endpoint the document
// names, instead of becoming a new path segment.
func TestPathParameterValueWithSlashIsEscaped(t *testing.T) {
	url, raw := parsePathSpec(t, "/users/{id}", `{name: id, in: path, required: true, schema: {type: string, example: "a/b"}}`)
	require.Equal(t, "http://example.com/users/a%2Fb", url)
	require.True(t, strings.HasPrefix(raw, "GET /users/a%2Fb HTTP/1.1"), "request line carries the escaped value, got %q", raw)
}

// A question mark in the value must not start the query, and a space must stay
// inside the segment.
func TestPathParameterValueCannotAddAQuery(t *testing.T) {
	_, raw := parsePathSpec(t, "/users/{id}", `{name: id, in: path, required: true, schema: {type: string, example: "a?b=c"}}`)
	require.Equal(t, "GET /users/a%3Fb=c HTTP/1.1", strings.SplitN(raw, "\r\n", 2)[0])
}

// Escaping keeps the value inside one segment, so the path parameter after it
// still lands on its own segment index.
func TestPathParameterValueWithSlashKeepsLaterIndices(t *testing.T) {
	spec := `openapi: 3.0.0
info: {title: t, version: "1"}
servers: [{url: "http://example.com"}]
paths:
  /books/{first}/{second}:
    get:
      parameters:
        - {name: first, in: path, required: true, schema: {type: string, example: "a/b"}}
        - {name: second, in: path, required: true, schema: {type: string, example: x}}
      responses:
        "200": {description: ok}
`
	parser := New()
	parser.SetOptions(formats.InputFormatOptions{})
	var got *types.RequestResponse
	err := parser.Parse(strings.NewReader(spec), func(rr *types.RequestResponse) bool {
		got = rr
		return false
	}, "spec.yaml")
	require.NoError(t, err)
	require.NotNil(t, got)
	require.Equal(t, "GET /books/a%2Fb/x HTTP/1.1", strings.SplitN(got.Request.Raw, "\r\n", 2)[0])
	require.Equal(t, map[string]string{"2": "first", "3": "second"}, got.PathParams)
}
