package openapi

import (
	"strings"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/input/types"
	"github.com/stretchr/testify/require"
)

func TestOpenAPIBodyMediaTypes(t *testing.T) {
	const jsonBody, xmlBody = `{"a":"x"}`, `<a>x</a>`
	tests := []struct {
		content     string
		contentType string
		body        string
	}{
		{content: "application/json", contentType: "application/json", body: jsonBody},
		{content: "application/json; charset=utf-8", contentType: "application/json; charset=utf-8", body: jsonBody},
		{content: "application/vnd.api+json", contentType: "application/vnd.api+json", body: jsonBody},
		{content: "application/xml", contentType: "application/xml", body: xmlBody},
		{content: "text/xml", contentType: "text/xml", body: xmlBody},
		{content: "application/soap+xml", contentType: "application/soap+xml", body: xmlBody},
		{content: "application/x-www-form-urlencoded; charset=utf-8", contentType: "application/x-www-form-urlencoded; charset=utf-8", body: "a=x"},
		{content: "text/plain; charset=UTF-8", contentType: "text/plain; charset=UTF-8", body: "map[a:x]"},
		// The body is UTF-8, so it can't be sent as another charset.
		{content: "application/json; charset=utf-16"},
		{content: "application/json; charset=us-ascii"},
		// A range is not a type a request can be sent with.
		{content: "application/*+json"},
		{content: "image/png"},
	}

	for _, tt := range tests {
		t.Run(tt.content, func(t *testing.T) {
			spec := `openapi: 3.0.0
info: {title: t, version: "1"}
servers: [{url: "http://example.com"}]
paths:
  /items:
    post:
      requestBody:
        content:
          "` + tt.content + `": {schema: {type: object, properties: {a: {type: string, example: x}}}}
      responses:
        "200": {description: ok}
`
			var requests []*types.RequestResponse
			err := New().Parse(strings.NewReader(spec), func(rr *types.RequestResponse) bool {
				requests = append(requests, rr)
				return false
			}, "spec.yaml")
			require.NoError(t, err)
			if tt.contentType == "" {
				require.Empty(t, requests)
				return
			}
			require.Len(t, requests, 1)
			contentType, _ := requests[0].Request.Headers.Get("Content-Type")
			require.Equal(t, tt.contentType, contentType)
			require.Equal(t, tt.body, requests[0].Request.Body)
		})
	}
}

// A content type that is not a valid header value must not stop the other body
// types of the operation from being generated.
func TestOpenAPIInvalidContentTypeIsSkipped(t *testing.T) {
	const spec = `openapi: 3.0.0
info: {title: t, version: "1"}
servers: [{url: "http://example.com"}]
paths:
  /items:
    post:
      requestBody:
        content:
          "application/json; x=\"a\u0001b\"": {schema: {type: object, properties: {a: {type: string, example: x}}}}
          "application/xml": {schema: {type: object, properties: {a: {type: string, example: x}}}}
      responses:
        "200": {description: ok}
`
	var contentTypes []string
	err := New().Parse(strings.NewReader(spec), func(rr *types.RequestResponse) bool {
		contentType, _ := rr.Request.Headers.Get("Content-Type")
		contentTypes = append(contentTypes, contentType)
		return false
	}, "spec.yaml")
	require.NoError(t, err)
	require.Equal(t, []string{"application/xml"}, contentTypes)
}
