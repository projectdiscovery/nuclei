package openapi

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/input/types"
)

// A media type may carry parameters and a structured syntax suffix (RFC 6839).
// "application/json; charset=utf-8" and "application/vnd.api+json" both hold a
// JSON body, and an operation documented with one of them used to be dropped
// with a verbose-only line, so the scan sent fewer requests than the spec has.
func TestOpenAPISuffixedJSONAndXMLBodiesAreScanned(t *testing.T) {
	tests := []struct {
		name        string
		mediaType   string
		bodyField   string
		wantBodyHas string
	}{
		{name: "plain json", mediaType: "application/json", bodyField: `{type: object, properties: {a: {type: string, example: x}}}`, wantBodyHas: `"a":"x"`},
		{name: "vendor json suffix", mediaType: "application/vnd.api+json", bodyField: `{type: object, properties: {a: {type: string, example: x}}}`, wantBodyHas: `"a":"x"`},
		{name: "json with a charset", mediaType: "application/json; charset=utf-8", bodyField: `{type: object, properties: {a: {type: string, example: x}}}`, wantBodyHas: `"a":"x"`},
		{name: "xml with a charset", mediaType: "application/xml; charset=utf-8", bodyField: `{type: object, properties: {a: {type: string, example: x}}}`, wantBodyHas: "<a>x</a>"},
		{name: "vendor xml suffix", mediaType: "application/vnd.api+xml", bodyField: `{type: object, properties: {a: {type: string, example: x}}}`, wantBodyHas: "<a>x</a>"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			spec := `openapi: 3.0.3
info: {title: t, version: "1"}
servers: [{url: "http://example.com"}]
paths:
  /body:
    post:
      requestBody:
        content:
          "` + tt.mediaType + `":
            schema: ` + tt.bodyField + `
      responses:
        "200": {description: ok}
`
			type sent struct {
				contentType string
				body        string
			}
			var requests []sent
			err := New().Parse(strings.NewReader(spec), func(rr *types.RequestResponse) bool {
				contentType, _ := rr.Request.Headers.Get("Content-Type")
				requests = append(requests, sent{contentType: contentType, body: rr.Request.Body})
				return false
			}, "spec.yaml")
			require.NoError(t, err)
			require.Len(t, requests, 1, "the operation was not scanned at all")
			require.Equal(t, tt.mediaType, requests[0].contentType, "the header carries what the spec says")
			require.Contains(t, requests[0].body, tt.wantBodyHas)
		})
	}
}
