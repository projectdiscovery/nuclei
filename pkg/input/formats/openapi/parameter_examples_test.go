package openapi

import (
	"strings"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/input/formats"
	"github.com/projectdiscovery/nuclei/v3/pkg/input/types"
	"github.com/stretchr/testify/require"
)

func TestOpenAPIParameterExamples(t *testing.T) {
	tests := []struct {
		name      string
		parameter string
		variables map[string]interface{}
		path      string
	}{
		{name: "example", parameter: "example: 42, schema: {type: integer}", path: "/users/42"},
		{name: "first of the examples by name", parameter: "examples: {b: {value: 2}, a: {value: 1}}, schema: {type: integer}", path: "/users/1"},
		{name: "example without a value", parameter: "examples: {a: {externalValue: 'http://example.com/a'}, b: {value: 2}}, schema: {type: integer}", path: "/users/2"},
		{name: "over the schema example", parameter: "example: 42, schema: {type: integer, example: 7}", path: "/users/42"},
		{name: "over the schema default", parameter: "example: 42, schema: {type: integer, default: 7}", path: "/users/42"},
		{name: "under a variable", parameter: "example: 42, schema: {type: integer}", variables: map[string]interface{}{"id": "9"}, path: "/users/9"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			spec := `openapi: 3.0.0
info: {title: t, version: "1"}
servers: [{url: "http://example.com"}]
paths:
  /users/{id}:
    get:
      parameters:
        - {name: id, in: path, required: true, ` + tt.parameter + `}
      responses:
        "200": {description: ok}
`
			parser := New()
			parser.SetOptions(formats.InputFormatOptions{Variables: tt.variables})
			var paths []string
			err := parser.Parse(strings.NewReader(spec), func(rr *types.RequestResponse) bool {
				paths = append(paths, rr.URL.Path)
				return false
			}, "spec.yaml")
			require.NoError(t, err)
			require.Equal(t, []string{tt.path}, paths)
		})
	}
}
