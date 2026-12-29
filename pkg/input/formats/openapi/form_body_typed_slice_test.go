package openapi

import (
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/input/formats"
	"github.com/projectdiscovery/nuclei/v3/pkg/input/types"
)

// typedSliceSpec builds a document in memory whose form array property carries
// an example typed as []string, which a Go caller can do through the exported
// generator while a decoded document always yields []interface{}.
func typedSliceSpec(t *testing.T, example interface{}) *openapi3.T {
	t.Helper()
	paths := openapi3.NewPaths()
	op := openapi3.NewOperation()
	op.Responses = openapi3.NewResponses()
	op.RequestBody = &openapi3.RequestBodyRef{Value: &openapi3.RequestBody{
		Required: true,
		Content: openapi3.Content{
			"application/x-www-form-urlencoded": &openapi3.MediaType{
				Schema: &openapi3.SchemaRef{Value: &openapi3.Schema{
					Type: &openapi3.Types{"object"},
					Properties: openapi3.Schemas{
						"tags": &openapi3.SchemaRef{Value: &openapi3.Schema{
							Type:    &openapi3.Types{"array"},
							Items:   &openapi3.SchemaRef{Value: openapi3.NewStringSchema()},
							Example: example,
						}},
					},
				}},
			},
		},
	}}
	paths.Set("/search", &openapi3.PathItem{Post: op})
	return &openapi3.T{
		OpenAPI: "3.0.0",
		Info:    &openapi3.Info{Title: "t", Version: "1"},
		Servers: openapi3.Servers{{URL: "http://example.com"}},
		Paths:   paths,
	}
}

func typedSliceFormBody(t *testing.T, example interface{}) string {
	t.Helper()
	var body string
	err := GenerateRequestsFromSchema(typedSliceSpec(t, example), formats.InputFormatOptions{}, func(rr *types.RequestResponse) bool {
		parts := strings.SplitN(rr.Request.Raw, "\r\n\r\n", 2)
		if len(parts) == 2 {
			body = parts[1]
		}
		return false
	})
	require.NoError(t, err)
	return body
}

// A Go caller's []string example is sent one value per item, the same as the
// decoded []interface{} form, rather than as Go's print of the slice.
func TestFormArrayFromTypedStringSlice(t *testing.T) {
	require.Equal(t, "tags=alpha&tags=beta", typedSliceFormBody(t, []string{"alpha", "beta"}))
	require.Equal(t, "tags=alpha&tags=beta", typedSliceFormBody(t, []interface{}{"alpha", "beta"}))
	require.Equal(t, "tags=", typedSliceFormBody(t, []string{}))
}
