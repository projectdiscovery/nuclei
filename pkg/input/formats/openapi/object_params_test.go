package openapi

import (
	"strings"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/input/formats"
	httpTypes "github.com/projectdiscovery/nuclei/v3/pkg/input/types"
	"github.com/stretchr/testify/require"
)

// queryOf builds a one-parameter spec and returns the generated query string.
func queryOf(t *testing.T, parameter string) string {
	t.Helper()
	spec := "openapi: 3.0.0\ninfo: {title: t, version: \"1\"}\nservers: [{url: \"http://x.test\"}]\npaths:\n  /a:\n    get:\n      parameters:\n" +
		"      - " + parameter + "\n" +
		"      responses: {\"200\": {description: ok}}\n"
	parser := New()
	parser.SetOptions(formats.InputFormatOptions{SkipFormatValidation: true})
	var got string
	require.NoError(t, parser.Parse(strings.NewReader(spec), func(r *httpTypes.RequestResponse) bool {
		got = r.URL.RawQuery
		return false
	}, "spec.yaml"))
	return got
}

const objectSchema = "schema: {type: object, properties: {a: {type: string, default: \"1\"}, b: {type: string, default: \"2\"}}}"

// An object query parameter used to reach the generator as a Go map, so the
// request carried `filter=map[a:1 b:2]`. OAS 3.0.3 serializes it by style.
func TestObjectQueryParameterStyles(t *testing.T) {
	for _, test := range []struct {
		name, parameter, want string
	}{
		{
			name:      "deepObject",
			parameter: "{name: filter, in: query, style: deepObject, explode: true, " + objectSchema + "}",
			want:      "filter%5Ba%5D=1&filter%5Bb%5D=2",
		},
		{
			name:      "form exploded",
			parameter: "{name: filter, in: query, style: form, explode: true, " + objectSchema + "}",
			want:      "a=1&b=2",
		},
		{
			name:      "form not exploded",
			parameter: "{name: filter, in: query, style: form, explode: false, " + objectSchema + "}",
			want:      "filter=a%2C1%2Cb%2C2",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			require.Equal(t, test.want, queryOf(t, test.parameter))
		})
	}
}

// queryOfSpec returns the query the generator produced for a whole spec.
func queryOfSpec(t *testing.T, spec string) string {
	t.Helper()
	parser := New()
	parser.SetOptions(formats.InputFormatOptions{SkipFormatValidation: true})
	var got string
	require.NoError(t, parser.Parse(strings.NewReader(spec), func(r *httpTypes.RequestResponse) bool {
		got = r.URL.RawQuery
		return false
	}, "spec.yaml"))
	return got
}

// An operation parameter replaces a path-item parameter of the same name and
// location, so the request must not carry the path-item object's properties as
// well as the operation's.
func TestOperationParameterOverridesPathItemParameter(t *testing.T) {
	spec := `openapi: 3.0.0
info: {title: t, version: "1"}
servers: [{url: "http://x.test"}]
paths:
  /a:
    parameters:
      - name: filter
        in: query
        style: deepObject
        explode: true
        schema: {type: object, properties: {a: {type: string, default: "1"}}}
    get:
      parameters:
        - name: filter
          in: query
          style: deepObject
          explode: true
          schema: {type: object, properties: {b: {type: string, default: "2"}}}
      responses: {"200": {description: ok}}
`
	require.Equal(t, "filter%5Bb%5D=2", queryOfSpec(t, spec))
}

// An exploded object sends its properties as query keys, so a key it emits can
// share a name with another parameter. That other parameter must not lose the
// value it sent.
func TestExplodedObjectKeepsValuesOfOtherParameters(t *testing.T) {
	spec := `openapi: 3.0.0
info: {title: t, version: "1"}
servers: [{url: "http://x.test"}]
paths:
  /a:
    get:
      parameters:
        - name: filter
          in: query
          style: form
          explode: true
          schema: {type: object, properties: {page: {type: string, default: "1"}}}
        - name: page
          in: query
          style: form
          explode: true
          schema: {type: object, properties: {size: {type: string, default: "20"}}}
      responses: {"200": {description: ok}}
`
	require.Equal(t, "page=1&size=20", queryOfSpec(t, spec))
}
