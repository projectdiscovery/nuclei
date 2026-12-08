package swagger

import (
	"os"
	"strings"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/input/types"
	"github.com/stretchr/testify/require"
)

func TestSwaggerAPIParser(t *testing.T) {
	format := New()

	proxifyInputFile := "../testdata/swagger.yaml"

	var gotMethodsToURLs []string

	file, err := os.Open(proxifyInputFile)
	require.Nilf(t, err, "error opening proxify input file: %v", err)
	defer func() {
		_ = file.Close()
	}()

	err = format.Parse(file, func(request *types.RequestResponse) bool {
		gotMethodsToURLs = append(gotMethodsToURLs, request.URL.String())
		return false
	}, proxifyInputFile)
	if err != nil {
		t.Fatal(err)
	}

	if len(gotMethodsToURLs) != 2 {
		t.Fatalf("invalid number of methods: %d", len(gotMethodsToURLs))
	}

	expectedURLs := []string{
		"https://localhost/v1/users",
		"https://localhost/v1/users/1?test=asc",
	}
	require.ElementsMatch(t, gotMethodsToURLs, expectedURLs, "could not get swagger urls")
}

func TestSwaggerParseSkipsByteOrderMark(t *testing.T) {
	// A swagger JSON document saved as UTF-8 with BOM failed to decode at
	// all ("could not decode openapi 2.0 schema: EOF"); the YAML decoder
	// already tolerates the mark.
	format := New()

	spec := `{"swagger":"2.0","info":{"title":"t","version":"1"},"host":"localhost","schemes":["https"],"basePath":"/v1","paths":{"/x":{"get":{"responses":{"200":{"description":"ok"}}}}}}`

	var gotURLs []string
	err := format.Parse(strings.NewReader("\ufeff"+spec), func(request *types.RequestResponse) bool {
		gotURLs = append(gotURLs, request.URL.String())
		return false
	}, "spec.json")
	require.Nil(t, err, "could not parse swagger JSON with BOM")
	require.Equal(t, []string{"https://localhost/v1/x"}, gotURLs, "could not get swagger urls from BOM-prefixed input")
}
func TestSwaggerParseNullEntries(t *testing.T) {
	// Each spec has a null map value or list item that decodes to a nil
	// pointer and used to panic inside openapi2conv.ToV3.
	specs := map[string]string{
		"null-path-item": `
swagger: "2.0"
info: {title: t, version: "1"}
host: localhost
paths:
  /x:
`,
		"null-parameter": `
swagger: "2.0"
info: {title: t, version: "1"}
host: localhost
paths:
  /x:
    get:
      parameters:
        -
      responses: {"200": {description: ok}}
`,
		"null-response": `
swagger: "2.0"
info: {title: t, version: "1"}
host: localhost
paths:
  /x:
    get:
      responses: {"200": }
`,
		"null-response-header": `
swagger: "2.0"
info: {title: t, version: "1"}
host: localhost
responses:
  Shared:
    description: ok
    headers:
      X-Shared:
paths:
  /x:
    get:
      responses:
        "200":
          description: ok
          headers:
            X-Rate-Limit:
`,
	}

	for name, spec := range specs {
		t.Run(name, func(t *testing.T) {
			var count int
			err := New().Parse(strings.NewReader(spec), func(request *types.RequestResponse) bool {
				count++
				return false
			}, "spec.yaml")
			require.NoError(t, err)
			if name != "null-path-item" {
				require.Equal(t, 1, count, "the operation should still produce a request")
			}
		})
	}
}

func TestSwaggerWithoutBasePathHasNoDoubleSlash(t *testing.T) {
	spec := `swagger: "2.0"
info: {title: t, version: "1"}
host: x.test
schemes: [https]
paths:
  /a:
    get:
      responses:
        "200": {description: ok}
`
	var got []string
	err := New().Parse(strings.NewReader(spec), func(request *types.RequestResponse) bool {
		got = append(got, request.URL.String())
		return false
	}, "spec.yaml")
	require.NoError(t, err)
	require.Equal(t, []string{"https://x.test/a"}, got)
}
