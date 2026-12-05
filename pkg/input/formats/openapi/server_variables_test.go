package openapi

import (
	"strings"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/input/formats"
	httpTypes "github.com/projectdiscovery/nuclei/v3/pkg/input/types"
	"github.com/stretchr/testify/require"
)

func TestServerVariablesUseDefaults(t *testing.T) {
	spec := `openapi: 3.0.0
info: {title: t, version: "1"}
servers:
  - url: "{scheme}://{host}/{basePath}"
    variables:
      scheme: {default: https}
      host: {default: api.example.test}
      basePath: {default: v1}
paths:
  /items:
    get:
      responses:
        "200": {description: ok}
`
	var got []string
	err := New().Parse(strings.NewReader(spec), func(request *httpTypes.RequestResponse) bool {
		got = append(got, request.URL.String())
		return false
	}, "spec.yaml")
	require.NoError(t, err)
	require.Equal(t, []string{"https://api.example.test/v1/items"}, got)
}

func TestServerWithoutVariablesIsUnchanged(t *testing.T) {
	spec := `openapi: 3.0.0
info: {title: t, version: "1"}
servers:
  - url: http://x.test/api
paths:
  /a:
    get:
      responses:
        "200": {description: ok}
`
	var got []string
	parser := New()
	parser.SetOptions(formats.InputFormatOptions{})
	err := parser.Parse(strings.NewReader(spec), func(request *httpTypes.RequestResponse) bool {
		got = append(got, request.URL.String())
		return false
	}, "spec.yaml")
	require.NoError(t, err)
	require.Equal(t, []string{"http://x.test/api/a"}, got)
}

func TestServerVariableWithoutDefaultKeepsPlaceholder(t *testing.T) {
	spec := `openapi: 3.0.0
info: {title: t, version: "1"}
servers:
  - url: "https://{host}/v1"
    variables:
      host: {enum: [a.example, b.example]}
paths:
  /items:
    get:
      responses:
        "200": {description: ok}
`
	var got []string
	err := New().Parse(strings.NewReader(spec), func(request *httpTypes.RequestResponse) bool {
		got = append(got, request.URL.String())
		return false
	}, "spec.yaml")
	require.Error(t, err)
	require.Empty(t, got)
}
