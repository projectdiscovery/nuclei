package openapi

import (
	"strings"
	"testing"

	httpTypes "github.com/projectdiscovery/nuclei/v3/pkg/input/types"
	"github.com/stretchr/testify/require"
)

func TestServerURLTrailingSlash(t *testing.T) {
	for server, expected := range map[string]string{
		"http://x.test/":     "http://x.test/a",
		"http://x.test/api/": "http://x.test/api/a",
		"http://x.test/api":  "http://x.test/api/a",
		"http://x.test":      "http://x.test/a",
	} {
		t.Run(server, func(t *testing.T) {
			spec := `openapi: 3.0.0
info: {title: t, version: "1"}
servers:
  - url: ` + server + `
paths:
  /a:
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
			require.Equal(t, []string{expected}, got)
		})
	}
}
