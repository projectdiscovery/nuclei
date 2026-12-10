package openapi

import (
	"strings"
	"testing"

	httpTypes "github.com/projectdiscovery/nuclei/v3/pkg/input/types"
	"github.com/stretchr/testify/require"
)

func TestServerURLTrailingSlash(t *testing.T) {
	for _, c := range []struct{ server, key, expected string }{
		{"http://x.test/", "/a", "http://x.test/a"},
		{"http://x.test/api/", "/a", "http://x.test/api/a"},
		{"http://x.test/api", "/a", "http://x.test/api/a"},
		{"http://x.test", "/a", "http://x.test/a"},
		{"http://x.test/", "users", "http://x.test/users"},
		{"http://x.test/v1/", "users", "http://x.test/v1/users"},
		{"http://x.test/", "/", "http://x.test/"},
		{"http://x.test/api/", "/", "http://x.test/api/"},
	} {
		server, expected := c.server, c.expected
		t.Run(server+"|"+c.key, func(t *testing.T) {
			spec := `openapi: 3.0.0
info: {title: t, version: "1"}
servers:
  - url: ` + server + `
paths:
  "` + c.key + `":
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
