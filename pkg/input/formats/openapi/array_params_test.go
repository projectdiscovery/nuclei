package openapi

import (
	"strings"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/input/formats"
	httpTypes "github.com/projectdiscovery/nuclei/v3/pkg/input/types"
	"github.com/stretchr/testify/require"
)

func TestArrayParameterValues(t *testing.T) {
	param := func(in, name, extra string) string {
		return "      parameters:\n      - {name: " + name + ", in: " + in + ", required: true, " + extra + ", schema: {type: array, items: {type: string, default: z}}}\n"
	}
	for _, test := range []struct {
		name, in, extra, path, query, header string
	}{
		{name: "query exploded", in: "query", extra: "style: form", path: "/a", query: "q=z"},
		{name: "query not exploded", in: "query", extra: "explode: false", path: "/a", query: "q=z"},
		{name: "header", in: "header", extra: "style: simple", path: "/a", header: "z"},
		{name: "path", in: "path", extra: "style: simple", path: "/a/z"},
	} {
		t.Run(test.name, func(t *testing.T) {
			pathTemplate := "/a"
			name := "q"
			if test.in == "path" {
				pathTemplate = "/a/{q}"
			}
			if test.in == "header" {
				name = "X-Items"
			}
			spec := "openapi: 3.0.0\ninfo: {title: t, version: \"1\"}\nservers: [{url: \"http://x.test\"}]\npaths:\n  " +
				pathTemplate + ":\n    get:\n" + param(test.in, name, test.extra) + "      responses: {\"200\": {description: ok}}\n"

			parser := New()
			parser.SetOptions(formats.InputFormatOptions{SkipFormatValidation: true})
			var gotPath, gotQuery, gotHeader string
			err := parser.Parse(strings.NewReader(spec), func(request *httpTypes.RequestResponse) bool {
				gotPath = request.URL.Path
				gotQuery = request.URL.RawQuery
				gotHeader, _ = request.Request.Headers.Get("X-Items")
				return false
			}, "spec.yaml")
			require.NoError(t, err)
			require.Equal(t, test.path, gotPath)
			require.Equal(t, test.query, gotQuery)
			require.Equal(t, test.header, gotHeader)
		})
	}
}
