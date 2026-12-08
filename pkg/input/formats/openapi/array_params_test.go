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
		return "      parameters:\n      - {name: " + name + ", in: " + in + ", required: true, " + extra + ", schema: {type: array, items: {type: string}, default: [a, b]}}\n"
	}
	for _, test := range []struct {
		name, in, extra, path, query, header, cookie string
	}{
		{name: "query exploded", in: "query", extra: "style: form", path: "/a", query: "q=a&q=b"},
		{name: "query not exploded", in: "query", extra: "explode: false", path: "/a", query: "q=a%2Cb"},
		{name: "space delimited default", in: "query", extra: "style: spaceDelimited", path: "/a", query: "q=a+b"},
		{name: "pipe delimited", in: "query", extra: "style: pipeDelimited, explode: false", path: "/a", query: "q=a%7Cb"},
		{name: "header", in: "header", extra: "style: simple", path: "/a", header: "a,b"},
		{name: "path", in: "path", extra: "style: simple", path: "/a/a,b"},
		{name: "cookie", in: "cookie", extra: "style: form", path: "/a", cookie: "session=\"a,b\""},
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
			if test.in == "cookie" {
				name = "session"
			}
			spec := "openapi: 3.0.0\ninfo: {title: t, version: \"1\"}\nservers: [{url: \"http://x.test\"}]\npaths:\n  " +
				pathTemplate + ":\n    get:\n" + param(test.in, name, test.extra) + "      responses: {\"200\": {description: ok}}\n"

			parser := New()
			parser.SetOptions(formats.InputFormatOptions{SkipFormatValidation: true})
			var gotPath, gotQuery, gotHeader, gotCookie string
			err := parser.Parse(strings.NewReader(spec), func(request *httpTypes.RequestResponse) bool {
				gotPath = request.URL.Path
				gotQuery = request.URL.RawQuery
				gotHeader, _ = request.Request.Headers.Get("X-Items")
				gotCookie, _ = request.Request.Headers.Get("Cookie")
				return false
			}, "spec.yaml")
			require.NoError(t, err)
			require.Equal(t, test.path, gotPath)
			require.Equal(t, test.query, gotQuery)
			require.Equal(t, test.header, gotHeader)
			require.Equal(t, test.cookie, gotCookie)
		})
	}
}

func TestArrayParameterSeparators(t *testing.T) {
	for _, test := range []struct{ name, style, explode, query string }{
		{"form default", "form", "", "q=a&q=b"},
		{"no style default", "", "", "q=a&q=b"},
		{"form not exploded", "form", "explode: false", "q=a%2Cb"},
		{"space default", "spaceDelimited", "", "q=a+b"},
		{"space not exploded", "spaceDelimited", "explode: false", "q=a+b"},
		{"pipe default", "pipeDelimited", "", "q=a%7Cb"},
		{"pipe exploded", "pipeDelimited", "explode: true", "q=a&q=b"},
	} {
		t.Run(test.name, func(t *testing.T) {
			extra := ""
			if test.style != "" {
				extra += ", style: " + test.style
			}
			if test.explode != "" {
				extra += ", " + test.explode
			}
			spec := "openapi: 3.0.0\ninfo: {title: t, version: \"1\"}\nservers: [{url: \"http://x.test\"}]\npaths:\n  /a:\n    get:\n      parameters:\n      - {name: q, in: query, required: true" + extra + ", schema: {type: array, items: {type: string}, default: [a, b]}}\n      responses: {\"200\": {description: ok}}\n"
			parser := New()
			parser.SetOptions(formats.InputFormatOptions{SkipFormatValidation: true})
			var got string
			require.NoError(t, parser.Parse(strings.NewReader(spec), func(r *httpTypes.RequestResponse) bool {
				got = r.URL.RawQuery
				return false
			}, "spec.yaml"))
			require.Equal(t, test.query, got)
		})
	}
}

// An operation parameter overrides the path-item parameter of the same name
// and location. When the override is an exploded array, the overridden
// path-item value must not survive next to the array items.
func TestOperationArrayParameterOverridesPathItem(t *testing.T) {
	spec := "openapi: 3.0.0\ninfo: {title: t, version: \"1\"}\nservers: [{url: \"http://x.test\"}]\npaths:\n" +
		"  /a:\n" +
		"    parameters:\n" +
		"    - {name: q, in: query, required: true, schema: {type: string, default: base}}\n" +
		"    get:\n" +
		"      parameters:\n" +
		"      - {name: q, in: query, required: true, style: form, schema: {type: array, items: {type: string}, default: [a, b]}}\n" +
		"      responses: {\"200\": {description: ok}}\n"

	parser := New()
	parser.SetOptions(formats.InputFormatOptions{SkipFormatValidation: true})
	var gotQuery string
	err := parser.Parse(strings.NewReader(spec), func(request *httpTypes.RequestResponse) bool {
		gotQuery = request.URL.RawQuery
		return false
	}, "spec.yaml")
	require.NoError(t, err)
	require.Equal(t, "q=a&q=b", gotQuery)
}
