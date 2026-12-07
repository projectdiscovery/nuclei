package openapi

import (
	"net/http"
	"strings"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/input/formats"
	httpTypes "github.com/projectdiscovery/nuclei/v3/pkg/input/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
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
		{name: "space delimited default", in: "query", extra: "style: spaceDelimited", path: "/a", query: "q=z"},
		{name: "pipe delimited", in: "query", extra: "style: pipeDelimited, explode: false", path: "/a", query: "q=z"},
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

// Only query parameters get the array rendering. Header, path and cookie
// parameters keep the rendering they had before, whatever it looks like.
func TestArrayParameterRenderingUnchangedOutsideQuery(t *testing.T) {
	want := types.ToString([]interface{}{"a", "b"})
	spec := "openapi: 3.0.0\ninfo: {title: t, version: \"1\"}\nservers: [{url: \"http://x.test\"}]\npaths:\n  /a/{p}:\n    get:\n      parameters:\n" +
		"      - {name: p, in: path, required: true, schema: {type: array, items: {type: string}, default: [a, b]}}\n" +
		"      - {name: X-Items, in: header, required: true, schema: {type: array, items: {type: string}, default: [a, b]}}\n" +
		"      - {name: c, in: cookie, required: true, schema: {type: array, items: {type: string}, default: [a, b]}}\n" +
		"      responses: {\"200\": {description: ok}}\n"

	parser := New()
	parser.SetOptions(formats.InputFormatOptions{SkipFormatValidation: true})
	var gotPath, gotHeader, gotCookie string
	require.NoError(t, parser.Parse(strings.NewReader(spec), func(r *httpTypes.RequestResponse) bool {
		gotPath = r.URL.Path
		gotHeader, _ = r.Request.Headers.Get("X-Items")
		gotCookie, _ = r.Request.Headers.Get("Cookie")
		return false
	}, "spec.yaml"))
	require.Equal(t, "/a/"+want, gotPath)
	require.Equal(t, want, gotHeader)
	require.Contains(t, gotCookie, (&http.Cookie{Name: "c", Value: want}).String())
}
