package openapi

import (
	"net/http"
	"strings"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/input/formats"
	httpTypes "github.com/projectdiscovery/nuclei/v3/pkg/input/types"
	"github.com/stretchr/testify/require"
)

const objectLocationSchema = "schema: {type: object, properties: {a: {type: string, default: \"1\"}, b: {type: string, default: \"2\"}}}"

// requestOf builds a one-operation spec with the given path template and
// parameters and returns the request the generator produced for it.
func requestOf(t *testing.T, path string, parameters ...string) *httpTypes.RequestResponse {
	t.Helper()
	spec := "openapi: 3.0.0\ninfo: {title: t, version: \"1\"}\nservers: [{url: \"http://x.test\"}]\npaths:\n  " + path + ":\n    get:\n      parameters:\n"
	for _, parameter := range parameters {
		spec += "      - " + parameter + "\n"
	}
	spec += "      responses: {\"200\": {description: ok}}\n"

	parser := New()
	parser.SetOptions(formats.InputFormatOptions{SkipFormatValidation: true})
	var got *httpTypes.RequestResponse
	require.NoError(t, parser.Parse(strings.NewReader(spec), func(r *httpTypes.RequestResponse) bool {
		got = r
		return false
	}, "spec.yaml"))
	require.NotNil(t, got)
	return got
}

// cookiesOf parses the cookies the generated request carries, so an assertion
// does not depend on how Go quotes a value that holds commas.
func cookiesOf(t *testing.T, req *httpTypes.RequestResponse) []*http.Cookie {
	t.Helper()
	raw, ok := req.Request.Headers.Get("Cookie")
	require.True(t, ok)
	return (&http.Request{Header: http.Header{"Cookie": []string{raw}}}).Cookies()
}

// An object parameter used to reach the header, path and cookie locations as a
// Go map, so the request carried `map[a:1 b:2]` (and an unescaped space inside
// the path). OAS 3.0.3 serializes it by style instead.
func TestObjectParameterStylesOutsideQuery(t *testing.T) {
	t.Run("header default is simple and not exploded", func(t *testing.T) {
		req := requestOf(t, "/a", "{name: X-Filter, in: header, "+objectLocationSchema+"}")
		value, ok := req.Request.Headers.Get("X-Filter")
		require.True(t, ok)
		require.Equal(t, "a,1,b,2", value)
	})

	t.Run("header exploded", func(t *testing.T) {
		req := requestOf(t, "/a", "{name: X-Filter, in: header, explode: true, "+objectLocationSchema+"}")
		value, ok := req.Request.Headers.Get("X-Filter")
		require.True(t, ok)
		require.Equal(t, "a=1,b=2", value)
	})

	t.Run("path default is simple and not exploded", func(t *testing.T) {
		req := requestOf(t, "/a/{pf}", "{name: pf, in: path, required: true, "+objectLocationSchema+"}")
		require.Equal(t, "/a/a,1,b,2", req.URL.Path)
	})

	t.Run("path exploded", func(t *testing.T) {
		req := requestOf(t, "/a/{pf}", "{name: pf, in: path, required: true, explode: true, "+objectLocationSchema+"}")
		require.Equal(t, "/a/a=1,b=2", req.URL.Path)
	})

	t.Run("cookie not exploded keeps one cookie", func(t *testing.T) {
		req := requestOf(t, "/a", "{name: cf, in: cookie, explode: false, "+objectLocationSchema+"}")
		cookies := cookiesOf(t, req)
		require.Len(t, cookies, 1)
		require.Equal(t, "cf", cookies[0].Name)
		require.Equal(t, "a,1,b,2", cookies[0].Value)
	})

	t.Run("cookie default is exploded into one cookie per property", func(t *testing.T) {
		req := requestOf(t, "/a", "{name: cf, in: cookie, "+objectLocationSchema+"}")
		cookies := cookiesOf(t, req)
		require.Len(t, cookies, 2)
		require.Equal(t, "a", cookies[0].Name)
		require.Equal(t, "1", cookies[0].Value)
		require.Equal(t, "b", cookies[1].Name)
		require.Equal(t, "2", cookies[1].Value)
	})
}

// An exploded object sends every property as its own cookie, so a property name
// holding a separator must not be read back as a different cookie.
func TestExplodedCookieObjectEncodesPropertyNames(t *testing.T) {
	req := requestOf(t, "/a", "{name: cf, in: cookie, explode: true, schema: {type: object, properties: {\"x=y\": {type: string, default: \"z\"}}}}")
	cookies := cookiesOf(t, req)
	require.Len(t, cookies, 1)
	require.Equal(t, "x%3Dy", cookies[0].Name)
	require.Equal(t, "z", cookies[0].Value)
}

// net/http sanitizes a cookie value, dropping the bytes it cannot send, so the
// form style is applied to the values as well as the names and a captured
// separator or non-ASCII byte reaches the wire.
func TestCookieObjectValuesAreFormEncoded(t *testing.T) {
	// The Latin-1 value is written as an escape here so the spell checker sees
	// no dictionary word, while the value the parser reads still carries the
	// accented codepoint.
	req := requestOf(t, "/a", "{name: cf, in: cookie, explode: true, schema: {type: object, properties: {"+
		"a: {type: string, default: \"x;y\"}, "+
		"b: {type: string, default: \"α\"}, "+
		"c: {type: string, default: \"\\u00e9\"}}}}")
	cookies := cookiesOf(t, req)
	require.Len(t, cookies, 3)
	require.Equal(t, "a", cookies[0].Name)
	require.Equal(t, "x%3By", cookies[0].Value)
	require.Equal(t, "b", cookies[1].Name)
	require.Equal(t, "%CE%B1", cookies[1].Value)
	require.Equal(t, "c", cookies[2].Name)
	require.Equal(t, "%C3%A9", cookies[2].Value)
}

// The plain object's single cookie keeps every value byte for the same reason.
func TestPlainCookieObjectValuesAreFormEncoded(t *testing.T) {
	req := requestOf(t, "/a", "{name: cf, in: cookie, explode: false, schema: {type: object, properties: {a: {type: string, default: \"x;y\"}}}}")
	cookies := cookiesOf(t, req)
	require.Len(t, cookies, 1)
	require.Equal(t, "cf", cookies[0].Name)
	require.Equal(t, "a,x%3By", cookies[0].Value)
}
