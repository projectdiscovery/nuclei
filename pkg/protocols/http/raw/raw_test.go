package raw

import (
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/authprovider/authx"
	urlutil "github.com/projectdiscovery/utils/url"
	"github.com/stretchr/testify/require"
)

func TestApplyAuthStrategy_QueryAuth_PersistsParams(t *testing.T) {
	r := &Request{
		FullURL: "https://example.com/api/resource",
		Headers: map[string]string{},
	}
	strategy := authx.NewQueryAuthStrategy(&authx.Secret{
		Type: "query",
		Params: []authx.KV{
			{Key: "api_key", Value: "s3cret"},
			{Key: "tenant", Value: "acme"},
		},
	})
	r.ApplyAuthStrategy(strategy)

	parsed, err := urlutil.Parse(r.FullURL)
	require.NoError(t, err, "fixed URL must parse")
	require.Equal(t, "s3cret", parsed.Params.Get("api_key"), "QueryAuthStrategy must persist api_key on r.FullURL")
	require.Equal(t, "acme", parsed.Params.Get("tenant"), "QueryAuthStrategy must persist tenant on r.FullURL")
}

func TestApplyAuthStrategy_QueryAuth_PreservesExistingParams(t *testing.T) {
	r := &Request{
		FullURL: "https://example.com/api/resource?foo=bar&baz=qux",
		Headers: map[string]string{},
	}
	strategy := authx.NewQueryAuthStrategy(&authx.Secret{
		Type: "query",
		Params: []authx.KV{
			{Key: "api_key", Value: "s3cret"},
		},
	})
	r.ApplyAuthStrategy(strategy)

	parsed, err := urlutil.Parse(r.FullURL)
	require.NoError(t, err, "result URL must parse")
	require.Equal(t, "bar", parsed.Params.Get("foo"), "pre-existing foo param must be preserved")
	require.Equal(t, "qux", parsed.Params.Get("baz"), "pre-existing baz param must be preserved")
	require.Equal(t, "s3cret", parsed.Params.Get("api_key"), "auth param must be added alongside existing params")
}

func TestApplyAuthStrategy_QueryAuth_InvalidURLLeavesFullURLUnchanged(t *testing.T) {
	// invalid percent-encoding causes urlutil.Parse to fail; the function logs and returns.
	const badURL = "http://example.com/%zz"
	r := &Request{
		FullURL: badURL,
		Headers: map[string]string{},
	}
	strategy := authx.NewQueryAuthStrategy(&authx.Secret{
		Type: "query",
		Params: []authx.KV{
			{Key: "api_key", Value: "s3cret"},
		},
	})
	r.ApplyAuthStrategy(strategy)

	require.Equal(t, badURL, r.FullURL, "FullURL must not be rewritten when parsing fails")
}

func TestApplyAuthStrategy_NilStrategyIsNoOp(t *testing.T) {
	r := &Request{
		FullURL: "https://example.com/api/resource",
		Headers: map[string]string{"X-Existing": "1"},
	}
	require.NotPanics(t, func() { r.ApplyAuthStrategy(nil) }, "nil strategy must not panic")
	require.Equal(t, "https://example.com/api/resource", r.FullURL, "nil strategy must not mutate FullURL")
	require.Equal(t, map[string]string{"X-Existing": "1"}, r.Headers, "nil strategy must not mutate headers")
}

func TestApplyAuthStrategy_CookiesAuth(t *testing.T) {
	strategy := authx.NewCookiesAuthStrategy(&authx.Secret{
		Type: "cookie",
		Cookies: []authx.Cookie{
			{Key: "sessionid", Value: "abc"},
			{Key: "csrf", Value: "xyz"},
		},
	})

	t.Run("no-existing-cookie-header", func(t *testing.T) {
		r := &Request{Headers: map[string]string{}}
		r.ApplyAuthStrategy(strategy)
		require.Equal(t, "sessionid=abc; csrf=xyz; ", r.Headers["Cookie"], "Cookie header must be built from auth cookies")
	})

	t.Run("appends-to-existing-cookie-header", func(t *testing.T) {
		r := &Request{Headers: map[string]string{"Cookie": "foo=bar"}}
		r.ApplyAuthStrategy(strategy)
		require.Equal(t, "foo=bar; sessionid=abc; csrf=xyz; ", r.Headers["Cookie"], "existing cookies must be preserved and joined")
	})

	t.Run("trims-trailing-semicolon-from-existing", func(t *testing.T) {
		r := &Request{Headers: map[string]string{"Cookie": "foo=bar; "}}
		r.ApplyAuthStrategy(strategy)
		require.Equal(t, "foo=bar; sessionid=abc; csrf=xyz; ", r.Headers["Cookie"], "trailing semicolon on existing Cookie must be normalized")
	})
}

func TestApplyAuthStrategy_CookiesAuthReplacesSameName(t *testing.T) {
	strategy := authx.NewCookiesAuthStrategy(&authx.Secret{
		Type: "cookie",
		Cookies: []authx.Cookie{
			{Key: "session", Value: "new"},
			{Key: "token", Value: "tok"},
		},
	})

	for _, key := range []string{"Cookie", "cookie", "COOKIE"} {
		t.Run(key, func(t *testing.T) {
			req := &Request{Headers: map[string]string{key: `session=old; other=1; token=old; data={"a":1}`}}
			req.ApplyAuthStrategy(strategy)

			require.Equal(t, `other=1; data={"a":1}; session=new; token=tok; `, req.Headers[key])
		})
	}
}

func TestApplyAuthStrategy_HeadersAuth(t *testing.T) {
	strategy := authx.NewHeadersAuthStrategy(&authx.Secret{
		Type: "header",
		Headers: []authx.KV{
			{Key: "X-Api-Key", Value: "s3cret"},
			{Key: "X-Tenant", Value: "acme"},
		},
	})

	t.Run("adds-new-headers", func(t *testing.T) {
		r := &Request{Headers: map[string]string{}}
		r.ApplyAuthStrategy(strategy)
		require.Equal(t, "s3cret", r.Headers["X-Api-Key"], "X-Api-Key must be set")
		require.Equal(t, "acme", r.Headers["X-Tenant"], "X-Tenant must be set")
	})

	t.Run("overrides-existing-header", func(t *testing.T) {
		r := &Request{Headers: map[string]string{"X-Api-Key": "stale"}}
		r.ApplyAuthStrategy(strategy)
		require.Equal(t, "s3cret", r.Headers["X-Api-Key"], "auth strategy must override an existing header with same key")
	})
}

func TestApplyAuthStrategy_BearerTokenAuth(t *testing.T) {
	strategy := authx.NewBearerTokenAuthStrategy(&authx.Secret{
		Type:  "bearer",
		Token: "tok-123",
	})

	t.Run("sets-authorization", func(t *testing.T) {
		r := &Request{Headers: map[string]string{}}
		r.ApplyAuthStrategy(strategy)
		require.Equal(t, "Bearer tok-123", r.Headers["Authorization"], "Authorization must be set to Bearer <token>")
	})

	t.Run("overrides-existing-authorization", func(t *testing.T) {
		r := &Request{Headers: map[string]string{"Authorization": "Basic stale"}}
		r.ApplyAuthStrategy(strategy)
		require.Equal(t, "Bearer tok-123", r.Headers["Authorization"], "Bearer must override an existing Authorization header")
	})
}

func TestApplyAuthStrategy_BasicAuth(t *testing.T) {
	strategy := authx.NewBasicAuthStrategy(&authx.Secret{
		Type:     "basic",
		Username: "admin",
		Password: "p@ss:word",
	})

	r := &Request{Headers: map[string]string{}}
	r.ApplyAuthStrategy(strategy)

	expected := "Basic " + base64.StdEncoding.EncodeToString([]byte("admin:p@ss:word"))
	require.Equal(t, expected, r.Headers["Authorization"], "Authorization must be set to Basic <base64(user:pass)>")
}

func TestTryFillCustomHeaders_BufferDetached(t *testing.T) {
	r := &Request{
		UnsafeRawBytes: []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\nBody"),
	}
	// first fill
	err := r.TryFillCustomHeaders([]string{"X-Test: 1"})
	require.NoError(t, err, "unexpected error on first call")
	prev := r.UnsafeRawBytes
	prevStr := string(prev) // content snapshot
	err = r.TryFillCustomHeaders([]string{"X-Another: 2"})
	require.NoError(t, err, "unexpected error on second call")
	require.Equal(t, prevStr, string(prev), "first slice mutated after second call; buffer not detached")
	require.NotEqual(t, prevStr, string(r.UnsafeRawBytes), "request bytes did not change after second call")
}

func TestParseRawRequestWithPort(t *testing.T) {
	request, err := Parse(`GET /gg/phpinfo.php HTTP/1.1
Host: {{Hostname}}:123
Origin: {{BaseURL}}
Connection: close
User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_4) AppleWebKit/537.36 (KHTML, like Gecko)
Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,image/apng,*/*;q=0.8
Accept-Language: en-US,en;q=0.9`, parseURL(t, "https://example.com:8080"), false, false)
	require.Nil(t, err, "could not parse GET request")
	require.Equal(t, "https://example.com:8080/gg/phpinfo.php", request.FullURL, "Could not parse request url correctly")
	require.Equal(t, "/gg/phpinfo.php", request.Path, "Could not parse request path correctly")

	t.Run("path-suffix", func(t *testing.T) {
		request, err := Parse(`GET /hello HTTP/1.1
Host: {{Hostname}}`, parseURL(t, "https://example.com:8080/test"), false, false)
		require.Nil(t, err, "could not parse GET request")
		require.Equal(t, "https://example.com:8080/test/hello", request.FullURL, "Could not parse request url correctly")
	})

	t.Run("query-values", func(t *testing.T) {
		request, err := Parse(`GET ?username=test&password=test HTTP/1.1
Host: {{Hostname}}:123`, parseURL(t, "https://example.com:8080/test"), false, false)
		require.Nil(t, err, "could not parse GET request")
		// url.values are sorted to avoid randomness of using maps
		require.Equal(t, "https://example.com:8080/test?username=test&password=test", request.FullURL, "Could not parse request url correctly")

		request, err = Parse(`GET ?username=test&password=test HTTP/1.1
Host: {{Hostname}}:123`, parseURL(t, "https://example.com:8080/test/"), false, false)
		require.Nil(t, err, "could not parse GET request")
		require.Equal(t, "https://example.com:8080/test/?username=test&password=test", request.FullURL, "Could not parse request url correctly")

		request, err = Parse(`GET /?username=test&password=test HTTP/1.1
		Host: {{Hostname}}:123`, parseURL(t, "https://example.com:8080/test/"), false, false)
		require.Nil(t, err, "could not parse GET request")
		require.Equal(t, "https://example.com:8080/test/?username=test&password=test", request.FullURL, "Could not parse request url correctly")
	})
}

func TestParseRawRequest(t *testing.T) {
	request, err := Parse(`GET /manager/html HTTP/1.1
Host: {{Hostname}}
Authorization: Basic {{base64('username:password')}}
User-Agent: Mozilla/5.0 (Windows NT 6.1; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/55.0
Accept-Language: en-US,en;q=0.9
Connection: close`, parseURL(t, "https://test.com"), false, false)
	require.Nil(t, err, "could not parse GET request")
	require.Equal(t, "GET", request.Method, "Could not parse GET method request correctly")
	require.Equal(t, "/manager/html", request.Path, "Could not parse request path correctly")

	request, err = Parse(`POST /login HTTP/1.1
Host: {{Hostname}}
Content-Type: application/x-www-form-urlencoded
Connection: close

username=admin&password=login`, parseURL(t, "https://test.com"), false, false)
	require.Nil(t, err, "could not parse POST request")
	require.Equal(t, "POST", request.Method, "Could not parse POST method request correctly")
	require.Equal(t, "username=admin&password=login", request.Data, "Could not parse request data correctly")
}

// A self-contained request with a relative target takes its authority from
// the Host header whatever its spelling.
func TestParseRawRequestRelativeTargetHostIsCaseInsensitive(t *testing.T) {
	for _, spelling := range []string{"Host", "host", "HOST"} {
		t.Run(spelling, func(t *testing.T) {
			request, err := ParseRawRequest("GET /admin HTTP/1.1\r\n"+spelling+": example.com\r\n\r\n", false)
			require.NoError(t, err)
			require.Equal(t, "http://example.com/admin", request.FullURL)
		})
	}
}

// With several spellings of Host the same one is chosen every time: the exact
// "Host" spelling, otherwise the lowest key in byte order.
func TestHostHeaderIsDeterministic(t *testing.T) {
	request := &Request{Headers: map[string]string{"host": "b.test", "Host": "a.test", "HOST": "c.test"}}
	for range 50 {
		host, ok := request.HostHeader()
		require.True(t, ok)
		require.Equal(t, "a.test", host)
	}

	request = &Request{Headers: map[string]string{"host": "b.test", "HOST": "c.test", "hOST": "d.test"}}
	for range 50 {
		host, ok := request.HostHeader()
		require.True(t, ok)
		require.Equal(t, "c.test", host)
	}

	_, ok := (&Request{Headers: map[string]string{"X-Host": "a.test"}}).HostHeader()
	require.False(t, ok)
}

func TestParseRawRequestVersionlessRequestLine(t *testing.T) {
	// A two-field request line omits the path, so the second field is the
	// version. Testing it with a substring match also claimed any path that
	// happens to contain "HTTP", and the path was dropped.
	request, err := ParseRawRequest("GET /HTTPProxy\r\nHost: example.com\r\n\r\n", true)
	require.Nil(t, err, "could not parse request")
	require.Equal(t, "/HTTPProxy", request.Path, "a path containing HTTP is not a version token")

	request, err = ParseRawRequest("GET /api/HTTPHandler\r\nHost: example.com\r\n\r\n", true)
	require.Nil(t, err, "could not parse request")
	require.Equal(t, "/api/HTTPHandler", request.Path, "a path containing HTTP is not a version token")

	// The case the branch exists for still works. ParseRawRequest is for
	// self-contained templates and rejects an empty path, so this one is read
	// at the layer where the behaviour lives.
	raw, err := readRawRequest("GET HTTP/1.1\r\nHost: example.com\r\n\r\n", true)
	require.Nil(t, err, "could not read request")
	require.Equal(t, "GET", raw.Method, "Could not parse method correctly")
	require.Empty(t, raw.Path, "a request line carrying only a version leaves the path to the input URL")
}

func TestParseRawRequestHeaderWithoutColon(t *testing.T) {
	request, err := ParseRawRequest("GET /admin HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer s3cr3t\r\nX-Forwarded-For\r\n\r\n", false)
	require.Nil(t, err, "could not parse request")
	require.Equal(t, "Bearer s3cr3t", request.Headers["Authorization"], "the header before the malformed one should keep its value")
	require.Empty(t, request.Headers["X-Forwarded-For"], "a header line without a colon should not inherit the previous value")

	// A malformed line in the middle should not disturb the header after it.
	request, err = ParseRawRequest("GET / HTTP/1.1\r\nHost: example.com\r\nX-Junk\r\nAccept: */*\r\n\r\n", false)
	require.Nil(t, err, "could not parse request")
	require.Empty(t, request.Headers["X-Junk"], "a header line without a colon should not inherit the previous value")
	require.Equal(t, "*/*", request.Headers["Accept"], "the header after the malformed one should be parsed normally")
}

func TestParseRawRequestHeaderBlockEndingAtEOF(t *testing.T) {
	// The header block ends at EOF with no blank line after the last header.
	// The empty read used to fall through and be stored as a header named "",
	// which rawhttp writes as a bare CRLF, ending the header block early and
	// pushing every header after it into the body.
	request, err := ParseRawRequest("GET /admin HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer s3cr3t\r\n", false)
	require.Nil(t, err, "could not parse request")
	require.NotContains(t, request.Headers, "", "an empty line at EOF should not become a header")
	require.Len(t, request.Headers, 2, "only the two real headers belong in the map")
	require.Equal(t, "example.com", request.Headers["Host"], "Could not parse host correctly")
	require.Equal(t, "Bearer s3cr3t", request.Headers["Authorization"], "Could not parse authorization correctly")
}

func TestParseUnsafeRequestWithPath(t *testing.T) {
	request, err := Parse(`GET /manager/html HTTP/1.1
Host: {{Hostname}}
Authorization: Basic {{base64('username:password')}}
User-Agent: Mozilla/5.0 (Windows NT 6.1; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/55.0
Accept-Language: en-US,en;q=0.9
Connection: close`, parseURL(t, "https://test.com/test/"), true, false)
	require.Nil(t, err, "could not parse unsafe request")
	require.Contains(t, string(request.UnsafeRawBytes), "GET /test/manager/html", "Could not parse unsafe method request path correctly")

	request, err = Parse(`GET ?a=b HTTP/1.1
	Host: {{Hostname}}
	Origin: {{BaseURL}}`, parseURL(t, "https://test.com/test.js"), true, false)
	require.Nil(t, err, "could not parse unsafe request")
	require.Contains(t, string(request.UnsafeRawBytes), "GET /test.js?a=b", "Could not parse unsafe method request path correctly")
}

func TestParseUnsafeRequestStripsLeadingAnnotations(t *testing.T) {
	request, err := Parse(`@Host: honey.scanme.sh
GET /foo HTTP/1.1
Host: {{Hostname}}
Connection: close`, parseURL(t, "http://scanme.sh"), true, false)
	require.Nil(t, err, "could not parse unsafe request with annotation")
	require.Contains(t, string(request.UnsafeRawBytes), "GET /foo HTTP/1.1", "unsafe request line should be preserved")
	require.NotContains(t, string(request.UnsafeRawBytes), "@Host:", "annotation lines must not be present in unsafe raw bytes")
}

func TestSplitAnnotations(t *testing.T) {
	tests := []struct {
		name        string
		request     string
		annotations string
	}{
		{name: "empty"},
		{name: "no annotations", request: "GET / HTTP/1.1\r\nHost: a\r\n\r\n"},
		{
			name:        "leading annotations",
			request:     "@Host: b\r\n@timeout: 5s\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n",
			annotations: "@Host: b\r\n@timeout: 5s\r\n",
		},
		{
			name:        "annotation lines after the request line",
			request:     "@once\nPOST / HTTP/1.1\n@Host: c\n\nhello\n@Host: d\n",
			annotations: "@once\n",
		},
		{
			name:        "annotations without a request line",
			request:     "@Host: b\n@once",
			annotations: "@Host: b\n@once",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			annotations, rest := SplitAnnotations(tt.request)
			require.Equal(t, tt.annotations, annotations)
			require.Equal(t, tt.request, annotations+rest)
		})
	}
}

func TestParseUnsafeRequestKeepsAnnotationLinesInBody(t *testing.T) {
	const (
		head = "POST /foo HTTP/1.1\nHost: {{Hostname}}\n\n"
		body = "hello\n@Host: decoy.example\n"
	)
	request, err := Parse("@Host: honey.scanme.sh\n"+head+body, parseURL(t, "http://scanme.sh"), true, false)
	require.NoError(t, err)
	require.Equal(t, head+body, string(request.UnsafeRawBytes))
	require.Equal(t, body, request.Data)
}

func TestTryFillCustomHeaders(t *testing.T) {
	testValue := "GET /manager/html HTTP/1.1\r\nHost: Test\r\n"
	expected := "GET /test/manager/html HTTP/1.1\r\nHost: Test\r\ntest: test\r\n"
	request, err := Parse(testValue, parseURL(t, "https://test.com/test/"), true, false)
	require.Nil(t, err, "could not parse unsafe request")
	err = request.TryFillCustomHeaders([]string{"test: test"})
	require.Nil(t, err, "could not add custom headers")
	require.Equal(t, expected, string(request.UnsafeRawBytes), "actual value and expected value are different")
}

func TestDisableMergePath(t *testing.T) {
	request, err := Parse(` GET /api/v1/id=123 HTTP/1.1
	Host: {{Hostname}}`, parseURL(t, "https://example.com/api/v1/user"), false, true)
	require.Nil(t, err, "could not parse GET request with disable merge path")
	require.Equal(t, "https://example.com/api/v1/id=123", request.FullURL, "Could not parse request url with disable merge path correctly")

	request, err = Parse(` GET /api/v1/id=123 HTTP/1.1
	Host: {{Hostname}}`, parseURL(t, "https://example.com/api/v1/user"), false, false)
	require.Nil(t, err, "could not parse GET request with merge path")
	require.Equal(t, "https://example.com/api/v1/user/api/v1/id=123", request.FullURL, "Could not parse request url with merge path correctly")

}

func TestUnsafeWithFullURL(t *testing.T) {
	// The relative path is used internally, but unsafe raw bytes remain unchanged.
	request, err := Parse(`GET http://127.0.0.1/foo HTTP/1.1
Host: {{Hostname}}
User-Agent: Mozilla/5.0
Connection: close`, parseURL(t, "http://httpbin.org/bar"), true, true)
	require.Nil(t, err, "could not parse unsafe request with full URL")
	require.Equal(t, "/foo", request.Path, "Could not extract relative path from full URL in unsafe mode")
	require.Contains(t, string(request.UnsafeRawBytes), "GET http://127.0.0.1/foo HTTP/1.1", "unsafe request line must preserve the full URL")
}

func TestUnsafeWithFullURLWithoutPath(t *testing.T) {
	const requestLine = "GET http://127.0.0.1:22 HTTP/1.1"
	request, err := Parse(requestLine+"\nHost: {{Hostname}}", parseURL(t, "http://httpbin.org"), true, false)
	require.NoError(t, err, "could not parse unsafe request with a pathless full URL")
	require.Contains(t, string(request.UnsafeRawBytes), requestLine, "unsafe request line must preserve the pathless full URL")
}

func TestUnsafeWithFullURLIgnoresInputPath(t *testing.T) {
	// The absolute request target supplies the path in unsafe mode.
	request, err := Parse(`GET http://127.0.0.1/foo HTTP/1.1
Host: {{Hostname}}
User-Agent: Mozilla/5.0
Connection: close`, parseURL(t, "http://httpbin.org/bar"), true, false)
	require.Nil(t, err, "could not parse unsafe request with a full URL and input path")
	require.Equal(t, "/foo", request.Path, "input path must not merge with an absolute request target")
	require.Contains(t, string(request.UnsafeRawBytes), "GET http://127.0.0.1/foo HTTP/1.1", "unsafe request line must preserve the full URL")
}

func TestUnsafeWithMixedCaseFullURL(t *testing.T) {
	request, err := Parse(`GET hTtP://127.0.0.1/foo HTTP/1.1
Host: {{Hostname}}
Connection: close`, parseURL(t, "http://httpbin.org/bar"), true, false)
	require.NoError(t, err, "could not parse unsafe request with a mixed-case full URL")
	require.Equal(t, "/foo", request.Path, "could not extract the relative path from a mixed-case full URL")
	require.Contains(t, string(request.UnsafeRawBytes), "GET hTtP://127.0.0.1/foo HTTP/1.1", "unsafe request line must preserve the mixed-case full URL")
}

func TestUnsafeWithFullURLAndQueryParams(t *testing.T) {
	// Query parameters are available internally without changing unsafe raw bytes.
	request, err := Parse(`GET http://127.0.0.1/foo?id=123&name=test HTTP/1.1
Host: {{Hostname}}
User-Agent: Mozilla/5.0
Connection: close`, parseURL(t, "http://httpbin.org/bar"), true, true)
	require.Nil(t, err, "could not parse unsafe request with full URL and query params")
	require.Equal(t, "/foo?id=123&name=test", request.Path, "Could not extract relative path with query params from full URL in unsafe mode")
	require.Contains(t, string(request.UnsafeRawBytes), "GET http://127.0.0.1/foo?id=123&name=test HTTP/1.1", "unsafe request line must preserve the full URL")
}

func TestUnsafeWithHTTPSFullURL(t *testing.T) {
	// HTTPS absolute request targets follow the same raw-byte rule.
	request, err := Parse(`GET https://secure.example.com/api/v1/users HTTP/1.1
Host: {{Hostname}}
Authorization: Bearer token123
Connection: close`, parseURL(t, "https://target.com/test"), true, true)
	require.Nil(t, err, "could not parse unsafe request with HTTPS full URL")
	require.Equal(t, "/api/v1/users", request.Path, "Could not extract relative path from HTTPS full URL in unsafe mode")
	require.Contains(t, string(request.UnsafeRawBytes), "GET https://secure.example.com/api/v1/users HTTP/1.1", "unsafe request line must preserve the full URL")
}

func TestUnsafeWithFullURLRootPath(t *testing.T) {
	// Test unsafe mode with full URL pointing to root path.
	request, err := Parse(`GET http://example.com/ HTTP/1.1
Host: {{Hostname}}
Connection: close`, parseURL(t, "http://target.com/api"), true, true)
	require.Nil(t, err, "could not parse unsafe request with full URL root path")
	require.Equal(t, "/", request.Path, "absolute root path must remain unchanged when path automerge is disabled")
	require.Contains(t, string(request.UnsafeRawBytes), "GET http://example.com/ HTTP/1.1", "unsafe request line must preserve the full URL")

	// Test with disable-path-automerge=false.
	request, err = Parse(`GET http://example.com/ HTTP/1.1
Host: {{Hostname}}
Connection: close`, parseURL(t, "http://target.com/api"), true, false)
	require.Nil(t, err, "could not parse unsafe request with a full URL root path and path automerge enabled")
	require.Equal(t, "/", request.Path, "absolute root path must remain unchanged when path automerge is enabled")
	require.Contains(t, string(request.UnsafeRawBytes), "GET http://example.com/ HTTP/1.1", "unsafe request line must preserve the full URL")
}

func TestSafeWithFullURL(t *testing.T) {
	// Verify that safe mode still works correctly with full URLs (existing behavior)
	request, err := Parse(`GET http://example.com/api/users HTTP/1.1
Host: {{Hostname}}
Connection: close`, parseURL(t, "http://target.com/v1"), false, true)
	require.Nil(t, err, "could not parse safe request with full URL")
	require.Equal(t, "/api/users", request.Path, "Could not extract path from full URL in safe mode")
	require.Equal(t, "http://target.com/api/users", request.FullURL, "Could not build correct FullURL in safe mode")
}

func TestSafeWithSingleLabelFullURL(t *testing.T) {
	request, err := Parse(`GET http://intranet/foo HTTP/1.1
Host: {{Hostname}}
Connection: close`, parseURL(t, "http://target.com/bar"), false, true)
	require.NoError(t, err, "could not parse safe request with a single-label full URL")
	require.Equal(t, "/foo", request.Path, "could not extract the path from a single-label full URL")
	require.Equal(t, "http://target.com/foo", request.FullURL, "single-label request target host must not replace the scan target")
}

func parseURL(t *testing.T, inputurl string) *urlutil.URL {
	urlx, err := urlutil.Parse(inputurl)
	if err != nil {
		t.Fatalf("failed to parse url %v", urlx)
	}
	return urlx
}

func TestUnsafeRequestLineWithoutPathIsKept(t *testing.T) {
	const request = "GET\r\nHost: example.com\r\n\r\n"

	var req *Request
	require.NotPanics(t, func() {
		var err error
		req, err = Parse(request, parseURL(t, "https://example.com"), true, false)
		require.NoError(t, err)
	})
	require.Equal(t, "GET", req.Method)
	require.Equal(t, "", req.Path)
	require.Equal(t, request, string(req.UnsafeRawBytes))

	_, err := Parse(request, parseURL(t, "https://example.com"), false, false)
	require.Error(t, err, "a safe request must still need a full request line")
}

func TestApplyAuthStrategyReplacesHeadersHoweverCased(t *testing.T) {
	t.Run("headers-strategy", func(t *testing.T) {
		req := &Request{Headers: map[string]string{"x-api-key": "old"}}
		strategy := authx.NewHeadersAuthStrategy(&authx.Secret{Headers: []authx.KV{{Key: "X-API-Key", Value: "new"}}})
		req.ApplyAuthStrategy(strategy)
		require.Len(t, req.Headers, 1, "the secret header must replace the template's %q, not add a differently-cased twin", "x-api-key")
		require.Equal(t, map[string]string{"X-API-Key": "new"}, req.Headers, "the secret's casing is kept")
	})
	t.Run("bearer-strategy", func(t *testing.T) {
		req := &Request{Headers: map[string]string{"authorization": "Basic b2xk"}}
		strategy := authx.NewBearerTokenAuthStrategy(&authx.Secret{Token: "tok"})
		req.ApplyAuthStrategy(strategy)
		require.Equal(t, map[string]string{"Authorization": "Bearer tok"}, req.Headers)
	})
}

func TestApplyAuthStrategyCollapsesMultipleAuthorizationCasings(t *testing.T) {
	// A raw template carrying the same header under two spellings must end
	// with exactly one Authorization entry holding the strategy's value;
	// keeping any twin sends both on the wire.
	req := &Request{Headers: map[string]string{
		"authorization": "Basic b2xk",
		"Authorization": "Bearer stale",
		"X-Other":       "keep",
	}}
	strategy := authx.NewBasicAuthStrategy(&authx.Secret{Username: "u", Password: "p"})
	req.ApplyAuthStrategy(strategy)

	var authValues []string
	for k, v := range req.Headers {
		if strings.EqualFold(k, "Authorization") {
			authValues = append(authValues, v)
		}
	}
	require.Len(t, authValues, 1, "only one Authorization entry may survive")
	require.Equal(t, "Basic dTpw", authValues[0])
	require.Equal(t, "keep", req.Headers["X-Other"])
}

// The raw and the non-raw path must leave the same header key behind: the
// casing of the secret, with the casing of the template's header gone.
func TestApplyAuthStrategyKeyCasingMatchesNonRawPath(t *testing.T) {
	tests := []struct {
		name     string
		strategy authx.AuthStrategy
		stale    string
		wantKey  string
	}{
		{"headers", authx.NewHeadersAuthStrategy(&authx.Secret{Headers: []authx.KV{{Key: "X-API-Key", Value: "new"}}}), "x-api-key", "X-API-Key"},
		{"headers-lower-secret", authx.NewHeadersAuthStrategy(&authx.Secret{Headers: []authx.KV{{Key: "x-api-key", Value: "new"}}}), "X-API-KEY", "x-api-key"},
		{"bearer", authx.NewBearerTokenAuthStrategy(&authx.Secret{Token: "tok"}), "authorization", "Authorization"},
		{"basic", authx.NewBasicAuthStrategy(&authx.Secret{Username: "u", Password: "p"}), "AUTHORIZATION", "Authorization"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rawReq := &Request{Headers: map[string]string{tc.stale: "stale"}}
			rawReq.ApplyAuthStrategy(tc.strategy)

			httpReq, err := http.NewRequest(http.MethodGet, "https://example.com", nil)
			require.NoError(t, err)
			httpReq.Header[tc.stale] = []string{"stale"}
			tc.strategy.Apply(httpReq)

			var rawKeys, httpKeys []string
			for k := range rawReq.Headers {
				rawKeys = append(rawKeys, k)
			}
			for k := range httpReq.Header {
				httpKeys = append(httpKeys, k)
			}
			require.Equal(t, []string{tc.wantKey}, httpKeys, "the non-raw path keeps the casing of the secret")
			require.Equal(t, httpKeys, rawKeys, "the raw path keeps the same casing as the non-raw path")
		})
	}
}

func TestParseMultipartContentTypeCaseInsensitive(t *testing.T) {
	body := "--abc\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\nval\r\n--abc--\r\n"

	cases := map[string]string{
		"canonical header":    "Content-Type: multipart/form-data; boundary=abc",
		"lowercase header":    "content-type: multipart/form-data; boundary=abc",
		"mixed case header":   "Content-type: multipart/form-data; boundary=abc",
		"uppercase mediatype": "Content-Type: MULTIPART/FORM-DATA; boundary=abc",
	}
	for name, header := range cases {
		t.Run(name, func(t *testing.T) {
			request, err := Parse("POST /upload HTTP/1.1\r\nHost: x\r\n"+header+"\r\n\r\n"+body, parseURL(t, "http://example.com/"), false, false)
			require.NoError(t, err)
			require.Equal(t, body, request.Data, "multipart body must keep its trailing CRLF whatever the header case")
		})
	}
}

func TestTryFillCustomHeadersLineAnchored(t *testing.T) {
	t.Run("after host not x-forwarded-host", func(t *testing.T) {
		r := &Request{
			UnsafeRawBytes: []byte("GET / HTTP/1.1\r\nX-Forwarded-Host: a\r\nHost: example.com\r\n\r\n"),
		}
		require.NoError(t, r.TryFillCustomHeaders([]string{"X-Test: 1"}))
		require.Equal(t, "GET / HTTP/1.1\r\nX-Forwarded-Host: a\r\nHost: example.com\r\nX-Test: 1\r\n\r\n", string(r.UnsafeRawBytes))
	})

	t.Run("absolute-form target with host: in it", func(t *testing.T) {
		r := &Request{
			UnsafeRawBytes: []byte("GET http://myhost:8080/x HTTP/1.1\r\nHost: myhost:8080\r\n\r\n"),
		}
		require.NoError(t, r.TryFillCustomHeaders([]string{"X-Test: 1"}))
		require.Equal(t, "GET http://myhost:8080/x HTTP/1.1\r\nHost: myhost:8080\r\nX-Test: 1\r\n\r\n", string(r.UnsafeRawBytes))
	})

	t.Run("bare LF endings", func(t *testing.T) {
		r := &Request{
			UnsafeRawBytes: []byte("GET / HTTP/1.1\nHost: example.com\n\n"),
		}
		require.NoError(t, r.TryFillCustomHeaders([]string{"X-Test: 1"}))
		require.Equal(t, "GET / HTTP/1.1\nHost: example.com\nX-Test: 1\n\n", string(r.UnsafeRawBytes))
	})

	t.Run("host: in the body only", func(t *testing.T) {
		r := &Request{
			UnsafeRawBytes: []byte("POST /x HTTP/1.1\r\nHost: example.com\r\nContent-Length: 10\r\n\r\na: 1\r\nhost: z\r\n"),
		}
		require.NoError(t, r.TryFillCustomHeaders([]string{"X-Test: 1"}))
		require.Equal(t, "POST /x HTTP/1.1\r\nHost: example.com\r\nX-Test: 1\r\nContent-Length: 10\r\n\r\na: 1\r\nhost: z\r\n", string(r.UnsafeRawBytes))
	})

	t.Run("no host header", func(t *testing.T) {
		r := &Request{
			UnsafeRawBytes: []byte("GET / HTTP/1.1\r\nX-Test: 1\r\n\r\n"),
		}
		require.Error(t, r.TryFillCustomHeaders([]string{"X-Test: 2"}))
	})
}

func TestTryFillCustomHeadersWithNonUTF8Bytes(t *testing.T) {
	fuzz := strings.Repeat("\xff", 40)
	for name, eol := range map[string]string{"CRLF": "\r\n", "LF": "\n"} {
		t.Run(name, func(t *testing.T) {
			raw := "GET / HTTP/1.1" + eol + "X-Fuzz: " + fuzz + eol + "Host: x" + eol + "Accept: */*" + eol + eol
			r := &Request{UnsafeRawBytes: []byte(raw)}
			require.NotPanics(t, func() {
				require.NoError(t, r.TryFillCustomHeaders([]string{"X-Test: 1"}))
			})
			want := "GET / HTTP/1.1" + eol + "X-Fuzz: " + fuzz + eol + "Host: x" + eol + "X-Test: 1" + eol + "Accept: */*" + eol + eol
			require.Equal(t, want, string(r.UnsafeRawBytes))
		})
	}

	t.Run("invalid bytes with no host header", func(t *testing.T) {
		r := &Request{UnsafeRawBytes: []byte("GET / HTTP/1.1\n" + "X-Fuzz: " + fuzz + "\n\n")}
		require.NotPanics(t, func() { require.Error(t, r.TryFillCustomHeaders([]string{"X-Test: 1"})) })
	})
}

func TestParseMultipartDetectionUsesTheMediaTypeOnly(t *testing.T) {
	body := "line one\r\n"
	for name, tc := range map[string]struct {
		header    string
		multipart bool
	}{
		"parameter looks multipart":  {`Content-Type: text/plain; filename="MULTIPART/readme.txt"`, false},
		"parameter after boundary":   {`Content-Type: application/json; note=multipart/`, false},
		"leading space media type":   {"Content-Type:  Multipart/Mixed; boundary=abc", true},
		"no parameters":              {"Content-Type: multipart/form-data", true},
		"media type only has prefix": {"Content-Type: multipart", false},
	} {
		t.Run(name, func(t *testing.T) {
			request, err := Parse("POST /u HTTP/1.1\r\nHost: x\r\n"+tc.header+"\r\n\r\n"+body, parseURL(t, "http://example.com/"), false, false)
			require.NoError(t, err)
			if tc.multipart {
				require.Equal(t, body, request.Data)
			} else {
				require.Equal(t, strings.TrimSpace(body), request.Data)
			}
		})
	}
}

func TestParseRawRequestRelativePathStartingWithHTTP(t *testing.T) {
	request, err := ParseRawRequest("GET httpbin/status/200 HTTP/1.1\r\nHost: example.com\r\n\r\n", false)
	require.NoError(t, err)
	require.Equal(t, "/httpbin/status/200", request.Path)
	require.Equal(t, "http://example.com/httpbin/status/200", request.FullURL)

	request, err = ParseRawRequest("GET /httpdocs HTTP/1.1\r\nHost: example.com\r\n\r\n", false)
	require.NoError(t, err)
	require.Equal(t, "http://example.com/httpdocs", request.FullURL)

	// an absolute target keeps working
	request, err = ParseRawRequest("GET https://example.com/a HTTP/1.1\r\nHost: ignored\r\n\r\n", false)
	require.NoError(t, err)
	require.Equal(t, "/a", request.Path)

	// an uppercase scheme is an absolute target too; it must not be
	// mistaken for a relative path and joined onto the Host header
	_, err = ParseRawRequest("GET HTTPS://example.com/a HTTP/1.1\r\nHost: h\r\n\r\n", false)
	require.Error(t, err)
}

// TestParseLowercaseMultipartContentTypeKeepsBody: header names are
// case-insensitive, so a lowercase content-type must still mark the body as
// multipart and keep the closing boundary's CRLF.
func TestParseLowercaseMultipartContentTypeKeepsBody(t *testing.T) {
	req := "POST /upload HTTP/1.1\r\nHost: example.com\r\ncontent-type: multipart/form-data; boundary=abc\r\n\r\n--abc\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\nx\r\n--abc--\r\n"
	input, err := urlutil.Parse("https://example.com")
	require.NoError(t, err)
	r, err := Parse(req, input, false, false)
	require.NoError(t, err)
	require.True(t, strings.HasSuffix(r.Data, "--abc--\r\n"), "multipart closing boundary must keep its CRLF, got %q", r.Data)
}

// TestParseLookalikeContentTypeNameIsNotMultipart: a header whose name merely
// contains Content-Type (X-Content-Type-Options) must not mark the body as
// multipart.
func TestParseLookalikeContentTypeNameIsNotMultipart(t *testing.T) {
	req := "POST /upload HTTP/1.1\r\nHost: example.com\r\nX-Content-Type-Options: multipart/nosniff\r\n\r\nbody\r\n"
	input, err := urlutil.Parse("https://example.com")
	require.NoError(t, err)
	r, err := Parse(req, input, false, false)
	require.NoError(t, err)
	require.Equal(t, "body", r.Data)
}

func TestApplyAuthStrategyMergesCookieHeaderHoweverCased(t *testing.T) {
	for _, key := range []string{"Cookie", "cookie", "COOKIE"} {
		req := &Request{Headers: map[string]string{key: "session=abc"}}
		strategy := authx.NewCookiesAuthStrategy(&authx.Secret{Cookies: []authx.Cookie{{Key: "token", Value: "xyz"}}})
		req.ApplyAuthStrategy(strategy)
		require.Len(t, req.Headers, 1, "the auth cookies must merge into the existing %q header, not add a second one", key)
		require.Contains(t, req.Headers[key], "session=abc")
		require.Contains(t, req.Headers[key], "token=xyz")
	}
}

func TestApplyAuthStrategyCookieTargetIsDeterministic(t *testing.T) {
	strategy := authx.NewCookiesAuthStrategy(&authx.Secret{Cookies: []authx.Cookie{{Key: "token", Value: "xyz"}}})
	for i := 0; i < 50; i++ {
		// the exact key wins over a differently cased one
		req := &Request{Headers: map[string]string{"cookie": "a=1", "Cookie": "b=2"}}
		req.ApplyAuthStrategy(strategy)
		require.Equal(t, "a=1", req.Headers["cookie"])
		require.Contains(t, req.Headers["Cookie"], "token=xyz")

		// with no exact key, the lowest key in byte order wins
		req = &Request{Headers: map[string]string{"cookie": "a=1", "COOKIE": "b=2"}}
		req.ApplyAuthStrategy(strategy)
		require.Equal(t, "a=1", req.Headers["cookie"])
		require.Contains(t, req.Headers["COOKIE"], "token=xyz")
	}
}
