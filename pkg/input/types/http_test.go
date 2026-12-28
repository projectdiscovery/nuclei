package types

import (
	"io"
	"net/http"
	"net/http/httputil"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// Possibly add more tests here.
func TestParseHttpRequest(t *testing.T) {
	tests := []struct {
		name          string
		method        string
		url           string
		headerKey     string
		headerValue   string
		body          string
		contentLength string
	}{
		{"GET Request", "GET", "example.com/", "X-Test", "test", "", "0"},
		{"POST Request with body", "POST", "example.com/resource", "Content-Type", "application/json", `{"key":"value"}`, "15"},
		{"PUT Request with body", "PUT", "example.com/update", "Content-Type", "text/plain", "update data", "11"},
		{"DELETE Request", "DELETE", "example.com/delete", "X-User", "user1", "", "0"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var bodyReader io.Reader
			if tc.body != "" {
				bodyReader = strings.NewReader(tc.body)
			}
			req, err := http.NewRequest(tc.method, "http://"+tc.url, bodyReader)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Add(tc.headerKey, tc.headerValue)
			if tc.contentLength != "" {
				req.Header.Add("Content-Length", tc.contentLength)
			}
			binx, err := httputil.DumpRequestOut(req, true)
			if err != nil {
				t.Fatal(err)
			}
			rr, err := ParseRawRequest(string(binx))
			if err != nil {
				t.Fatal(err)
			}
			if rr.Request.Method != tc.method {
				t.Fatalf("invalid method: got %v want %v", rr.Request.Method, tc.method)
			}
			require.Equal(t, tc.url, rr.URL.String())
			val, _ := rr.Request.Headers.Get(tc.headerKey)
			require.Equal(t, tc.headerValue, val)
			if tc.body != "" {
				require.Equal(t, tc.body, rr.Request.Body)
				contentLengthVal, _ := rr.Request.Headers.Get("Content-Length")
				require.Equal(t, tc.contentLength, contentLengthVal)
			}

			t.Log(*rr.Request)
		})
	}
}

func TestParseRawRequestBodyFollowsContentLength(t *testing.T) {
	// A declared length is the body. A capture stored in a file carries the
	// newline that ends the file after the body, and cutting to the declared
	// length drops it; a body whose own last byte is a newline keeps it, which
	// trimming did not. Without a declared length the trailing newlines a file
	// format adds are still removed.
	tests := []struct {
		name         string
		raw          string
		expectedBody string
	}{
		{
			name:         "single lf body is the declared byte",
			raw:          "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 1\r\n\r\n\n",
			expectedBody: "\n",
		},
		{
			name:         "crlf body is the declared bytes",
			raw:          "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 2\r\n\r\n\r\n",
			expectedBody: "\r\n",
		},
		{
			name:         "empty body",
			raw:          "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n",
			expectedBody: "",
		},
		{
			name:         "body ending in lf keeps the lf",
			raw:          "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 2\r\n\r\nA\n",
			expectedBody: "A\n",
		},
		{
			name:         "newline the file adds after the body is dropped",
			raw:          "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nhello\n",
			expectedBody: "hello",
		},
		{
			name:         "a capture shorter than it declares is kept as it arrived",
			raw:          "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 9\r\n\r\nhello\n",
			expectedBody: "hello\n",
		},
		{
			name:         "no declared length trims the trailing newline",
			raw:          "POST / HTTP/1.1\r\nHost: example.com\r\n\r\nhello\n",
			expectedBody: "hello",
		},
		{
			name:         "a declared length that is not a number trims the trailing newline",
			raw:          "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: none\r\n\r\nhello\n",
			expectedBody: "hello",
		},
		{
			name:         "a body edited past a stale declared length is kept whole",
			raw:          "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 12\r\n\r\n{\"name\":\"alice-longer\"}\n",
			expectedBody: "{\"name\":\"alice-longer\"}",
		},
		{
			name:         "a signed declared length trims the trailing newline",
			raw:          "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: +1\r\n\r\nhello\n",
			expectedBody: "hello",
		},
		{
			name:         "a negative zero declared length trims the trailing newline",
			raw:          "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: -0\r\n\r\nhello\n",
			expectedBody: "hello",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Run("ParseRawRequest", func(t *testing.T) {
				var rr *RequestResponse
				var err error
				require.NotPanics(t, func() {
					rr, err = ParseRawRequest(tt.raw)
				})
				require.NoError(t, err)
				require.NotNil(t, rr)
				require.Equal(t, tt.expectedBody, rr.Request.Body)
			})

			t.Run("ParseRawRequestWithURL", func(t *testing.T) {
				var rr *RequestResponse
				var err error
				require.NotPanics(t, func() {
					rr, err = ParseRawRequestWithURL(tt.raw, "http://example.com/")
				})
				require.NoError(t, err)
				require.NotNil(t, rr)
				require.Equal(t, tt.expectedBody, rr.Request.Body)
			})
		})
	}
}

func TestParseRawRequestHeaderParsing(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		host    string
		headers map[string]string
	}{
		{
			name:    "host first",
			raw:     "POST /login HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/json\r\n\r\n{}",
			host:    "example.com",
			headers: map[string]string{"Content-Type": "application/json"},
		},
		{
			name:    "host after other headers",
			raw:     "POST /login HTTP/1.1\r\nContent-Type: application/json\r\nHost: example.com\r\n\r\n{}",
			host:    "example.com",
			headers: map[string]string{"Content-Type": "application/json"},
		},
		{
			name:    "host absent",
			raw:     "POST /login HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{}",
			host:    "",
			headers: map[string]string{"Content-Type": "application/json"},
		},
		{
			name:    "no space after colon",
			raw:     "GET / HTTP/1.1\r\nHost:example.com\r\nX-Token:abc\r\n\r\n",
			host:    "example.com",
			headers: map[string]string{"X-Token": "abc"},
		},
		{
			name:    "valueless header",
			raw:     "GET / HTTP/1.1\r\nHost: example.com\r\nX-Empty:\r\n\r\n",
			host:    "example.com",
			headers: map[string]string{"X-Empty": ""},
		},
		{
			name:    "lowercase host key",
			raw:     "GET / HTTP/1.1\r\ncontent-type: text/plain\r\nhost: example.com\r\n\r\n",
			host:    "example.com",
			headers: map[string]string{"content-type": "text/plain"},
		},
		{
			name:    "repeated cookie lines",
			raw:     "GET / HTTP/1.1\r\nHost: example.com\r\ncookie: session=abc\r\ncookie: csrf=xyz\r\n\r\n",
			host:    "example.com",
			headers: map[string]string{"cookie": "session=abc; csrf=xyz"},
		},
		{
			name:    "repeated cookie lines in another case",
			raw:     "GET / HTTP/1.1\r\nHost: example.com\r\nCookie: session=abc\r\ncookie: csrf=xyz\r\n\r\n",
			host:    "example.com",
			headers: map[string]string{"Cookie": "session=abc; csrf=xyz"},
		},
		{
			name:    "repeated content-length stays one value",
			raw:     "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello",
			host:    "example.com",
			headers: map[string]string{"Content-Length": "5"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var rr *RequestResponse
			var err error
			require.NotPanics(t, func() {
				rr, err = ParseRawRequest(tt.raw)
			})
			require.NoError(t, err)
			require.Equal(t, tt.host, rr.URL.Host)

			got := map[string]string{}
			rr.Request.Headers.Iterate(func(k, v string) bool {
				got[k] = v
				return true
			})
			require.Equal(t, tt.headers, got)
		})
	}
}

// Requests captured through a proxy carry an absolute request target, which the
// parser used to append to the authority as if it were a path.
func TestParseRawRequestAbsoluteTarget(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		url     string
		host    string
		path    string
		rawPath string
	}{
		{
			name: "absolute target",
			raw:  "GET http://example.com/p?q=1 HTTP/1.1\r\nHost: example.com\r\n\r\n",
			url:  "http://example.com/p?q=1",
		},
		{
			name: "absolute target wins over host header",
			raw:  "GET https://example.com/p HTTP/1.1\r\nHost: proxy.internal\r\n\r\n",
			url:  "https://example.com/p",
		},
		{
			name: "uppercase scheme absolute target",
			raw:  "GET HTTP://example.com/p?q=1 HTTP/1.1\r\nHost: example.com\r\n\r\n",
			url:  "http://example.com/p?q=1",
			host: "example.com",
			path: "/p",
		},
		{
			name: "mixed-case https absolute target wins over host",
			raw:  "GET Https://Example.COM/p HTTP/1.1\r\nHost: proxy.internal\r\n\r\n",
			url:  "https://Example.COM/p",
			host: "Example.COM",
			path: "/p",
		},
		{
			name: "origin form keeps host header",
			raw:  "GET /p HTTP/1.1\r\nHost: example.com\r\n\r\n",
			url:  "example.com/p",
		},
		{
			name:    "origin form keeps encoded slash and double encoding",
			raw:     "GET /a%2Fb/c%2520d?k=v HTTP/1.1\r\nHost: example.com\r\n\r\n",
			rawPath: "/a%2Fb/c%2520d",
		},
		{
			name:    "absolute target keeps encoded slash and double encoding",
			raw:     "GET http://example.com/a%2Fb/c%2520d?k=v HTTP/1.1\r\nHost: example.com\r\n\r\n",
			rawPath: "/a%2Fb/c%2520d",
		},
		{
			name:    "origin form with a url in the path",
			raw:     "GET /proxy/http://upstream.test/item HTTP/1.1\r\nHost: example.com\r\n\r\n",
			rawPath: "/proxy/http://upstream.test/item",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rr, err := ParseRawRequest(tt.raw)
			require.NoError(t, err)
			if tt.url != "" {
				require.Equal(t, tt.url, rr.URL.String())
			}
			if tt.rawPath != "" {
				require.Equal(t, tt.rawPath, rr.URL.RawPath)
			}
			if tt.host != "" {
				require.Equal(t, tt.host, rr.URL.Host)
			}
			if tt.path != "" {
				require.Equal(t, tt.path, rr.URL.Path)
			}
		})
	}
}

// A slash in the query of an absolute target without a path is not the path.
func TestParseRawRequestAbsoluteTargetQueryIsNotPath(t *testing.T) {
	rr, err := ParseRawRequest("GET http://example.com?next=/login HTTP/1.1\r\nHost: example.com\r\n\r\n")
	require.NoError(t, err)
	require.NotContains(t, rr.URL.RawPath, "login")
}

// The request built from a raw request sends the target path as written,
// without escaping its percent-escapes again.
func TestParseRawRequestBuildKeepsTargetPath(t *testing.T) {
	tests := []struct {
		target string
		uri    string
	}{
		{target: "/a%2Fb/c%2520d/item?k=v", uri: "/a%2Fb/c%2520d/item?k=v"},
		{target: "/a%20b/c", uri: "/a%20b/c"},
		{target: "/plain/item?k=v", uri: "/plain/item?k=v"},
		{target: "/bad%zz/x", uri: "/bad%25zz/x"},
		{target: "/a%2Fb/bad%zz", uri: "/a%2Fb/bad%25zz"},
		{target: "/a%20b/%zz/c%2520d?k=v", uri: "/a%20b/%25zz/c%2520d?k=v"},
		{target: "/x%/a%2F", uri: "/x%25/a%2F"},
		{target: "/café/a%2Fb?k=v", uri: "/caf%C3%A9/a%2Fb?k=v"},
		{target: "/a%2Fb/{id}", uri: "/a%2Fb/%7Bid%7D"},
		{target: "/a%2Fb/<x>", uri: "/a%2Fb/%3Cx%3E"},
		{target: "http://example.com/a%2Fb/c%2520d?k=v", uri: "/a%2Fb/c%2520d?k=v"},
		{target: "http://example.com?next=/login", uri: "/?next=/login"},
	}
	for _, tt := range tests {
		t.Run(tt.target, func(t *testing.T) {
			rr, err := ParseRawRequest("GET " + tt.target + " HTTP/1.1\r\nHost: example.com\r\n\r\n")
			require.NoError(t, err)
			req, err := rr.BuildRequest()
			require.NoError(t, err)
			require.Equal(t, tt.uri, req.URL.RequestURI())
			dump, err := req.Dump()
			require.NoError(t, err)
			require.True(t, strings.HasPrefix(string(dump), "GET "+tt.uri+" HTTP/1.1\r\n"), string(dump))
		})
	}
}

// A header line without a colon is not a header, and must not be mistaken for
// the start of the body.
func TestParseRawRequestRejectsMalformedHeader(t *testing.T) {
	_, err := ParseRawRequest("GET / HTTP/1.1\r\nHost: example.com\r\nnot-a-header\r\n\r\n")
	require.Error(t, err)
}

func TestUnmarshalJSON(t *testing.T) {
	tests := []struct {
		name           string
		rawJSONStr     string
		expectedURLStr string
	}{
		{"basic url", `{"url": "example.com"}`, "example.com"},
		{"basic url with scheme", `{"url": "http://example.com"}`, "http://example.com"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var rr RequestResponse
			err := rr.UnmarshalJSON([]byte(tc.rawJSONStr))
			if err != nil {
				t.Fatal(err)
			}
			if tc.expectedURLStr != "" {
				require.Equal(t, rr.URL.String(), tc.expectedURLStr)
			}
		})
	}
}

// BuildRequest used to dereference rr.Request unconditionally. Request is
// optional — UnmarshalJSON only sets it when a "request" key is present — so an
// entry carrying just a "url" (see TestUnmarshalJSON above, which relies on
// exactly that shape) panicked with a nil pointer dereference instead of
// returning an error, taking down the caller in pkg/protocols/http/request_fuzz.go.
func TestBuildRequestWithoutRequest(t *testing.T) {
	var rr RequestResponse
	err := rr.UnmarshalJSON([]byte(`{"url": "https://example.com/path"}`))
	require.NoError(t, err)
	require.Nil(t, rr.Request)

	require.NotPanics(t, func() {
		req, err := rr.BuildRequest()
		require.Error(t, err)
		require.Nil(t, req)
	})
}

// Guard rail: a request response that does carry a request must still build
// normally, so the nil check above can't be satisfied by refusing everything.
func TestBuildRequestWithRequestStillWorks(t *testing.T) {
	rr, err := ParseRawRequest("GET /path HTTP/1.1\r\nHost: example.com\r\n\r\n")
	require.NoError(t, err)
	require.NotNil(t, rr.Request)

	req, err := rr.BuildRequest()
	require.NoError(t, err)
	require.NotNil(t, req)
	require.Equal(t, "GET", req.Method)
}
