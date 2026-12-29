package types

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParseRawRequestLineWhitespace(t *testing.T) {
	// The three parts of a request line are separated by a run of spaces in
	// captures from proxies and editors. Splitting on a single space put the
	// target at an empty part and rebuilt the request against the root of the
	// host, silently dropping the path and query.
	tests := []struct {
		name   string
		raw    string
		method string
		url    string
	}{
		{
			name:   "single space",
			raw:    "GET /a/b?c=1 HTTP/1.1\r\nHost: example.com\r\n\r\n",
			method: "GET",
			url:    "example.com/a/b?c=1",
		},
		{
			name:   "two spaces after the method",
			raw:    "GET  /a/b?c=1 HTTP/1.1\r\nHost: example.com\r\n\r\n",
			method: "GET",
			url:    "example.com/a/b?c=1",
		},
		{
			name:   "tab between the parts",
			raw:    "POST\t/api/v1 HTTP/1.1\r\nHost: example.com\r\n\r\n",
			method: "POST",
			url:    "example.com/api/v1",
		},
		{
			name:   "spaces around the version",
			raw:    "PUT   /item/7   HTTP/1.1\r\nHost: example.com\r\n\r\n",
			method: "PUT",
			url:    "example.com/item/7",
		},
		{
			name:   "absolute target with a doubled space",
			raw:    "GET  https://other.example/x?y=2 HTTP/1.1\r\nHost: example.com\r\n\r\n",
			method: "GET",
			url:    "https://other.example/x?y=2",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rr, err := ParseRawRequest(tt.raw)
			require.NoError(t, err)
			require.NotNil(t, rr)
			require.Equal(t, tt.method, rr.Request.Method)
			require.Equal(t, tt.url, rr.URL.String())
		})
	}
}

func TestParseRawRequestLineStillRejectsAMalformedLine(t *testing.T) {
	// The target is what the request is sent to, so a line without one stays an
	// error instead of being read as a request for the root.
	for _, raw := range []string{
		"GET\r\nHost: example.com\r\n\r\n",
		"GET \r\nHost: example.com\r\n\r\n",
		"GET /a\r\nHost: example.com\r\n\r\n",
		"\r\nHost: example.com\r\n\r\n",
	} {
		_, err := ParseRawRequest(raw)
		require.Error(t, err, "raw request %q must not parse", raw)
	}
}

func TestParseRawRequestLineKeepsNonASCIISpaceInTheTarget(t *testing.T) {
	// Only a space and a tab separate the parts. A non-ASCII space is part of the
	// target: reading it as a separator left "/a" as the target and dropped the
	// rest of the path without an error.
	rr, err := ParseRawRequest("GET /a\u00a0b HTTP/1.1\r\nHost: example.com\r\n\r\n")
	require.NoError(t, err)
	require.Equal(t, "/a%C2%A0b", rr.URL.EscapedPath())
}

func TestParseRawRequestConflictingLengthsAreNotUsable(t *testing.T) {
	// Two Content-Length headers that disagree describe no body this parser can
	// measure against, so the body is kept whole instead of being cut to
	// whichever value was written first.
	rr, err := ParseRawRequest("POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 1\r\ncontent-length: 3\r\n\r\nabc")
	require.NoError(t, err)
	require.Equal(t, "abc", rr.Request.Body)

	same, err := ParseRawRequest("POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 3\r\ncontent-length: 3\r\n\r\nabc")
	require.NoError(t, err)
	require.Equal(t, "abc", same.Request.Body)
}
