package output

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

// The trace and error logs record the request address. A scheme-less input
// (the usual form for dns, network and ssl templates) has no port to name, and
// an address of "example.com:" is not a host and port: tools that group the log
// by address read a bogus one.
func TestRequestLogAddressHasNoEmptyPort(t *testing.T) {
	for _, tc := range []struct{ input, want string }{
		{"https://example.com/x", "example.com:443"},
		{"http://example.com:8080/x", "example.com:8080"},
		{"example.com:22", "example.com:22"},
		{"example.com", "example.com"},
		{"ftp://example.com/file", "example.com"},
		{"https://[::1]/x", "[::1]:443"},
		{"https://[2001:db8::1]:8443/x", "[2001:db8::1]:8443"},
		{"[::1]:443", "[::1]:443"},
		{"ftp://[::1]/file", "::1"},
		{"ws://[::1]/ws", "::1"},
		{"[::1]", "::1"},
	} {
		request := getJSONLogRequestFromError("tpl.yaml", tc.input, "http", errors.New("boom"))
		require.Equal(t, tc.want, request.Address, "input %s", tc.input)
	}
}
