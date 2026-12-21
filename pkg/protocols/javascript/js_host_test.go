package javascript

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRawHostname(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{name: "single label url", input: "https://intranet/", want: "intranet"},
		{name: "single label url with path", input: "http://web/path", want: "web"},
		{name: "single label url with userinfo", input: "https://user@intranet/login", want: "intranet"},
		{name: "non-http scheme with port", input: "ldap://host:389", want: "host"},
		{name: "redis scheme with port", input: "redis://host:6379", want: "host"},
		{name: "scheme-less host with path", input: "localhost:8080/path", want: "localhost"},
		{name: "scheme-less host with url in query", input: "intranet/redirect?url=http://example.com", want: "intranet"},
		{name: "bracketed ipv6 with port", input: "[::1]:8080", want: "::1"},
		{name: "bracketed ipv6", input: "[::1]", want: "::1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, rawHostname(tt.input))
		})
	}
}
