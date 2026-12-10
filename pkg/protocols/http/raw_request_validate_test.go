package http

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// A raw request that the sender rejects is a template bug the author can only
// see at scan time today: the request fails with a transport error and the
// finding is lost. Validation names the line instead.
func TestValidateRawRequestShapes(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want string
	}{
		{
			name: "header name with a space before the colon",
			raw:  "GET / HTTP/1.1\nHost: {{Hostname}}\nX-Probe : v\n",
			want: `header name "X-Probe " has trailing whitespace`,
		},
		{
			name: "header name with an inner space",
			raw:  "GET / HTTP/1.1\nHost: {{Hostname}}\nX Probe: v\n",
			want: `header name "X Probe" contains`,
		},
		{
			name: "header line without a colon",
			raw:  "GET / HTTP/1.1\nHost: {{Hostname}}\nX-Probe v\n",
			want: "has no colon",
		},
		{
			name: "host set twice",
			raw:  "GET / HTTP/1.1\nHost: {{Hostname}}\nHost: other.example\n",
			want: "sets Host more than once",
		},
		{
			name: "indented header line from a YAML block is fine",
			raw:  "GET / HTTP/1.1\n\t\t\tHost: {{Hostname}}\n\t\t\tX-Probe: v\n",
			want: "",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := &Request{ID: "raw-validate", Raw: []string{test.raw}}
			err := request.validate()
			if test.want == "" {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			require.Contains(t, err.Error(), test.want)
		})
	}
}

func TestValidateRawRequestAcceptsValidShapes(t *testing.T) {
	valid := []string{
		"GET / HTTP/1.1\nHost: {{Hostname}}\n",
		"POST /a?b=c HTTP/1.1\nHost: {{Hostname}}\nContent-Type: application/json\n\n{\"a\":1}",
		"GET / HTTP/1.1\nHost: {{Hostname}}\n@tls-sni: example.com\nUser-Agent: nuclei\n",
		"GET /x HTTP/1.1\r\nHost: {{Hostname}}\r\nAccept: */*\r\n\r\n",
		"@once\nGET /y HTTP/1.1\nHost: {{Hostname}}\n",
	}
	for _, raw := range valid {
		request := &Request{ID: "raw-validate", Raw: []string{raw}}
		require.NoError(t, request.validate(), "raw request should validate: %q", raw)
	}
}
