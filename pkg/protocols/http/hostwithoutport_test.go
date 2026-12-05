package http

import "testing"

func TestHostWithoutPort(t *testing.T) {
	cases := map[string]string{
		"example.com":        "example.com",
		"example.com:8080":   "example.com",
		"192.0.2.1:443":      "192.0.2.1",
		"[2001:db8::1]":      "2001:db8::1",
		"[2001:db8::1]:8443": "2001:db8::1",
		"2001:db8::1":        "2001:db8::1",
		"[::1]":              "::1",
	}
	for in, want := range cases {
		if got := hostWithoutPort(in); got != want {
			t.Errorf("hostWithoutPort(%q) = %q, want %q", in, got, want)
		}
	}
}
