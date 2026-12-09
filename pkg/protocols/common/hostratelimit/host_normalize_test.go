package hostratelimit

import "testing"

func TestNormalizeHostPortWebSocketDefaults(t *testing.T) {
	if got, want := NormalizeHostPort("wss://example.com"), "example.com:443"; got != want {
		t.Fatalf("wss default port: got %q, want %q", got, want)
	}
	if got, want := NormalizeHostPort("https://example.com"), "example.com:443"; got != want {
		t.Fatalf("https default port: got %q, want %q", got, want)
	}
	if got, want := NormalizeHostPort("ws://example.com"), "example.com:80"; got != want {
		t.Fatalf("ws default port: got %q, want %q", got, want)
	}
	if got, want := NormalizeHostPort("wss://example.com:8443/socket"), "example.com:8443"; got != want {
		t.Fatalf("explicit wss port: got %q, want %q", got, want)
	}
}

func TestNormalizeHostPortCanonicalHost(t *testing.T) {
	// DNS is case insensitive and a scheme is case insensitive, so the same host
	// written in different ways must land in one bucket.
	if a, b := NormalizeHostPort("https://Example.COM/a"), NormalizeHostPort("https://example.com/b"); a != b {
		t.Errorf("host case split the key: [%s] and [%s]", a, b)
	}

	tests := map[string]string{
		"https://EXAMPLE.com/Path":   "example.com:443",
		"HTTP://Example.COM:443/a":   "example.com:443",
		"http://[::1]:8080/x":        "[::1]:8080",
		"http://[::1]/x":             "[::1]:80",
		"wss://[2001:DB8::1]/socket": "[2001:db8::1]:443",
	}
	for in, want := range tests {
		if got := NormalizeHostPort(in); got != want {
			t.Errorf("NormalizeHostPort(%s) = [%s], want [%s]", in, got, want)
		}
	}
}
