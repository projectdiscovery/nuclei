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
		// a trailing dot is the fully qualified spelling of the same host
		"http://example.com./x": "example.com:80",
		"http://EXAMPLE.com.":   "example.com:80",
		"example.com.":          "example.com:80",
	}
	for in, want := range tests {
		if got := NormalizeHostPort(in); got != want {
			t.Errorf("NormalizeHostPort(%s) = [%s], want [%s]", in, got, want)
		}
	}
}

func TestNormalizeHostPortEdgeCases(t *testing.T) {
	// the zone identifier of an IPv6 link local address is case sensitive
	if got, want := NormalizeHostPort("http://[fe80::1%25Eth0]/x"), "[fe80::1%Eth0]:80"; got != want {
		t.Errorf("zone identifier: NormalizeHostPort = [%s], want [%s]", got, want)
	}
	// an upper case scheme with an IPv6 literal and no port must not end up
	// bracketed twice
	if got, want := NormalizeHostPort("HTTP://[::1]/x"), "[::1]:80"; got != want {
		t.Errorf("upper case scheme with an IPv6 host: NormalizeHostPort = [%s], want [%s]", got, want)
	}
	if a, b := NormalizeHostPort("HTTP://[::1]/x"), NormalizeHostPort("http://[::1]:80/x"); a != b {
		t.Errorf("the two spellings split the key: [%s] and [%s]", a, b)
	}
	// credentials are not part of the host
	if got, want := NormalizeHostPort("HTTP://user:pass@Example.com:443/a"), "example.com:443"; got != want {
		t.Errorf("userinfo in the fallback: NormalizeHostPort = [%s], want [%s]", got, want)
	}
	if got, want := NormalizeHostPort("http://user:pass@example.com/a"), "example.com:80"; got != want {
		t.Errorf("userinfo in the parsed form: NormalizeHostPort = [%s], want [%s]", got, want)
	}
}

func TestNormalizeHostPortZoneEscapes(t *testing.T) {
	// a zone identifier can itself contain a percent sign, and only the address
	// in front of the first one is case insensitive
	if got, want := lowerHost("fe80::1%Eth%2", true), "fe80::1%Eth%2"; got != want {
		t.Errorf("lowerHost = [%s], want [%s]", got, want)
	}

	// the same host with an upper case scheme reaches the fallback, which has to
	// read the escaped zone the way the URL parser does
	if a, b := NormalizeHostPort("HTTP://[fe80::1%25Eth0]/x"), NormalizeHostPort("http://[fe80::1%25Eth0]/x"); a != b {
		t.Errorf("scheme case split the key: [%s] and [%s]", a, b)
	}
	if got, want := NormalizeHostPort("HTTP://[fe80::1%25Eth0]/x"), "[fe80::1%Eth0]:80"; got != want {
		t.Errorf("escaped zone in the fallback: NormalizeHostPort = [%s], want [%s]", got, want)
	}
}

func TestNormalizeHostPortZoneDecodedOnce(t *testing.T) {
	// the zone of "fe80::1%2525Eth0" is "25Eth0": the parser already decoded the
	// %25 separator, so a second decode would turn it into "Eth0" and merge it
	// with the address whose zone really is "Eth0"
	twentyFive := NormalizeHostPort("http://[fe80::1%2525Eth0]/x")
	eth := NormalizeHostPort("http://[fe80::1%25Eth0]/x")
	if twentyFive == eth {
		t.Errorf("two different zones collapsed into one key: [%s]", twentyFive)
	}
	if got, want := twentyFive, "[fe80::1%25Eth0]:80"; got != want {
		t.Errorf("zone 25Eth0: NormalizeHostPort = [%s], want [%s]", got, want)
	}
	if got, want := eth, "[fe80::1%Eth0]:80"; got != want {
		t.Errorf("zone Eth0: NormalizeHostPort = [%s], want [%s]", got, want)
	}
	// the fallback for an upper case scheme reads the raw text, so it decodes the
	// escape once and has to land on the same key
	if upper := NormalizeHostPort("HTTP://[fe80::1%2525Eth0]/x"); upper != twentyFive {
		t.Errorf("scheme case split the key: [%s] and [%s]", upper, twentyFive)
	}
}

func TestNormalizeHostPortIPv6Spellings(t *testing.T) {
	// zero compression, leading zeros and case are spelling, not identity: one
	// address written four ways must produce one key, or each spelling gets its
	// own rate limit bucket.
	spellings := []string{
		"http://[2001:db8:0:0::1]/x",
		"http://[2001:DB8::1]/x",
		"http://[2001:0db8:0000:0000:0000:0000:0000:0001]/x",
		"http://[2001:db8::0:1]/x",
	}
	const want = "[2001:db8::1]:80"
	for _, in := range spellings {
		if got := NormalizeHostPort(in); got != want {
			t.Errorf("NormalizeHostPort(%s) = [%s], want [%s]", in, got, want)
		}
	}
}
