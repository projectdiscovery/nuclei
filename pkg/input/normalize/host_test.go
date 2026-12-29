package normalize

import "testing"

// TestURLCollapsesHostSpellings pins the host spellings that name one host: the
// absolute form of a hostname and the expanded form of an IPv6 literal. Both
// used to be two targets, so a list that carried the same host twice scanned it
// twice.
func TestURLCollapsesHostSpellings(t *testing.T) {
	for _, tc := range []struct{ raw, want string }{
		{"http://example.com.", "http://example.com"},
		{"http://example.com./", "http://example.com"},
		{"http://example.com.:80/", "http://example.com"},
		{"http://example.com./a?b=1", "http://example.com/a?b=1"},
		{"http://[0:0:0:0:0:0:0:1]", "http://[::1]"},
		{"http://[0:0:0:0:0:0:0:1]:80/", "http://[::1]"},
		{"http://[::FFFF:127.0.0.1]/", "http://[::ffff:127.0.0.1]"},
		{"http://[2001:0DB8:0000:0000:0000:0000:0000:0001]/x", "http://[2001:db8::1]/x"},
		// a zone is written %25 in a URL (RFC 6874); the canonical form keeps
		// that encoding, since the raw form is not a URL
		{"http://[fe80:0000:0000:0000:0000:0000:0000:0001%25eth0]/", "http://[fe80::1%25eth0]"},
		{"http://[fe80::1%25eth0]:80/", "http://[fe80::1%25eth0]"},
	} {
		if got := URL(tc.raw); got != tc.want {
			t.Errorf("URL(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
}

// TestURLKeepsHostsThatOnlyLookAlike is the other half: the folding must not
// reach a path, a label that is not the root, or a bracket that is not an IPv6
// literal.
func TestURLKeepsHostsThatOnlyLookAlike(t *testing.T) {
	for _, tc := range []struct{ raw, want string }{
		{"http://example.com/a.", "http://example.com/a."},
		{"http://example.com../", "http://example.com."},
		// "8080." is not a port, so the value does not parse and is left alone
		{"http://example.com:8080./", "http://example.com:8080./"},
		{"http://[not-an-address]/", "http://[not-an-address]/"},
		{"http://192.0.2.1./", "http://192.0.2.1"},
		// a raw zone is not a URL, so the value does not parse and is left alone
		{"http://[fe80::1%eth0]/", "http://[fe80::1%eth0]/"},
	} {
		if got := URL(tc.raw); got != tc.want {
			t.Errorf("URL(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
}

// TestOriginFoldsHostSpellings keeps the origin key in step with the target
// form: a template that builds only from {{RootURL}} has to land on one origin
// for one host.
func TestOriginFoldsHostSpellings(t *testing.T) {
	for _, tc := range []struct{ a, b string }{
		{"http://example.com.", "http://example.com"},
		{"http://[0:0:0:0:0:0:0:1]/", "http://[::1]"},
		{"https://Example.COM.:443/", "https://example.com"},
	} {
		if Origin(tc.a) != Origin(tc.b) {
			t.Errorf("Origin(%q) = %q, Origin(%q) = %q, want the same origin", tc.a, Origin(tc.a), tc.b, Origin(tc.b))
		}
	}
}

// TestURLIsAFixedPoint keeps the canonical form canonical: folding an already
// folded value has to return it unchanged, or a target kept in the host map
// would be folded again on the next pass into something else.
func TestURLIsAFixedPoint(t *testing.T) {
	for _, raw := range []string{
		"http://example.com.",
		"http://example.com.:80/a?b=1",
		"http://[0:0:0:0:0:0:0:1]/",
		"http://[fe80:0000:0000:0000:0000:0000:0000:0001%25eth0]/",
		"http://[fe80::1%25eth0]:80/",
	} {
		once := URL(raw)
		if twice := URL(once); twice != once {
			t.Errorf("URL(%q) = %q, and folding that again gives %q", raw, once, twice)
		}
	}
}
