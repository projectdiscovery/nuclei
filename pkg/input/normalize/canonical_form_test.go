package normalize

import "testing"

// TestURLOneCanonicalFormPerTarget pins that the spellings a crawler or a
// hand-written list uses for one target collapse onto one form: the scheme and
// host case, the default port, the fragment, the trailing slash, and the root
// path written as "/" or left out. A list that holds several of them used to
// scan the same resource several times over, which inflates every result count.
func TestURLOneCanonicalFormPerTarget(t *testing.T) {
	const want = "http://example.com"

	for _, raw := range []string{
		"http://example.com",
		"http://example.com/",
		"http://example.com:80",
		"http://example.com:80/",
		"HTTP://Example.com",
		"HTTP://Example.com/",
		"http://example.com#fragment",
		"http://example.com/?utm_source=newsletter",
		" http://example.com ",
	} {
		if got := URL(raw); got != want {
			t.Errorf("URL(%q) = %q, want %q", raw, got, want)
		}
	}

	for _, raw := range []string{
		"http://example.com/a",
		"http://example.com/a/",
		"HTTP://Example.COM/A"[:len("HTTP://Example.COM")] + "/a/",
	} {
		if got := URL(raw); got != want+"/a" {
			t.Errorf("URL(%q) = %q, want %q", raw, got, want+"/a")
		}
	}
}

// TestURLKeepsDistinctTargetsApart pins the other half: targets a server can
// answer differently stay distinct, so the canonical form does not shrink the
// attack surface.
func TestURLKeepsDistinctTargetsApart(t *testing.T) {
	pairs := [][2]string{
		{"http://example.com", "https://example.com"},
		{"http://example.com", "http://example.com:8080"},
		{"http://example.com:8080", "http://example.com:8081"},
		{"http://example.com/a", "http://example.com/A"},
		{"http://example.com/a", "http://example.com/a/b"},
		{"http://example.com/a", "http://example.com/a//"},
		{"http://example.com/a", "http://example.com/a?x=1"},
		{"http://example.com", "http://other.example.com"},
		{"http://example.com//", "http://example.com"},
	}
	for _, pair := range pairs {
		left, right := URL(pair[0]), URL(pair[1])
		if left == right {
			t.Errorf("URL(%q) and URL(%q) both became %q, but a server can tell them apart", pair[0], pair[1], left)
		}
	}
}
