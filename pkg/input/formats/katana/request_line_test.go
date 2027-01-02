package katana

import (
	"strings"
	"testing"
)

// A crawled form method is attacker-controlled markup. It must be a single
// HTTP token: anything else would land in the synthesized request line and
// retarget the request (the raw parser keeps the second field as the path).
func TestBuildFromComponentsRejectsUntokenMethod(t *testing.T) {
	k := New()
	for _, method := range []string{
		"GET /admin HTTP/1.1",
		"POST\r\nX-Injected: 1",
		"GE T",
		"GET\t",
		"",
	} {
		if rr, err := k.buildFromComponents(method, "https://example.com/x", nil, ""); err == nil {
			t.Fatalf("method %q: synthesized request %q instead of an error", method, rr.Request.Raw)
		}
	}
}

// EscapedPath is escaped but RawQuery is not: a space in the query would
// split the request target and silently drop the rest of the request line.
func TestBuildFromComponentsRejectsWhitespaceRequestTarget(t *testing.T) {
	k := New()
	for _, endpoint := range []string{
		"https://example.com/x?q=a b",
		"https://example.com/x?q=a\tb",
	} {
		if rr, err := k.buildFromComponents("GET", endpoint, nil, ""); err == nil {
			t.Fatalf("endpoint %q: synthesized request %q instead of an error", endpoint, rr.Request.Raw)
		}
	}
}

// A normal method and endpoint keep working.
func TestBuildFromComponentsValid(t *testing.T) {
	k := New()
	rr, err := k.buildFromComponents("POST", "https://example.com/x?q=a+b", map[string]string{"X-Test": "1"}, "b=1")
	if err != nil {
		t.Fatal(err)
	}
	if rr.Request.Method != "POST" {
		t.Fatalf("method = %q, want POST", rr.Request.Method)
	}
	if !strings.HasPrefix(rr.Request.Raw, "POST /x?q=a+b HTTP/1.1\r\n") {
		t.Fatalf("unexpected request line: %q", rr.Request.Raw)
	}
}
