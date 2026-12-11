package configuration

import "testing"

// TestQuotedPathUnescapesWindowsSeparators is a scratch check of the helper the
// unknown-path subtest relies on: a Windows message carries doubled backslashes
// because the resolver reports the path with %q, and the helper has to return
// the path itself.
func TestQuotedPathUnescapesWindowsSeparators(t *testing.T) {
	got, ok := quotedPath(`given template profile file "C:\\Users\\RUNNER~1\\Temp\\x\\missing.yaml" does not exist`)
	if !ok {
		t.Fatal("no quoted path found")
	}
	if want := `C:\Users\RUNNER~1\Temp\x\missing.yaml`; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}
