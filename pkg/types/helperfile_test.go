package types

import (
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/catalog"
)

func TestResolveHelperFilePathFollowsTheDefaultLoader(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "words.txt")
	if err := os.WriteFile(path, []byte("one\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	options := DefaultOptions()
	options.AllowLocalFileAccess = true
	resolved, ok := options.ResolveHelperFilePath(path, filepath.Join(dir, "template.yaml"))
	if !ok || resolved != path {
		t.Fatalf("expected the payload path back, got %q (ok=%v)", resolved, ok)
	}
}

// TestResolveHelperFilePathKeepsTheSpellingOfARelativePath checks that the path
// is joined to the working directory without being cleaned, since a ".." in it
// is resolved by the kernel when the file is opened.
func TestResolveHelperFilePathKeepsTheSpellingOfARelativePath(t *testing.T) {
	options := DefaultOptions()
	options.AllowLocalFileAccess = true
	resolved, ok := options.ResolveHelperFilePath("payloads/../words.txt", "template.yaml")
	if !ok {
		t.Fatal("a relative payload path produced no cache key")
	}
	if !strings.HasSuffix(resolved, string(filepath.Separator)+"payloads/../words.txt") {
		t.Fatalf("the path was cleaned: %q", resolved)
	}
}

func TestResolveHelperFilePathSkipsACustomLoader(t *testing.T) {
	options := DefaultOptions()
	options.LoadHelperFileFunction = func(string, string, catalog.Catalog) (io.ReadCloser, error) {
		return io.NopCloser(nil), nil
	}
	if resolved, ok := options.ResolveHelperFilePath("words.txt", "template.yaml"); ok {
		t.Fatalf("a custom loader produced a cache key: %q", resolved)
	}
}

func TestResolveHelperFilePathSkipsAFileTheSandboxRefuses(t *testing.T) {
	// a path outside the template's own directory and the home directory is
	// refused by the sandbox rules on every platform
	outside := "/etc/passwd"
	if runtime.GOOS == "windows" {
		outside = `C:\Windows\win.ini`
	}
	options := DefaultOptions()
	options.AllowLocalFileAccess = false
	if resolved, ok := options.ResolveHelperFilePath(outside, filepath.Join(t.TempDir(), "template.yaml")); ok {
		t.Fatalf("a refused helper file produced a cache key: %q", resolved)
	}
}
