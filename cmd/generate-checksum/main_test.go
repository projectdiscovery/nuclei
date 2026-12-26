package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGenerateChecksumsRelativePaths(t *testing.T) {
	tests := []struct {
		name string
		root func(string) string
	}{
		{name: "data", root: func(string) string { return "data" }},
		{name: "nuclei-templates", root: func(string) string { return "nuclei-templates" }},
		{name: "nuclei-templates/subdir", root: func(string) string { return filepath.Join("nuclei-templates", "subdir") }},
		{name: "absolute", root: func(dir string) string { return filepath.Join(dir, "data") }},
		{name: "trailing separator", root: func(string) string { return "data" + string(os.PathSeparator) }},
		{name: "absolute trailing separator", root: func(dir string) string { return filepath.Join(dir, "data") + string(os.PathSeparator) }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			t.Chdir(dir)
			root := tc.root(dir)
			if err := os.MkdirAll(filepath.Join(root, "sub"), 0o755); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"a.txt", "sub/b.txt", ".hidden"} {
				if err := os.WriteFile(filepath.Join(root, name), []byte("abc"), 0o600); err != nil {
					t.Fatal(err)
				}
			}

			var got strings.Builder
			if err := generateChecksums(root, &got); err != nil {
				t.Fatal(err)
			}
			const hash = "a9993e364706816aba3e25717850c26c9cd0d89d"
			const want = "a.txt:" + hash + "\nsub/b.txt:" + hash + "\n"
			if got.String() != want {
				t.Errorf("got %q, want %q", got.String(), want)
			}
		})
	}
}

func TestGenerateChecksumsSingleFile(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.WriteFile("x.yaml", []byte("abc"), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		root string
	}{
		{name: "relative", root: "x.yaml"},
		{name: "absolute", root: filepath.Join(dir, "x.yaml")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got strings.Builder
			if err := generateChecksums(tc.root, &got); err != nil {
				t.Fatal(err)
			}
			const want = "x.yaml:a9993e364706816aba3e25717850c26c9cd0d89d\n"
			if got.String() != want {
				t.Errorf("got %q, want %q", got.String(), want)
			}
		})
	}
}

type failingWriter struct{}

func (failingWriter) WriteString(string) (int, error) {
	return 0, errors.New("write failed")
}

func TestGenerateChecksumsErrors(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)

	t.Run("missing directory", func(t *testing.T) {
		var got strings.Builder
		if err := generateChecksums("missing", &got); err == nil {
			t.Fatal("expected error for missing directory")
		}
	})

	t.Run("write error", func(t *testing.T) {
		if err := os.Mkdir("writeerr", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join("writeerr", "a.txt"), []byte("abc"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := generateChecksums("writeerr", failingWriter{}); err == nil {
			t.Fatal("expected error for failing writer")
		}
	})

	t.Run("read error", func(t *testing.T) {
		if err := os.Mkdir("readerr", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(dir, "missing-target"), filepath.Join("readerr", "dangling")); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		var got strings.Builder
		if err := generateChecksums("readerr", &got); err == nil {
			t.Fatal("expected error for unreadable file")
		}
	})
}
