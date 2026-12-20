package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGenerateChecksumsRelativePaths(t *testing.T) {
	for _, root := range []string{"data", "nuclei-templates", filepath.Join("nuclei-templates", "subdir")} {
		t.Run(root, func(t *testing.T) {
			t.Chdir(t.TempDir())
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
