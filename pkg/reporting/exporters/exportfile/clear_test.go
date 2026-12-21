package exportfile

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestClear(t *testing.T) {
	dir := t.TempDir()

	t.Run("an existing report is emptied", func(t *testing.T) {
		path := filepath.Join(dir, "report.sarif")
		require.NoError(t, os.WriteFile(path, []byte("earlier findings"), 0o600))
		require.NoError(t, Clear(path))

		info, err := os.Stat(path)
		require.NoError(t, err)
		require.Zero(t, info.Size())
	})

	t.Run("a missing file is not an error", func(t *testing.T) {
		require.NoError(t, Clear(filepath.Join(dir, "missing.sarif")))
	})

	// A report can be a live sink rather than a file: -sarif-export /dev/null
	// is a working invocation, and truncating a character device fails.
	t.Run("a character device is left alone", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("no character device to open")
		}
		require.NoError(t, Clear(os.DevNull))
	})

	t.Run("a symlink to a report clears the report", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("symlinks need a privilege on windows")
		}
		target := filepath.Join(dir, "target.sarif")
		require.NoError(t, os.WriteFile(target, []byte("earlier findings"), 0o600))
		link := filepath.Join(dir, "link.sarif")
		require.NoError(t, os.Symlink(target, link))

		require.NoError(t, Clear(link))

		data, err := os.ReadFile(target)
		require.NoError(t, err)
		require.Empty(t, data)
	})
}
