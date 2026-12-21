package exportfile

import (
	"os"
	"path/filepath"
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
}
