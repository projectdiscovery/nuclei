package exportfile

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCheckWritable(t *testing.T) {
	dir := t.TempDir()

	t.Run("a new file is not left behind", func(t *testing.T) {
		path := filepath.Join(dir, "new.json")
		require.NoError(t, CheckWritable(path))
		require.NoFileExists(t, path)
	})

	t.Run("an existing file is kept as it is", func(t *testing.T) {
		path := filepath.Join(dir, "old.json")
		require.NoError(t, os.WriteFile(path, []byte("previous"), 0o600))
		require.NoError(t, CheckWritable(path))
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		require.Equal(t, "previous", string(data))
	})

	t.Run("a missing directory is an error", func(t *testing.T) {
		err := CheckWritable(filepath.Join(dir, "missing", "report.json"))
		require.ErrorContains(t, err, "cannot write report file")
	})
}
