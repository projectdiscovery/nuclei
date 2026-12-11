package csv

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
)

// A file the user created keeps the mode they gave it: a pipeline that shares a
// report between two accounts must not break because the scan tightened it.
func TestAnExistingReportKeepsItsMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix permission bits are not enforced on windows")
	}
	path := filepath.Join(t.TempDir(), "results.csv")
	require.NoError(t, os.WriteFile(path, []byte("stale\n"), 0o644))

	exporter, err := New(&Options{File: path})
	require.NoError(t, err)
	require.NoError(t, exporter.Close())

	info, err := os.Stat(path)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o644), info.Mode().Perm())
}
