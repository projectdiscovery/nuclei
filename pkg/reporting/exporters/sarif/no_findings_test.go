package sarif

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
)

// A scan that finds nothing must not leave the previous scan's report where a
// pipeline reads the current result.
func TestAnEmptyScanRemovesThePreviousReport(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.sarif")
	require.NoError(t, os.WriteFile(path, []byte(`{"from":"an earlier scan"}`), 0o600))

	exporter, err := New(&Options{File: path})
	require.NoError(t, err)
	require.NoError(t, exporter.Close())

	require.NoFileExists(t, path)
}

// The report holds raw requests and responses, so only its owner may read it.
func TestTheReportIsPrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix permission bits are not enforced on windows")
	}
	path := filepath.Join(t.TempDir(), "report.sarif")
	exporter, err := New(&Options{File: path})
	require.NoError(t, err)
	require.NoError(t, exporter.Export(makeEvent()))
	require.NoError(t, exporter.Close())

	info, err := os.Stat(path)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
}
