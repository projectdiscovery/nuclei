package pdf

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/stretchr/testify/require"
)

// A reader must never find a half-written report at the destination, so the
// document is only visible once it is complete.
func TestTheReportAppearsOnlyWhenItIsComplete(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.pdf")
	exporter, err := New(&Options{File: path})
	require.NoError(t, err)
	require.NoError(t, exporter.Export(makeEvent(severity.High)))
	require.NoFileExists(t, path, "the report is written to a temp file until Close")

	require.NoError(t, exporter.Close())
	require.FileExists(t, path)
}

// The report holds raw requests and responses, so only its owner may read it.
func TestTheReportIsPrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix permission bits are not enforced on windows")
	}
	path := filepath.Join(t.TempDir(), "report.pdf")
	exporter, err := New(&Options{File: path})
	require.NoError(t, err)
	require.NoError(t, exporter.Export(makeEvent(severity.High)))
	require.NoError(t, exporter.Close())

	info, err := os.Stat(path)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
}
