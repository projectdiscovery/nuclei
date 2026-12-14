package jsonexporter

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// A write that fails must be reported, must not lose the results already in
// the report, and must leave a file that still parses.
func TestFailedAppendKeepsTheReportValidAndIsReported(t *testing.T) {
	path := filepath.Join(t.TempDir(), "results.json")
	exporter, err := New(&Options{File: path})
	require.NoError(t, err)
	require.NoError(t, exporter.Export(reportEvent(1, "first")))
	require.NoError(t, exporter.Export(reportEvent(2, "second")))

	// Take the file away from the exporter the way a full disk or a closed
	// descriptor would.
	require.NoError(t, exporter.file.Close())

	err = exporter.Export(reportEvent(3, "third"))
	require.ErrorContains(t, err, "failed to append to JSON report")
	require.ErrorContains(t, exporter.Export(reportEvent(4, "fourth")), "failed to append to JSON report",
		"a failed exporter keeps reporting the failure instead of writing past it")

	rows := readReport(t, path)
	require.Len(t, rows, 2, "the results written before the failure are still in the report")
	require.Equal(t, "host-1.example.com", rows[0].Host)
	require.Equal(t, "host-2.example.com", rows[1].Host)

	require.ErrorContains(t, exporter.Close(), "failed to append to JSON report",
		"the failure reaches the end of the scan, where the user is told")
}

// The failure can land in the middle of an append. The report has to keep
// parsing even then, which is why the array's closing bracket is rewritten.
func TestHalfWrittenAppendLeavesAValidReport(t *testing.T) {
	path := filepath.Join(t.TempDir(), "results.json")
	exporter, err := New(&Options{File: path})
	require.NoError(t, err)
	require.NoError(t, exporter.Export(reportEvent(1, "first")))

	// Simulate an append that wrote part of its payload before failing: the
	// closing bracket has been overwritten and half a result is in the file.
	require.NoError(t, exporter.file.Truncate(exporter.size-1))
	_, err = exporter.file.WriteAt([]byte(`,"template-id":"half`), exporter.size-1)
	require.NoError(t, err)

	require.NoError(t, exporter.restoreLocked())
	rows := readReport(t, path)
	require.Len(t, rows, 1)
	require.Equal(t, "host-1.example.com", rows[0].Host)
	require.NoError(t, exporter.Close())
}

// New checks the path, but the directory can disappear before the first result
// arrives, and the failure has to be reported instead of lost.
func TestCloseReportsCreateFailure(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "reports")
	require.NoError(t, os.Mkdir(dir, 0o755))
	exporter, err := New(&Options{File: filepath.Join(dir, "results.json")})
	require.NoError(t, err)
	require.NoError(t, os.Remove(dir))
	require.ErrorContains(t, exporter.Close(), "failed to create JSON report")
}
