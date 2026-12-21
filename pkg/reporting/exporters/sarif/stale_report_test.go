package sarif

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
)

// A scan that finds nothing writes no report, so the file of an earlier scan
// stayed on disk and downstream tools read those findings as this scan's
// result. csv, json and jsonl truncate their file on open; the sarif report has
// to be cleared the same way (#8946).
func TestOpeningClearsTheReportOfAnEarlierScan(t *testing.T) {
	file := filepath.Join(t.TempDir(), "report.sarif")
	require.NoError(t, os.WriteFile(file, []byte(`{"runs":[{"results":[{"ruleId":"earlier-finding"}]}]}`), 0o644))

	exporter, err := New(&Options{File: file})
	require.NoError(t, err)
	require.NoError(t, exporter.Close())

	data, err := os.ReadFile(file)
	require.NoError(t, err)
	require.NotContains(t, string(data), "earlier-finding", "the findings of an earlier scan must not survive a scan that found nothing")
}

// A report file that does not exist yet is not an error: it is created when the
// scan has something to write.
func TestOpeningWithoutAReportIsNotAnError(t *testing.T) {
	file := filepath.Join(t.TempDir(), "report.sarif")

	exporter, err := New(&Options{File: file})
	require.NoError(t, err)
	require.NoError(t, exporter.Close())
}

// -sarif-export /dev/null is a working invocation: the report goes to a
// character device, which must not stop the exporter from opening.
func TestOpeningACharacterDeviceIsNotAnError(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no character device to open")
	}

	exporter, err := New(&Options{File: os.DevNull})
	require.NoError(t, err)
	require.NoError(t, exporter.Close())
}
