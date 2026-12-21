package sarif

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
)

// sarifReport is the part of a report a downstream tool reads: the runs it
// describes and the findings in them.
type sarifReport struct {
	Runs []struct {
		Results []struct {
			RuleID string `json:"ruleId"`
		} `json:"results"`
	} `json:"runs"`
}

// requireEmptyReport parses path and requires a report that describes the tool
// that ran and carries no findings.
func requireEmptyReport(t *testing.T, path string) {
	t.Helper()

	data, err := os.ReadFile(path)
	require.NoError(t, err)

	var report sarifReport
	require.NoError(t, json.Unmarshal(data, &report), "the report must be valid sarif: %q", string(data))
	require.NotEmpty(t, report.Runs, "the report must describe the tool that ran")
	for _, run := range report.Runs {
		require.Empty(t, run.Results, "a scan that found nothing must leave no findings behind")
	}
}

// A scan that finds nothing wrote no report, so the file of an earlier scan
// stayed on disk and downstream tools read those findings as this scan's
// result. csv, json and jsonl end such a scan with a valid empty report; the
// sarif report has to do the same (#8946).
func TestScanWithoutFindingsReplacesTheReportOfAnEarlierScan(t *testing.T) {
	file := filepath.Join(t.TempDir(), "report.sarif")
	require.NoError(t, os.WriteFile(file, []byte(`{"runs":[{"results":[{"ruleId":"earlier-finding"}]}]}`), 0o644))

	exporter, err := New(&Options{File: file})
	require.NoError(t, err)
	require.NoError(t, exporter.Close())

	requireEmptyReport(t, file)
}

// A report file that does not exist yet is created by the scan that ends,
// whether or not it found anything.
func TestOpeningWithoutAReportIsNotAnError(t *testing.T) {
	file := filepath.Join(t.TempDir(), "report.sarif")

	exporter, err := New(&Options{File: file})
	require.NoError(t, err)
	require.NoError(t, exporter.Close())

	requireEmptyReport(t, file)
}

// -sarif-export /dev/null is a working invocation: the report goes to a
// character device, which must not stop the exporter from opening or closing.
func TestOpeningACharacterDeviceIsNotAnError(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no character device to open")
	}

	exporter, err := New(&Options{File: os.DevNull})
	require.NoError(t, err)
	require.NoError(t, exporter.Close())
}
