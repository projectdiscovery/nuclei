package sarif

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// A scan that finds nothing writes no report, but the report path may still
// hold the file of an earlier scan. Left in place, that stale file is uploaded
// as the current result and reports findings that this scan did not make.
func TestCloseWithoutFindingsRemovesStaleReport(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.sarif")
	require.NoError(t, os.WriteFile(path, []byte(`{"version":"2.1.0","runs":[{"results":[{"ruleId":"stale-finding"}]}]}`), 0o644))

	exporter, err := New(&Options{File: path})
	require.NoError(t, err)
	require.NoError(t, exporter.Close())

	_, statErr := os.Stat(path)
	require.True(t, os.IsNotExist(statErr), "the report of an earlier scan must not survive a scan with no findings")
}
