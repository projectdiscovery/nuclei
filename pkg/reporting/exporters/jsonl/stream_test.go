package jsonl

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/stretchr/testify/require"
)

// A scan that is killed before Close must not lose the findings it already had,
// so a record reaches the file as it is exported.
func TestARecordReachesTheFileBeforeClose(t *testing.T) {
	path := filepath.Join(t.TempDir(), "results.jsonl")
	exporter, err := New(&Options{File: path})
	require.NoError(t, err)
	require.NoError(t, exporter.Export(&output.ResultEvent{TemplateID: "first"}))

	data, err := os.ReadFile(path)
	require.NoError(t, err, "the record is on disk while the scan still runs")
	require.Contains(t, string(data), `"template-id":"first"`)

	require.NoError(t, exporter.Close())
}

// The report holds raw requests and responses, so only its owner may read it.
func TestTheReportIsPrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix permission bits are not enforced on windows")
	}
	path := filepath.Join(t.TempDir(), "results.jsonl")
	exporter, err := New(&Options{File: path})
	require.NoError(t, err)
	require.NoError(t, exporter.Export(&output.ResultEvent{TemplateID: "first"}))
	require.NoError(t, exporter.Close())

	info, err := os.Stat(path)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
}
