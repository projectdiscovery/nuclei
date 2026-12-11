package main_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/nuclei/v3/internal/runner"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
	"github.com/rs/xid"
	"github.com/stretchr/testify/require"
)

// runScan runs a real scan of the leak test template against server, writes the
// report to outputPath, and closes the scan the way the exit path does. It
// returns what the close reported: nil when every artifact was finished.
func runScan(t *testing.T, server *httptest.Server, outputPath string) error {
	t.Helper()

	_, thisFile, _, ok := runtime.Caller(0)
	require.True(t, ok)
	templatePath := filepath.Join(filepath.Dir(thisFile), "testdata", "leaktest", "basic-http.yaml")

	options := getDefaultOptions()
	options.Targets = []string{server.URL}
	options.Templates = []string{templatePath}
	options.Output = outputPath
	options.JSONL = true
	options.NoInteractsh = true
	options.DisableStdin = true
	options.ExecutionId = xid.New().String()

	runner.ParseOptions(options)
	nucleiRunner, err := runner.New(options)
	require.NoError(t, err)
	require.NoError(t, nucleiRunner.RunEnumeration())

	closeErr := nucleiRunner.Close()
	require.Equal(t, closeErr, nucleiRunner.Close(), "the signal handler closes a scan that the scan already closed")

	return closeErr
}

// readReport reads a report written as JSON lines.
func readReport(t *testing.T, path string) []map[string]any {
	t.Helper()

	data, err := os.ReadFile(path)
	require.NoError(t, err)

	var report []map[string]any
	for _, line := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
		var event map[string]any
		require.NoError(t, json.Unmarshal([]byte(line), &event), line)
		report = append(report, event)
	}

	return report
}

// A real scan writes the report it is asked for: the file it names, replaced by
// this scan's findings, and a path inside a directory it has to create, with the
// modes the sink owns.
func TestScanWritesItsReportToAFileAndToADirectory(t *testing.T) {
	gologger.DefaultLogger.SetMaxLevel(levels.LevelSilent)
	t.Setenv("DISABLE_STDOUT", "true")
	config.DefaultConfig.DisableUpdateCheck()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	t.Run("file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "report.jsonl")
		require.NoError(t, os.WriteFile(path, []byte("previous\n"), 0o644))

		require.NoError(t, runScan(t, server, path))

		report := readReport(t, path)
		require.Len(t, report, 1, "the scan replaces the previous report with its one finding")
		require.Equal(t, "leaktest-basic-http", report[0]["template-id"])
		require.Equal(t, "127.0.0.1", report[0]["host"], "the report names the host that matched")

		file, err := os.Stat(path)
		require.NoError(t, err)
		require.Equal(t, os.FileMode(0o644), file.Mode().Perm(), "a file that already exists keeps its mode")
	})

	t.Run("directory", func(t *testing.T) {
		root := t.TempDir()
		path := filepath.Join(root, "reports", "report.jsonl")

		require.NoError(t, runScan(t, server, path))

		report := readReport(t, path)
		require.Len(t, report, 1)
		require.Equal(t, "leaktest-basic-http", report[0]["template-id"])

		directory, err := os.Stat(filepath.Join(root, "reports"))
		require.NoError(t, err)
		require.Equal(t, os.FileMode(0o700), directory.Mode().Perm(), "the directory the scan creates is private")
		file, err := os.Stat(path)
		require.NoError(t, err)
		require.Equal(t, os.FileMode(0o600), file.Mode().Perm(), "the report the scan creates is private")
	})

	t.Run("lost report", func(t *testing.T) {
		// a directory cannot be written as a file, so the report is lost and the
		// close the exit path turns into a status says which file it was
		path := t.TempDir()

		err := runScan(t, server, path)
		require.Error(t, err, "a scan whose report is incomplete does not close cleanly")
		require.Contains(t, err.Error(), path)
	})
}
