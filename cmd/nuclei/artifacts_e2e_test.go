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

// newReportScan prepares a real scan of the leak test template against server.
func newReportScan(t *testing.T, server *httptest.Server, outputPath string) (*runner.Runner, error) {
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
	return runner.New(options)
}

// finishReportScan runs the scan and returns the artifact error reported at exit.
func finishReportScan(t *testing.T, nucleiRunner *runner.Runner) error {
	t.Helper()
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
		// The mode the fixture actually got: umask decides it, not the argument.
		fixture, statErr := os.Stat(path)
		require.NoError(t, statErr)

		nucleiRunner, err := newReportScan(t, server, path)
		require.NoError(t, err)
		require.NoError(t, finishReportScan(t, nucleiRunner))

		report := readReport(t, path)
		require.Len(t, report, 1, "the scan replaces the previous report with its one finding")
		require.Equal(t, "leaktest-basic-http", report[0]["template-id"])
		require.Equal(t, "127.0.0.1", report[0]["host"], "the report names the host that matched")

		file, err := os.Stat(path)
		require.NoError(t, err)
		if runtime.GOOS != "windows" {
			require.Equal(t, fixture.Mode().Perm(), file.Mode().Perm(), "a file that already exists keeps its mode")
		}
	})

	t.Run("directory", func(t *testing.T) {
		root := t.TempDir()
		path := filepath.Join(root, "reports", "report.jsonl")

		nucleiRunner, err := newReportScan(t, server, path)
		require.NoError(t, err)
		require.NoError(t, finishReportScan(t, nucleiRunner))

		report := readReport(t, path)
		require.Len(t, report, 1)
		require.Equal(t, "leaktest-basic-http", report[0]["template-id"])

		directory, err := os.Stat(filepath.Join(root, "reports"))
		require.NoError(t, err)
		require.True(t, directory.IsDir())
		file, err := os.Stat(path)
		require.NoError(t, err)
		// Windows does not expose POSIX permission bits through os.FileMode.
		if runtime.GOOS != "windows" {
			require.Equal(t, os.FileMode(0o700), directory.Mode().Perm(), "the directory the scan creates is private")
			require.Equal(t, os.FileMode(0o600), file.Mode().Perm(), "the report the scan creates is private")
		}
	})

	t.Run("rejects a bad output path at startup", func(t *testing.T) {
		path := t.TempDir()
		nucleiRunner, err := newReportScan(t, server, path)
		if nucleiRunner != nil {
			defer func() { _ = nucleiRunner.Close() }()
		}
		require.ErrorContains(t, err, "could not create output file")
		require.ErrorContains(t, err, path)
	})

	t.Run("reports a lost report after startup", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "report.jsonl")
		nucleiRunner, err := newReportScan(t, server, path)
		require.NoError(t, err)
		t.Cleanup(func() { _ = nucleiRunner.Close() })

		// Replace the file after the startup probe succeeds, before the scan
		// writes its first finding. A directory cannot be opened as an output
		// file on any platform, even when the test runs with elevated rights.
		require.NoError(t, os.Remove(path))
		require.NoError(t, os.Mkdir(path, 0o700))

		err = finishReportScan(t, nucleiRunner)
		require.ErrorContains(t, err, path, "exit reports the file the scan could not write")
	})
}
