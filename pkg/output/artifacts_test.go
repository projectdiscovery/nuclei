package output

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

// The startup probe checks the output paths without truncating the last report.
func TestConstructorProbesWithoutTruncating(t *testing.T) {
	dir := t.TempDir()
	output := filepath.Join(dir, "out.jsonl")
	require.NoError(t, os.WriteFile(output, []byte("previous\n"), 0o600))

	trace := filepath.Join(dir, "trace.log")
	errorLog := filepath.Join(dir, "error.log")
	_, err := NewStandardWriter(&types.Options{
		Output:       output,
		TraceLogFile: trace,
		ErrorLogFile: errorLog,
	})
	require.NoError(t, err)

	data, err := os.ReadFile(output)
	require.NoError(t, err)
	require.Equal(t, "previous\n", string(data), "the previous report is left as it was")
	for _, path := range []string{trace, errorLog} {
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		require.Empty(t, data, "the probe creates the file without writing to it")
	}
}

// A log that cannot be written is reported at exit instead of being dropped by
// the write that failed.
func TestLogWriteErrorsReachTheExitPath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trace.log")
	writer, err := NewStandardWriter(&types.Options{JSONL: true, TraceLogFile: path})
	require.NoError(t, err)
	t.Cleanup(writer.Close)
	writer.DisableStdout = true

	// Fail the first actual log write, not the startup probe.
	require.NoError(t, os.Remove(path))
	require.NoError(t, os.Mkdir(path, 0o700))

	writer.Request("template.yaml", "https://example.com", "http", nil)
	require.ErrorContains(t, writer.Err(), path, "the failed log write is kept for the exit path")
}

// A scan that finds nothing still leaves the empty output file -o asked for.
func TestNoResultsLeavesTheEmptyOutputFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out.jsonl")
	writer, err := NewStandardWriter(&types.Options{JSONL: true, Output: path})
	require.NoError(t, err)
	writer.DisableStdout = true
	writer.Close()

	info, err := os.Stat(path)
	require.NoError(t, err)
	require.Zero(t, info.Size())
}

// One artifact failing must not hide another's failure: the exit path reports
// what each of them lost, not just the first.
func TestRecordArtifactErrorKeepsEveryFailure(t *testing.T) {
	writer := &StandardWriter{}
	outputErr := errors.New("output file")
	errorLogErr := errors.New("error log file")

	writer.recordArtifactError("output", outputErr)
	writer.recordArtifactError("error-log", errorLogErr)

	require.ErrorIs(t, writer.Err(), outputErr)
	require.ErrorIs(t, writer.Err(), errorLogErr)

	// A sink that keeps returning its error must not add one entry per write:
	// the artifact is reported once, with the error it first hit.
	writer.recordArtifactError("output", errors.New("output file again"))
	require.Equal(t, 1, strings.Count(writer.Err().Error(), "output file"), "the artifact is reported once, with its first error")
}
