package output

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

// The constructor opens no artifact: a writer that is built and dropped holds
// no descriptor, and a template that fails to compile cannot truncate the
// report the last scan wrote.
func TestConstructorOpensNoArtifact(t *testing.T) {
	dir := t.TempDir()
	output := filepath.Join(dir, "out.jsonl")
	require.NoError(t, os.WriteFile(output, []byte("previous\n"), 0o600))

	_, err := NewStandardWriter(&types.Options{
		Output:       output,
		TraceLogFile: filepath.Join(dir, "trace.log"),
		ErrorLogFile: filepath.Join(dir, "error.log"),
	})
	require.NoError(t, err)

	data, err := os.ReadFile(output)
	require.NoError(t, err)
	require.Equal(t, "previous\n", string(data), "the previous report is left as it was")
	require.NoFileExists(t, filepath.Join(dir, "trace.log"))
	require.NoFileExists(t, filepath.Join(dir, "error.log"))
}

// A log that cannot be written is reported at exit instead of being dropped by
// the write that failed.
func TestLogWriteErrorsReachTheExitPath(t *testing.T) {
	// a directory cannot be opened as a file, and the log is only opened when
	// it is first written, so the constructor still succeeds
	writer, err := NewStandardWriter(&types.Options{JSONL: true, TraceLogFile: t.TempDir()})
	require.NoError(t, err)
	writer.DisableStdout = true

	writer.Request("template.yaml", "https://example.com", "http", nil)
	require.Error(t, writer.Err(), "the failed log write is kept for the exit path")
	writer.Close()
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
