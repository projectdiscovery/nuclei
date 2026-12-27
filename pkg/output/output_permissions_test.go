package output

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

// writeOneResult writes a single result through a writer for path.
func writeOneResult(t *testing.T, path string) {
	t.Helper()

	writer, err := NewStandardWriter(&types.Options{JSONL: true, Output: path})
	require.NoError(t, err)
	writer.DisableStdout = true
	require.NoError(t, writer.Write(&ResultEvent{TemplateID: "a", Type: "http", Host: "h"}))
	writer.Close()
}

// Results carry credentials, extracted response data and replayable requests,
// so the file -o writes is private to the user.
func TestOutputFileIsPrivate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out.jsonl")
	writeOneResult(t, path)

	file, err := os.Stat(path)
	require.NoError(t, err)
	if runtime.GOOS != "windows" {
		require.Equal(t, os.FileMode(0o600), file.Mode().Perm(), "the output file is readable only by its owner")
	}
}

// A directory the scan creates for the output is private too.
func TestOutputDirectoryIsPrivate(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "reports", "out.jsonl")
	writeOneResult(t, path)

	directory, err := os.Stat(filepath.Join(root, "reports"))
	require.NoError(t, err)
	if runtime.GOOS != "windows" {
		require.Equal(t, os.FileMode(0o700), directory.Mode().Perm(), "a directory created for the output is private")
	}
}
