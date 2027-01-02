package jsonl

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/stretchr/testify/require"
)

// A batched row is written at Close, so a failure there still has to release
// the file instead of leaving it to the end of the process.
func TestCloseReleasesFileAfterFlushFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "results.jsonl")
	require.NoError(t, os.WriteFile(path, nil, 0600))
	file, err := os.OpenFile(path, os.O_RDONLY, 0600)
	require.NoError(t, err)
	t.Cleanup(func() { _ = file.Close() })

	exporter, err := New(&Options{File: path, BatchSize: 10})
	require.NoError(t, err)
	exporter.outputFile = file
	require.NoError(t, exporter.Export(&output.ResultEvent{TemplateID: "pending"}))
	err = exporter.Close()
	require.ErrorContains(t, err, "failed to append JSONL line")
	_, err = file.Read(make([]byte, 1))
	require.ErrorIs(t, err, os.ErrClosed, "Close must release the file even when flushing fails")
}

// New checks the path, but the directory can disappear before Close writes the
// file, and Close must still say so.
func TestCloseReportsCreateFailure(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "reports")
	require.NoError(t, os.Mkdir(dir, 0o755))
	exporter, err := New(&Options{File: filepath.Join(dir, "results.jsonl")})
	require.NoError(t, err)
	require.NoError(t, os.Remove(dir))
	require.ErrorContains(t, exporter.Close(), "failed to create JSONL file")
}

func TestNewRejectsUnwritableFile(t *testing.T) {
	_, err := New(&Options{File: filepath.Join(t.TempDir(), "missing", "results.jsonl")})
	require.ErrorContains(t, err, "cannot write report file")
}

func TestCloseFlushesPendingRows(t *testing.T) {
	path := filepath.Join(t.TempDir(), "results.jsonl")
	exporter, err := New(&Options{File: path, BatchSize: 2})
	require.NoError(t, err)
	require.NoError(t, exporter.Export(&output.ResultEvent{TemplateID: "first"}))
	require.NoError(t, exporter.Export(&output.ResultEvent{TemplateID: "second"}))
	file := exporter.outputFile
	require.NoError(t, exporter.Export(&output.ResultEvent{TemplateID: "pending"}))
	require.NoError(t, exporter.Close())
	_, err = file.Read(make([]byte, 1))
	require.ErrorIs(t, err, os.ErrClosed)
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Contains(t, string(data), `"template-id":"first"`)
	require.Contains(t, string(data), `"template-id":"second"`)
	require.Contains(t, string(data), `"template-id":"pending"`)
}
