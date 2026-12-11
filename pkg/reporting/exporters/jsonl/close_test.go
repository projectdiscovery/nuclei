package jsonl

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/stretchr/testify/require"
)

// New checks the path, but the directory can disappear before Close writes the
// file, and Close must still say so.
func TestCloseReportsCreateFailure(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "reports")
	require.NoError(t, os.Mkdir(dir, 0o755))
	exporter, err := New(&Options{File: filepath.Join(dir, "results.jsonl")})
	require.NoError(t, err)
	require.NoError(t, os.Remove(dir))
	require.NoError(t, os.WriteFile(dir, []byte("not a directory"), 0o600))
	require.ErrorContains(t, exporter.Close(), "failed to create JSONL file")
}

func TestNewRejectsUnwritableFile(t *testing.T) {
	_, err := New(&Options{File: filepath.Join(t.TempDir(), "missing", "results.jsonl")})
	require.ErrorContains(t, err, "cannot write report file")
}

// A record the encoder cannot produce is reported, not dropped.
func TestCloseReportsAMarshalFailure(t *testing.T) {
	exporter, err := New(&Options{File: filepath.Join(t.TempDir(), "results.jsonl"), BatchSize: 2})
	require.NoError(t, err)
	require.NoError(t, exporter.Export(&output.ResultEvent{
		Metadata: map[string]interface{}{"unsupported": make(chan int)},
	}))

	require.ErrorContains(t, exporter.Close(), "failed to generate row for JSONL report")
}

func TestCloseFlushesPendingRows(t *testing.T) {
	path := filepath.Join(t.TempDir(), "results.jsonl")
	exporter, err := New(&Options{File: path, BatchSize: 2})
	require.NoError(t, err)
	require.NoError(t, exporter.Export(&output.ResultEvent{TemplateID: "first"}))
	require.NoError(t, exporter.Export(&output.ResultEvent{TemplateID: "second"}))
	require.NoError(t, exporter.Export(&output.ResultEvent{TemplateID: "pending"}))
	require.NoError(t, exporter.Close())

	data, err := os.ReadFile(path)
	require.NoError(t, err)
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	require.Len(t, lines, 3, "one line per record")
	for i, id := range []string{"first", "second", "pending"} {
		require.Contains(t, lines[i], `"template-id":"`+id+`"`)
	}
}
