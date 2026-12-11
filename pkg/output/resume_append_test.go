package output

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/json"
	"github.com/stretchr/testify/require"
)

// -resume appends to the output file. A previous run cut off in the middle of a
// line leaves a record without its newline, which cannot be read: it is dropped
// so the results of this run are whole lines.
func TestResumeAppendsAfterAPartialLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out.jsonl")
	require.NoError(t, os.WriteFile(path, []byte(`{"template-id":"cut`), 0o644))

	writer, err := NewStandardWriter(&types.Options{JSONL: true, Output: path, Resume: "checkpoint.cfg"})
	require.NoError(t, err)
	writer.DisableStdout = true
	for _, id := range []string{"a", "b"} {
		require.NoError(t, writer.Write(&ResultEvent{TemplateID: id, Type: "http", Host: "h"}))
	}
	writer.Close()

	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	require.Len(t, lines, 2, "the cut-off record is dropped, the two results are kept: %q", string(raw))
	for _, line := range lines {
		var event struct {
			TemplateID string `json:"template-id"`
		}
		require.NoError(t, json.Unmarshal([]byte(line), &event), line)
		require.NotEmpty(t, event.TemplateID, line)
	}
}

// A file that already ends with a newline gets no blank line before the first
// appended result.
func TestResumeAppendDoesNotAddABlankLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out.jsonl")
	first, err := json.Marshal(&ResultEvent{TemplateID: "previous"})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, append(first, '\n'), 0o644))

	writer, err := NewStandardWriter(&types.Options{JSONL: true, Output: path, Resume: "checkpoint.cfg"})
	require.NoError(t, err)
	writer.DisableStdout = true
	require.NoError(t, writer.Write(&ResultEvent{TemplateID: "next", Type: "http", Host: "h"}))
	writer.Close()

	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	require.Len(t, lines, 2, "no blank line: %q", string(raw))
}
