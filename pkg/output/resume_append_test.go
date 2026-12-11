package output

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/utils/json"
	"github.com/stretchr/testify/require"
)

// -resume appends to the output file. A previous run cut off in the middle of a
// line leaves a partial record, and the first result of this run must not extend
// it: that would make the result itself unreadable in a JSONL file.
func TestResumeAppendsAfterAPartialLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out.jsonl")
	require.NoError(t, os.WriteFile(path, []byte(`{"template-id":"cut`), 0o644))

	writer, err := newFileOutputWriter(path, true)
	require.NoError(t, err)
	for _, id := range []string{"a", "b"} {
		data, err := json.Marshal(&ResultEvent{TemplateID: id})
		require.NoError(t, err)
		_, err = writer.Write(data)
		require.NoError(t, err)
	}
	require.NoError(t, writer.Close())

	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	require.Len(t, lines, 3, "one partial record and two results: %q", string(raw))
	require.Equal(t, `{"template-id":"cut`, lines[0], "the partial record is left as it was")
	for _, line := range lines[1:] {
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

	writer, err := newFileOutputWriter(path, true)
	require.NoError(t, err)
	next, err := json.Marshal(&ResultEvent{TemplateID: "next"})
	require.NoError(t, err)
	_, err = writer.Write(next)
	require.NoError(t, err)
	require.NoError(t, writer.Close())

	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	require.Len(t, lines, 2, "no blank line: %q", string(raw))
}
