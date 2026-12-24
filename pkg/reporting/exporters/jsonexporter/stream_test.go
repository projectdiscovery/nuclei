package jsonexporter

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/json"
	"github.com/stretchr/testify/require"
)

// The report is written as findings arrive, so its bytes must stay exactly what
// encoding the whole slice at once produced.
func TestTheStreamedReportMatchesTheBufferedEncoding(t *testing.T) {
	cases := map[string][]*output.ResultEvent{
		"no findings": {},
		"one finding": {{TemplateID: "one", Host: "a.example.com", Type: "http"}},
		"two findings": {
			{TemplateID: "one", Host: "a.example.com", Type: "http", ExtractedResults: []string{"x", "y"}},
			{TemplateID: "two", Host: "b.example.com", Type: "dns", Metadata: map[string]interface{}{"k": "v"}},
		},
	}
	for name, list := range cases {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "results.json")
			exporter, err := New(&Options{File: path})
			require.NoError(t, err)
			for _, event := range list {
				require.NoError(t, exporter.Export(event))
			}
			require.NoError(t, exporter.Close())

			written, err := os.ReadFile(path)
			require.NoError(t, err)

			buffered := make([]output.ResultEvent, 0, len(list))
			for _, event := range list {
				buffered = append(buffered, *event)
			}
			expected, err := json.Marshal(buffered)
			require.NoError(t, err)
			require.Equal(t, string(expected), string(written))
		})
	}
}

// The report holds raw requests and responses, so only its owner may read it.
func TestTheReportIsPrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix permission bits are not enforced on windows")
	}
	path := filepath.Join(t.TempDir(), "results.json")
	exporter, err := New(&Options{File: path})
	require.NoError(t, err)
	require.NoError(t, exporter.Export(&output.ResultEvent{TemplateID: "one"}))
	require.NoError(t, exporter.Close())

	info, err := os.Stat(path)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
}
