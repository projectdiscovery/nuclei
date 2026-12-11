package sarif

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// A report with omit-raw set must not carry the curl command: it is a
// rendering of the raw request, headers and cookies included. The option is
// read from the same yaml key the other exporters use, so a config file or
// -or on the command line reaches it.
func TestExportOmitRawDropsCurlCommand(t *testing.T) {
	for _, tc := range []struct {
		name     string
		omitRaw  string
		wantCurl bool
	}{
		{"omit-raw set", "omit-raw: true\n", false},
		{"omit-raw unset", "omit-raw: false\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "report.sarif")
			var options Options
			require.NoError(t, yaml.Unmarshal([]byte("file: "+path+"\n"+tc.omitRaw), &options))

			exporter, err := New(&options)
			require.NoError(t, err)
			require.NoError(t, exporter.Export(makeEvent()))
			require.NoError(t, exporter.Close())

			data, err := os.ReadFile(path)
			require.NoError(t, err)
			report := string(data)
			require.Contains(t, report, "https://example.com/admin", "the finding itself must stay in the report")
			require.Equal(t, tc.wantCurl, strings.Contains(report, "curl -X GET"),
				"curl command present in the report with %q", strings.TrimSpace(tc.omitRaw))
		})
	}
}

// The exporter is handed the same event as every other exporter, so omitting
// the curl command from the report must not strip it from the caller's event.
func TestExportOmitRawDoesNotMutateEvent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.sarif")
	var options Options
	require.NoError(t, yaml.Unmarshal([]byte("file: "+path+"\nomit-raw: true\n"), &options))
	exporter, err := New(&options)
	require.NoError(t, err)

	event := makeEvent()
	require.NoError(t, exporter.Export(event))
	require.NoError(t, exporter.Close())

	require.Equal(t, "curl -X GET https://example.com/admin", event.CURLCommand)
}
