package reporting

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting/exporters/jsonexporter"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/json"
)

// The -je report belongs to the scan, not to the process: the findings are in
// the file while the scan is still running, so a scan that never reaches Close
// still leaves the report it had reported so far.
func TestJSONExportIsOnDiskWhileTheScanRuns(t *testing.T) {
	path := filepath.Join(t.TempDir(), "results.json")
	client, err := New(&Options{JSONExporter: &jsonexporter.Options{File: path}}, "", false)
	require.NoError(t, err)

	for _, host := range []string{"one.example.com", "two.example.com"} {
		require.NoError(t, client.CreateIssue(&output.ResultEvent{
			TemplateID: "found",
			Host:       host,
			Info:       model.Info{SeverityHolder: severity.Holder{Severity: severity.High}},
		}))
	}

	data, err := os.ReadFile(path)
	require.NoError(t, err, "the report must exist before the scan ends")
	var rows []output.ResultEvent
	require.NoError(t, json.Unmarshal(data, &rows))
	require.Len(t, rows, 2)
	require.Equal(t, "two.example.com", rows[1].Host)

	client.Close()
	data, err = os.ReadFile(path)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(data, &rows))
	require.Len(t, rows, 2)
}
