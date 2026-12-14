package jsonexporter

import (
	"fmt"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/json"
	"github.com/stretchr/testify/require"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

// reportEvent builds a result that carries the fields a report is read for,
// including the request and response bodies that make a report large.
func reportEvent(i int, body string) *output.ResultEvent {
	host := fmt.Sprintf("host-%d.example.com", i)
	return &output.ResultEvent{
		TemplateID:   "cve-2024-1234",
		TemplatePath: "http/cves/2024/CVE-2024-1234.yaml",
		Type:         "http",
		Host:         host,
		Port:         "443",
		Scheme:       "https",
		URL:          "https://" + host + "/login",
		Matched:      "https://" + host + "/login",
		Request:      "GET /login HTTP/1.1\r\nHost: " + host + "\r\n\r\n" + body,
		Response:     "HTTP/1.1 200 OK\r\n\r\n" + body,
		CURLCommand:  "curl -s https://" + host + "/login",
		Info: model.Info{
			Name:           "probe finding",
			SeverityHolder: severity.Holder{Severity: severity.High},
		},
	}
}

// releaseReport closes the report's file handle the way the end of a killed
// process would. A test that never calls Close keeps the handle open, and
// Windows refuses to remove a directory that still has one in it.
func releaseReport(t *testing.T, exporter *Exporter) {
	t.Helper()
	t.Cleanup(func() {
		if exporter.file != nil {
			_ = exporter.file.Close()
		}
	})
}

// readReport reads the report and fails the test when it is not a JSON array.
func readReport(t *testing.T, path string) []output.ResultEvent {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.NotEmpty(t, data, "the report must exist once a result was exported")
	var rows []output.ResultEvent
	require.NoErrorf(t, json.Unmarshal(data, &rows), "the report must parse: %s", string(data))
	return rows
}

// The headline case: a scan that is stopped after a few findings keeps them.
// The exporter is deliberately not closed, which is what a killed or
// interrupted process looks like, and the file still has to parse with the
// results that were already reported.
func TestReportKeepsEveryResultWhenTheScanStops(t *testing.T) {
	path := filepath.Join(t.TempDir(), "results.json")
	exporter, err := New(&Options{File: path})
	require.NoError(t, err)
	releaseReport(t, exporter)

	for i := 0; i < 5; i++ {
		require.NoError(t, exporter.Export(reportEvent(i, "body")))
		// The array is valid after every single result, not only at the end.
		rows := readReport(t, path)
		require.Len(t, rows, i+1)
		for j, row := range rows {
			require.Equal(t, fmt.Sprintf("host-%d.example.com", j), row.Host)
		}
	}

	rows := readReport(t, path)
	require.Len(t, rows, 5, "an interrupted scan keeps the findings it already reported")
	require.Equal(t, "https://host-4.example.com/login", rows[4].URL)
	require.Contains(t, rows[4].Response, "body")
}

// A completed report has to be the same bytes it was when the whole array was
// marshaled at the end of the scan, so nothing downstream has to change.
func TestCompletedReportMatchesOneMarshaledArray(t *testing.T) {
	corpus := []*output.ResultEvent{
		{TemplateID: "empty"},
		reportEvent(1, "plain"),
		{
			TemplateID:       "escapes",
			Host:             "host-2.example.com",
			Matched:          "<script>alert('x')</script>",
			Request:          "GET /?q=a&b=\"c\" HTTP/1.1\r\n\r\n",
			Response:         "HTTP/1.1 200 OK\r\n\r\nnaïve — \u2028 \t\n\x00\xff",
			ExtractedResults: []string{"one", "two"},
			Metadata:         map[string]interface{}{"severity": "high", "nested": map[string]interface{}{"a": []interface{}{1.0, "b"}}},
		},
		reportEvent(3, strings.Repeat("A", 4096)),
	}
	for _, count := range []int{0, 1, 2, len(corpus)} {
		for _, omit := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d-results-omitraw-%v", count, omit), func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "results.json")
				exporter, err := New(&Options{File: path, OmitRaw: omit})
				require.NoError(t, err)

				rows := make([]output.ResultEvent, 0, count)
				for _, event := range corpus[:count] {
					require.NoError(t, exporter.Export(event))
					row := *event
					if omit {
						row.Request = ""
						row.Response = ""
						row.CURLCommand = ""
					}
					rows = append(rows, row)
				}
				require.NoError(t, exporter.Close())

				want, err := json.Marshal(rows)
				require.NoError(t, err)
				got, err := os.ReadFile(path)
				require.NoError(t, err)
				require.Equal(t, string(want), string(got), "the streamed report must be the array it used to be")
			})
		}
	}
}

// A scan that finds nothing still leaves an empty array, as it did when the
// array was written at the end of the scan.
func TestEmptyScanLeavesAnEmptyArray(t *testing.T) {
	path := filepath.Join(t.TempDir(), "results.json")
	exporter, err := New(&Options{File: path})
	require.NoError(t, err)
	require.NoError(t, exporter.Close())

	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, "[]", string(data))
}

// The report path belongs to the scan that writes it: an older report at the
// same path survives until this scan reports its first result.
func TestEarlierReportSurvivesUntilTheFirstResult(t *testing.T) {
	path := filepath.Join(t.TempDir(), "results.json")
	require.NoError(t, os.WriteFile(path, []byte(`[{"template-id":"previous-run"}]`), 0o644))

	exporter, err := New(&Options{File: path})
	require.NoError(t, err)

	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Contains(t, string(data), "previous-run", "opening the exporter must not clear the file")

	require.NoError(t, exporter.Export(reportEvent(1, "body")))
	rows := readReport(t, path)
	require.Len(t, rows, 1)
	require.Equal(t, "cve-2024-1234", rows[0].TemplateID)
	require.NoError(t, exporter.Close())
}

// The exporter writes each result and drops it. The report below is 32 MB; the
// heap must not grow with it, which is the whole point of streaming.
func TestExporterHoldsNoResultsBetweenWrites(t *testing.T) {
	const (
		results    = 4000
		bodyLength = 4000
		// The report is over 32 MB. A buffered exporter holds all of it plus a
		// marshaled copy at Close, so anything near that fails here.
		maxHeapGrowth = 8 << 20
	)
	path := filepath.Join(t.TempDir(), "results.json")
	exporter, err := New(&Options{File: path})
	require.NoError(t, err)

	body := strings.Repeat("A", bodyLength)
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for i := 0; i < results; i++ {
		require.NoError(t, exporter.Export(reportEvent(i, body)))
	}
	runtime.GC()
	runtime.ReadMemStats(&after)

	growth := int64(after.HeapAlloc) - int64(before.HeapAlloc)
	t.Logf("%d results of %d bytes held %d bytes of heap", results, bodyLength, growth)
	require.Lessf(t, growth, int64(maxHeapGrowth),
		"%d results of %d bytes held %d bytes of heap", results, bodyLength, growth)

	require.NoError(t, exporter.Close())
	st, err := os.Stat(path)
	require.NoError(t, err)
	require.Greater(t, st.Size(), int64(32<<20), "the report itself is still complete")
}

// Every worker reports results, so the exporter is used from many goroutines.
func TestConcurrentExportWritesEveryResultOnce(t *testing.T) {
	const (
		writers   = 32
		perWriter = 25
	)
	path := filepath.Join(t.TempDir(), "results.json")
	exporter, err := New(&Options{File: path})
	require.NoError(t, err)

	var wg sync.WaitGroup
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < perWriter; i++ {
				require.NoError(t, exporter.Export(reportEvent(w*perWriter+i, "body")))
			}
		}(w)
	}
	wg.Wait()
	require.NoError(t, exporter.Close())

	rows := readReport(t, path)
	require.Len(t, rows, writers*perWriter)
	seen := make(map[string]struct{}, len(rows))
	for _, row := range rows {
		require.NotContains(t, seen, row.Host, "a result must be written once")
		seen[row.Host] = struct{}{}
	}
	require.Equal(t, writers*perWriter, len(seen))
}

func TestExportAfterCloseIsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "results.json")
	exporter, err := New(&Options{File: path})
	require.NoError(t, err)
	require.NoError(t, exporter.Close())
	require.ErrorContains(t, exporter.Export(reportEvent(1, "late")), "already closed")
	require.NoError(t, exporter.Close(), "closing twice is not an error")
}

func TestNewRejectsUnwritableReport(t *testing.T) {
	_, err := New(&Options{File: filepath.Join(t.TempDir(), "missing", "results.json")})
	require.ErrorContains(t, err, "cannot write report file")
}

// A result that cannot be marshaled is reported when it arrives and does not
// corrupt the report around it.
func TestMarshalFailureLeavesTheReportUsable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "results.json")
	exporter, err := New(&Options{File: path})
	require.NoError(t, err)
	require.NoError(t, exporter.Export(reportEvent(1, "first")))
	require.ErrorContains(t,
		exporter.Export(&output.ResultEvent{TemplateID: "bad", Metadata: map[string]interface{}{"chan": make(chan int)}}),
		"failed to generate row for JSON report")

	rows := readReport(t, path)
	require.Len(t, rows, 1)
	require.NoError(t, exporter.Export(reportEvent(2, "second")))
	rows = readReport(t, path)
	require.Len(t, rows, 2)
	require.NoError(t, exporter.Close())
}

func BenchmarkExportResult(b *testing.B) {
	path := filepath.Join(b.TempDir(), "results.json")
	exporter, err := New(&Options{File: path})
	if err != nil {
		b.Fatal(err)
	}
	event := reportEvent(1, strings.Repeat("A", 2048))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := exporter.Export(event); err != nil {
			b.Fatal(err)
		}
	}
	b.StopTimer()
	if err := exporter.Close(); err != nil {
		b.Fatal(err)
	}
}

// A report file that is write only is still a report file this exporter keeps:
// -je can point at one, and the exporter never reads the handle.
func TestWriteOnlyReportFileIsWritten(t *testing.T) {
	path := filepath.Join(t.TempDir(), "results.json")
	require.NoError(t, os.WriteFile(path, nil, 0o644))
	require.NoError(t, os.Chmod(path, 0o200))
	t.Cleanup(func() { _ = os.Chmod(path, 0o644) })

	exporter, err := New(&Options{File: path})
	require.NoError(t, err)
	require.NoError(t, exporter.Export(reportEvent(1, "first")))
	require.NoError(t, exporter.Close())

	require.NoError(t, os.Chmod(path, 0o644))
	rows := readReport(t, path)
	require.Len(t, rows, 1)
}
