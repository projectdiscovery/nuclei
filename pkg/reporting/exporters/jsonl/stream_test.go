package jsonl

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
		if exporter.outputFile != nil {
			_ = exporter.outputFile.Close()
		}
	})
}

// readLines reads the report and fails the test when a line is not a result.
func readLines(t *testing.T, path string) []output.ResultEvent {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	rows := make([]output.ResultEvent, 0, len(lines))
	for _, line := range lines {
		if line == "" {
			continue
		}
		var row output.ResultEvent
		require.NoErrorf(t, json.Unmarshal([]byte(line), &row), "every line must parse: %s", line)
		rows = append(rows, row)
	}
	return rows
}

// The headline case: a scan that is stopped after a few findings keeps them.
// The exporter is deliberately not closed, which is what a killed or
// interrupted process looks like, and the file still has to hold the results
// that were already reported.
func TestReportKeepsEveryResultWhenTheScanStops(t *testing.T) {
	path := filepath.Join(t.TempDir(), "results.jsonl")
	exporter, err := New(&Options{File: path})
	require.NoError(t, err)
	releaseReport(t, exporter)

	for i := 0; i < 5; i++ {
		require.NoError(t, exporter.Export(reportEvent(i, "body")))
		rows := readLines(t, path)
		require.Len(t, rows, i+1, "each result is on disk when Export returns")
	}

	rows := readLines(t, path)
	require.Len(t, rows, 5)
	require.Equal(t, "host-4.example.com", rows[4].Host)
	require.Contains(t, rows[4].Response, "body")
}

// Batching is the documented alternative to writing every result as it
// arrives, and it still loses nothing.
func TestBatchingHoldsRowsUntilTheBatchFills(t *testing.T) {
	path := filepath.Join(t.TempDir(), "results.jsonl")
	exporter, err := New(&Options{File: path, BatchSize: 2})
	require.NoError(t, err)

	require.NoError(t, exporter.Export(reportEvent(1, "first")))
	_, err = os.Stat(path)
	require.True(t, os.IsNotExist(err), "a batch of two must not write after one result")

	require.NoError(t, exporter.Export(reportEvent(2, "second")))
	require.Len(t, readLines(t, path), 2)

	require.NoError(t, exporter.Export(reportEvent(3, "third")))
	require.Len(t, readLines(t, path), 2, "the third result waits for the next batch")

	require.NoError(t, exporter.Close())
	rows := readLines(t, path)
	require.Len(t, rows, 3)
	require.Equal(t, "host-3.example.com", rows[2].Host)
}

// The batch size option documents 0 as batching disabled, so a result must not
// wait for the end of the scan.
func TestBatchSizeZeroWritesEachResultImmediately(t *testing.T) {
	for _, batchSize := range []int{0, -1} {
		t.Run(fmt.Sprintf("batch-size-%d", batchSize), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "results.jsonl")
			exporter, err := New(&Options{File: path, BatchSize: batchSize})
			require.NoError(t, err)
			require.NoError(t, exporter.Export(reportEvent(1, "first")))
			require.Len(t, readLines(t, path), 1, "batching disabled means written now")
			require.NoError(t, exporter.Close())
			require.Len(t, readLines(t, path), 1)
		})
	}
}

// The exporter writes each result and drops it. The report below is 32 MB; the
// heap must not grow with it, which is the whole point of streaming.
func TestExporterHoldsNoResultsBetweenWrites(t *testing.T) {
	const (
		results    = 4000
		bodyLength = 4000
		// The report is over 32 MB. A buffered exporter holds all of it, so
		// anything near that fails here.
		maxHeapGrowth = 8 << 20
	)
	path := filepath.Join(t.TempDir(), "results.jsonl")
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

// A result that cannot be marshaled is reported when it arrives, so the scan
// can say so, instead of surfacing at the end as a lost report.
func TestMarshalFailureIsReportedWhenTheResultArrives(t *testing.T) {
	path := filepath.Join(t.TempDir(), "results.jsonl")
	exporter, err := New(&Options{File: path})
	require.NoError(t, err)
	require.NoError(t, exporter.Export(reportEvent(1, "first")))
	require.ErrorContains(t,
		exporter.Export(&output.ResultEvent{TemplateID: "bad", Metadata: map[string]interface{}{"chan": make(chan int)}}),
		"failed to generate row for JSONL report")

	rows := readLines(t, path)
	require.Len(t, rows, 1)
	require.NoError(t, exporter.Export(reportEvent(2, "second")))
	require.Len(t, readLines(t, path), 2)
	require.NoError(t, exporter.Close())
}

// A write failure is reported where it happens and does not silently drop the
// results after it.
func TestWriteFailureSurfacesAtExport(t *testing.T) {
	path := filepath.Join(t.TempDir(), "results.jsonl")
	require.NoError(t, os.WriteFile(path, nil, 0o600))
	readOnly, err := os.OpenFile(path, os.O_RDONLY, 0o600)
	require.NoError(t, err)
	t.Cleanup(func() { _ = readOnly.Close() })

	exporter, err := New(&Options{File: path})
	require.NoError(t, err)
	exporter.outputFile = readOnly

	// The result is written when it arrives, so the failure is reported here
	// and not at the end of the scan.
	require.ErrorContains(t, exporter.Export(reportEvent(1, "first")), "failed to append JSONL line")
	// Close must release the file even when the write failed.
	require.NoError(t, exporter.Close())
	_, err = readOnly.Read(make([]byte, 1))
	require.ErrorIs(t, err, os.ErrClosed)
}

// Every worker reports results, so the exporter is used from many goroutines.
func TestConcurrentExportWritesEveryResultOnce(t *testing.T) {
	const (
		writers   = 32
		perWriter = 25
	)
	path := filepath.Join(t.TempDir(), "results.jsonl")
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

	rows := readLines(t, path)
	require.Len(t, rows, writers*perWriter)
	seen := make(map[string]struct{}, len(rows))
	for _, row := range rows {
		require.NotContains(t, seen, row.Host, "a result must be written once")
		seen[row.Host] = struct{}{}
	}
}

func TestExportAfterCloseIsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "results.jsonl")
	exporter, err := New(&Options{File: path})
	require.NoError(t, err)
	require.NoError(t, exporter.Close())
	require.ErrorContains(t, exporter.Export(reportEvent(1, "late")), "already closed")
	require.NoError(t, exporter.Close(), "closing twice is not an error")
}

// A scan that finds nothing still leaves an empty report, as it did when every
// row was written at the end of the scan.
func TestEmptyScanLeavesAnEmptyFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "results.jsonl")
	exporter, err := New(&Options{File: path})
	require.NoError(t, err)
	require.NoError(t, exporter.Close())

	st, err := os.Stat(path)
	require.NoError(t, err)
	require.Zero(t, st.Size())
}

func BenchmarkExportResult(b *testing.B) {
	path := filepath.Join(b.TempDir(), "results.jsonl")
	exporter, err := New(&Options{File: path})
	if err != nil {
		b.Fatal(err)
	}
	event := reportEvent(1, strings.Repeat("A", 2048))
	b.ReportAllocs()
	for b.Loop() {
		if err := exporter.Export(event); err != nil {
			b.Fatal(err)
		}
	}
	if err := exporter.Close(); err != nil {
		b.Fatal(err)
	}
}

// A line that only partly reached the file is dropped, so the result after it
// starts on a line of its own instead of behind half a result.
func TestPartialLineIsDroppedBeforeTheNextResult(t *testing.T) {
	path := filepath.Join(t.TempDir(), "results.jsonl")
	exporter, err := New(&Options{File: path})
	require.NoError(t, err)
	require.NoError(t, exporter.Export(reportEvent(1, "first")))

	// Write what a failed append leaves behind: the first half of a line,
	// placed at the committed offset as a short write would leave it.
	partial := []byte(`{"template-id":"half`)
	_, err = exporter.outputFile.WriteAt(partial, exporter.written)
	require.NoError(t, err)
	exporter.written += int64(len(partial))

	exporter.rollbackPartialLocked(len(partial))
	require.NoError(t, exporter.Export(reportEvent(2, "second")))
	require.NoError(t, exporter.Close())

	rows := readLines(t, path)
	require.Len(t, rows, 2, "a partial line must not swallow the result after it")
	require.Equal(t, "host-1.example.com", rows[0].Host, "the first result must survive the rollback")
	require.Equal(t, "cve-2024-1234", rows[0].TemplateID)
	require.Equal(t, "host-2.example.com", rows[1].Host)
}

func TestFailedPartialLineRollbackRefusesLaterRows(t *testing.T) {
	for _, batchSize := range []int{0, 2} {
		t.Run(fmt.Sprintf("batch=%d", batchSize), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "results.jsonl")
			exporter, err := New(&Options{File: path, BatchSize: batchSize})
			require.NoError(t, err)
			t.Cleanup(func() { _ = exporter.Close() })
			require.NoError(t, exporter.Export(reportEvent(1, "first")))
			require.NoError(t, exporter.WriteRows())

			partial := []byte(`{"template-id":"half`)
			written, err := exporter.outputFile.WriteAt(partial, exporter.written)
			require.NoError(t, err)
			exporter.written += int64(written)
			before, err := os.ReadFile(path)
			require.NoError(t, err)

			// The partial write reached the file but the rollback cannot change it.
			require.NoError(t, exporter.outputFile.Close())
			exporter.outputFile, err = os.Open(path)
			require.NoError(t, err)
			exporter.rollbackPartialLocked(written)
			require.NoError(t, exporter.outputFile.Close())

			// Make the descriptor writable again to isolate the exporter guard.
			exporter.outputFile, err = os.OpenFile(path, os.O_WRONLY, 0o600)
			require.NoError(t, err)
			require.ErrorContains(t, exporter.Export(reportEvent(2, "second")), "failed to roll back partial JSONL line")
			require.ErrorContains(t, exporter.WriteRows(), "failed to roll back partial JSONL line")
			require.ErrorContains(t, exporter.Close(), "failed to roll back partial JSONL line")
			after, err := os.ReadFile(path)
			require.NoError(t, err)
			require.Equal(t, before, after, "a recovery error cannot append later results to the corrupt line")
		})
	}
}
