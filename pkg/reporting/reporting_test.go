package reporting

import (
	"bufio"
	"bytes"
	encodingcsv "encoding/csv"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/levels"
	gologger_writer "github.com/projectdiscovery/gologger/writer"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting/exporters/csv"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting/exporters/jsonexporter"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting/exporters/jsonl"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting/exporters/markdown"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting/exporters/sarif"
	"github.com/projectdiscovery/nuclei/v3/pkg/reporting/trackers/filters"
	"github.com/stretchr/testify/require"
)

// Every exporter is handed the same event, so omit-raw on one exporter must not
// clear the raw request and response for the exporters after it.
func TestReportingOmitRawIsPerExporter(t *testing.T) {
	dir := t.TempDir()
	jsonPath := filepath.Join(dir, "report.json")
	jsonlPath := filepath.Join(dir, "report.jsonl")
	client, err := New(&Options{
		JSONExporter:  &jsonexporter.Options{File: jsonPath, OmitRaw: true},
		JSONLExporter: &jsonl.Options{File: jsonlPath},
	}, "", false)
	require.NoError(t, err)

	event := output.ResultEvent{TemplateID: "raw", Type: "http", Host: "example.com", URL: "http://example.com", Matched: "http://example.com", Request: "GET / HTTP/1.1", Response: "HTTP/1.1 200 OK"}
	event.Info.SeverityHolder.Severity = severity.Info
	require.NoError(t, client.CreateIssue(&event))
	client.Close()

	data, err := os.ReadFile(jsonPath)
	require.NoError(t, err)
	var rows []output.ResultEvent
	require.NoError(t, json.Unmarshal(data, &rows))
	require.Len(t, rows, 1)
	require.Empty(t, rows[0].Request)
	require.Empty(t, rows[0].Response)

	data, err = os.ReadFile(jsonlPath)
	require.NoError(t, err)
	var row output.ResultEvent
	require.NoError(t, json.Unmarshal(bytes.TrimSpace(data), &row))
	require.Equal(t, "GET / HTTP/1.1", row.Request)
	require.Equal(t, "HTTP/1.1 200 OK", row.Response)
	require.Equal(t, "GET / HTTP/1.1", event.Request, "the caller's event must not be modified")
}

func TestReportingDedupeRedirectedInputs(t *testing.T) {
	for _, concurrent := range []bool{false, true} {
		name := "sequential"
		if concurrent {
			name = "concurrent"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			jsonPath := filepath.Join(dir, "report.json")
			jsonlPath := filepath.Join(dir, "report.jsonl")
			sarifPath := filepath.Join(dir, "report.sarif")
			markdownPath := filepath.Join(dir, "markdown")
			client, err := New(&Options{
				JSONExporter:     &jsonexporter.Options{File: jsonPath},
				JSONLExporter:    &jsonl.Options{File: jsonlPath},
				SarifExporter:    &sarif.Options{File: sarifPath},
				MarkdownExporter: &markdown.Options{Directory: markdownPath},
			}, "", false)
			require.NoError(t, err)
			tracker := &recordingTracker{}
			client.RegisterTracker(tracker)
			events := []output.ResultEvent{
				{TemplateID: "gitlab-detect", Type: "http", Host: "example.com", Port: "80", Scheme: "http", URL: "http://example.com:80", Matched: "https://example.com:443/users/sign_in"},
				{TemplateID: "gitlab-detect", Type: "http", Host: "example.com", Port: "443", Scheme: "https", URL: "https://example.com:443", Matched: "https://example.com:443/users/sign_in"},
			}
			var wg sync.WaitGroup
			start := make(chan struct{})
			for range 16 {
				for _, event := range events {
					event.Info.SeverityHolder.Severity = severity.Info
					if concurrent {
						wg.Add(1)
						go func() {
							defer wg.Done()
							<-start
							if err := client.CreateIssue(&event); err != nil {
								t.Errorf("report finding: %v", err)
							}
						}()
					} else if err := client.CreateIssue(&event); err != nil {
						t.Errorf("report finding: %v", err)
					}
				}
			}
			close(start)
			wg.Wait()
			client.Close()

			wantURLs := []string{events[0].URL, events[1].URL}
			require.ElementsMatch(t, wantURLs, tracker.urls)
			data, err := os.ReadFile(jsonPath)
			require.NoError(t, err)
			var rows []output.ResultEvent
			require.NoError(t, json.Unmarshal(data, &rows))
			var urls []string
			for _, row := range rows {
				urls = append(urls, row.URL)
			}
			require.ElementsMatch(t, wantURLs, urls)

			data, err = os.ReadFile(jsonlPath)
			require.NoError(t, err)
			urls = nil
			scanner := bufio.NewScanner(bytes.NewReader(data))
			for scanner.Scan() {
				var row output.ResultEvent
				require.NoError(t, json.Unmarshal(scanner.Bytes(), &row))
				urls = append(urls, row.URL)
			}
			require.NoError(t, scanner.Err())
			require.ElementsMatch(t, wantURLs, urls)

			data, err = os.ReadFile(sarifPath)
			require.NoError(t, err)
			var report struct {
				Runs []struct{ Results []json.RawMessage }
			}
			require.NoError(t, json.Unmarshal(data, &report))
			require.Len(t, report.Runs, 1)
			require.Len(t, report.Runs[0].Results, 2)

			files, err := filepath.Glob(filepath.Join(markdownPath, "*.md"))
			require.NoError(t, err)
			require.Len(t, files, 3, "two finding reports and the index must be written")
		})
	}
}

func TestReportingCSVExporter(t *testing.T) {
	t.Run("empty block does not fail client creation", func(t *testing.T) {
		t.Chdir(t.TempDir())
		client, err := New(&Options{CSVExporter: &csv.Options{}}, "", true)
		require.NoError(t, err)
		client.Close()
		require.FileExists(t, "nuclei-results.csv")
	})

	t.Run("export through the client", func(t *testing.T) {
		csvPath := filepath.Join(t.TempDir(), "report.csv")
		client, err := New(&Options{CSVExporter: &csv.Options{File: csvPath}}, "", false)
		require.NoError(t, err)

		event := &output.ResultEvent{
			TemplateID:       "extract",
			Type:             "http",
			Host:             "example.com",
			URL:              "http://example.com",
			Matched:          "http://example.com",
			ExtractedResults: []string{"=cmd|'/C calc'!A0"},
		}
		event.Info.SeverityHolder.Severity = severity.Info
		require.NoError(t, client.CreateIssue(event))
		// the same finding again is deduplicated like for every other exporter
		require.NoError(t, client.CreateIssue(event))
		client.Close()

		f, err := os.Open(csvPath)
		require.NoError(t, err)
		defer func() { _ = f.Close() }()
		records, err := encodingcsv.NewReader(f).ReadAll()
		require.NoError(t, err)
		require.Len(t, records, 2)
		require.Contains(t, records[1], "'=cmd|'/C calc'!A0")
	})

	t.Run("unwritable path fails client creation", func(t *testing.T) {
		_, err := New(&Options{CSVExporter: &csv.Options{File: filepath.Join(t.TempDir(), "missing", "r.csv")}}, "", true)
		require.Error(t, err)
	})
}

type recordingTracker struct {
	mu   sync.Mutex
	urls []string
}

func (t *recordingTracker) Name() string                          { return "recording" }
func (t *recordingTracker) ShouldFilter(*output.ResultEvent) bool { return true }
func (t *recordingTracker) CloseIssue(*output.ResultEvent) error  { return nil }
func (t *recordingTracker) CreateIssue(event *output.ResultEvent) (*filters.CreateIssueResponse, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.urls = append(t.urls, event.URL)
	return &filters.CreateIssueResponse{IssueID: "test"}, nil
}

type captureWriter struct {
	mu   sync.Mutex
	logs []string
}

func (w *captureWriter) Write(data []byte, _ levels.Level) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.logs = append(w.logs, string(data))
}

type failingCloseExporter struct{}

func (failingCloseExporter) Export(*output.ResultEvent) error { return nil }
func (failingCloseExporter) Close() error                     { return errors.New("disk full") }

// A report written at Close that fails used to vanish without a message: the
// scan ended with exit code 0 and no file.
func TestReportingCloseReportsExporterFailure(t *testing.T) {
	writer := &captureWriter{}
	gologger.DefaultLogger.SetWriter(writer)
	t.Cleanup(func() { gologger.DefaultLogger.SetWriter(gologger_writer.NewCLI()) })

	client, err := New(&Options{}, "", true)
	require.NoError(t, err)
	client.(*ReportingClient).RegisterExporter(failingCloseExporter{})
	client.Close()

	// The logger is global, so other tests may log too: look for the line
	// instead of counting lines.
	writer.mu.Lock()
	defer writer.mu.Unlock()
	require.True(t, slices.ContainsFunc(writer.logs, func(line string) bool {
		return strings.Contains(line, "disk full")
	}), "no log line reports the exporter failure: %q", writer.logs)
}

// An exporter that writes its file at the end of the scan has to fail when the
// client is created, not after the scan has run and the results are lost.
func TestReportingFileExportersRejectUnwritablePath(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing", "report")
	for name, options := range map[string]*Options{
		"json":  {JSONExporter: &jsonexporter.Options{File: missing + ".json"}},
		"jsonl": {JSONLExporter: &jsonl.Options{File: missing + ".jsonl"}},
		"sarif": {SarifExporter: &sarif.Options{File: missing + ".sarif"}},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := New(options, "", true)
			require.ErrorIs(t, err, fs.ErrNotExist) // OS-independent; errkit drops the wrapper text from Error()
		})
	}
}
