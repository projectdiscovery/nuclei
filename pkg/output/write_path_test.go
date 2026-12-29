package output

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

// recordingSink is a sink that records how many Write calls it received and
// the bytes of each, and can fail a chosen number of writes.
type recordingSink struct {
	mu        sync.Mutex
	chunks    [][]byte
	failFirst int
	failures  int
}

func (s *recordingSink) Write(data []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failures < s.failFirst {
		s.failures++
		return 0, errors.New("sink is full")
	}
	s.chunks = append(s.chunks, append([]byte(nil), data...))
	return len(data), nil
}

func (s *recordingSink) Close() error { return nil }

func (s *recordingSink) writes() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.chunks)
}

func (s *recordingSink) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var builder strings.Builder
	for _, chunk := range s.chunks {
		builder.Write(chunk)
	}
	return builder.String()
}

func newTestEvent() *ResultEvent {
	return &ResultEvent{
		TemplateID: "test-template",
		Type:       "http",
		Host:       "example.com",
		Matched:    "https://example.com/",
		Info:       model.Info{Name: "Test template"},
	}
}

// A result is one record with one separator, written by the writer: the sink
// receives the record and the newline and adds none of its own, so a file gets
// the same line a pipe does.
func TestWriteSendsOneRecordPerSink(t *testing.T) {
	t.Run("json", func(t *testing.T) {
		writer, err := NewStandardWriter(&types.Options{JSONL: true})
		require.NoError(t, err)
		writer.DisableStdout = true
		sink := &recordingSink{}
		writer.outputFile = sink

		require.NoError(t, writer.Write(newTestEvent()))

		require.Equal(t, 2, sink.writes(), "the record and its separator")
		require.Equal(t, 1, strings.Count(sink.String(), "\n"))
		require.True(t, strings.HasSuffix(sink.String(), "}\n"))
		require.Equal(t, 1, writer.ResultCount())
	})

	t.Run("screen", func(t *testing.T) {
		writer, err := NewStandardWriter(&types.Options{})
		require.NoError(t, err)
		writer.DisableStdout = true
		sink := &recordingSink{}
		writer.outputFile = sink

		require.NoError(t, writer.Write(newTestEvent()))

		require.Equal(t, 2, sink.writes(), "the record and its separator")
		require.Equal(t, 1, strings.Count(sink.String(), "\n"))
		require.True(t, strings.HasSuffix(sink.String(), "\n"))
	})
}

// A write that fails is kept and reported at the end of the scan. A later
// successful write does not clear it: the file is still incomplete.
func TestWriteFailureIsRecorded(t *testing.T) {
	writer, err := NewStandardWriter(&types.Options{JSONL: true})
	require.NoError(t, err)
	writer.DisableStdout = true
	sink := &recordingSink{failFirst: 1}
	writer.outputFile = sink

	firstErr := writer.Write(newTestEvent())
	require.Error(t, firstErr)
	require.ErrorIs(t, writer.WriteError(), firstErr)
	require.Equal(t, 0, writer.ResultCount())

	require.NoError(t, writer.Write(newTestEvent()))
	require.Error(t, writer.WriteError())
	require.Equal(t, 1, writer.ResultCount())
}

// The file sink writes exactly the bytes it is given: no separator of its own,
// and buffered bytes reach the file on Flush and on Close.
func TestFileWriterWritesGivenBytes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "results.txt")
	sink, err := newFileOutputWriter(path, false)
	require.NoError(t, err)

	written, err := sink.Write([]byte("first"))
	require.NoError(t, err)
	require.Equal(t, len("first"), written)

	require.NoError(t, sink.Flush())
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, "first", string(data))

	_, err = sink.Write([]byte("\nsecond\n"))
	require.NoError(t, err)
	require.NoError(t, sink.Close())

	data, err = os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, "first\nsecond\n", string(data))

	// A second close is a no-op rather than an error over a closed file.
	require.NoError(t, sink.Close())
}

// Closing the writer flushes the records it still holds, so a scan that ends
// right after its last result still has that result on disk.
func TestWriterCloseFlushesRecords(t *testing.T) {
	path := filepath.Join(t.TempDir(), "results.jsonl")
	sink, err := newFileOutputWriter(path, false)
	require.NoError(t, err)

	writer, err := NewStandardWriter(&types.Options{JSONL: true})
	require.NoError(t, err)
	writer.DisableStdout = true
	writer.outputFile = sink

	require.NoError(t, writer.Write(newTestEvent()))
	writer.Close()

	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, 1, strings.Count(string(data), "\n"))
	require.Contains(t, string(data), `"template-id":"test-template"`)
}

// Trace and error records end with one newline whichever sink they go to, so a
// log written to a pipe or a buffer is one record per line like a log file.
func TestRequestRecordsEndWithNewline(t *testing.T) {
	writer, err := NewStandardWriter(&types.Options{})
	require.NoError(t, err)
	writer.DisableStdout = true
	trace := &recordingSink{}
	writer.traceFile = trace

	writer.Request("template.yaml", "https://example.com", "http", nil)
	writer.Request("template.yaml", "https://example.com", "http", nil)

	require.Equal(t, 2, trace.writes(), "one write per record, separator included")
	require.Equal(t, 2, strings.Count(trace.String(), "\n"))
	for _, line := range strings.Split(strings.TrimSuffix(trace.String(), "\n"), "\n") {
		require.True(t, strings.HasPrefix(line, "{"), "each trace record is one json line")
	}
}

// The count a multi writer reports is the number of results that reached a
// sink, not the count of whichever writer came first.
func TestMultiWriterResultCount(t *testing.T) {
	first := &StandardWriter{}
	second := &StandardWriter{}
	first.resultCount.Store(0)
	second.resultCount.Store(7)

	writer := NewMultiWriter(first, second)
	require.Equal(t, 7, writer.ResultCount())

	second.resultCount.Store(0)
	require.Equal(t, 0, writer.ResultCount())
}

// A redacted value keeps the text around it: the fast path must not swallow
// the rest of the line.
func TestRedactionKeepsNeighbours(t *testing.T) {
	set := compileRedactPatterns(defaultRedactKeys)
	request := "GET /?page=1&Authorization=abc&next=2 HTTP/1.1\r\nHost: example.com\r\n\r\n"
	redacted := redactWithSet(request, set)
	require.NotContains(t, redacted, "abc")
	require.Contains(t, redacted, "page=1")
	require.Contains(t, redacted, "next=2")
	require.Contains(t, redacted, "Host: example.com")
}

// The record buffer goes back to the pool with its capacity, so the next
// screen record does not allocate. Measured rather than asserted through the
// pool's contents, which -race is free to drop.
func TestRecordBufferIsReused(t *testing.T) {
	writer, err := NewStandardWriter(&types.Options{})
	require.NoError(t, err)
	writer.DisableStdout = true
	writer.outputFile = &recordingSink{}

	event := newTestEvent()
	require.NoError(t, writer.Write(event))

	buffer := writer.recordBuffer()
	writer.putRecordBuffer(buffer)

	allocs := testing.AllocsPerRun(100, func() {
		buffer := writer.recordBuffer()
		writer.formatScreenTo(buffer, event)
		writer.putRecordBuffer(buffer)
	})
	// The screen format itself builds strings; what this pins is that no
	// fresh 1KB record buffer is allocated per record.
	require.Less(t, allocs, 40.0, "the record buffer is reused, not allocated per record: %v allocs", allocs)
}

var ansiPattern = regexp.MustCompile(`\x1b\[[0-9;]*m`)

// The screen format is unchanged by the move to a caller-owned buffer: the
// record is compared against the line the old path produced, not against the
// same function it now calls.
func TestFormatScreenMatchesExpectedLine(t *testing.T) {
	writer, err := NewStandardWriter(&types.Options{})
	require.NoError(t, err)
	event := newTestEvent()

	var buffer bytes.Buffer
	writer.formatScreenTo(&buffer, event)
	// The line carries ANSI colour codes, which are not the part under test.
	plain := ansiPattern.ReplaceAllString(buffer.String(), "")
	require.Equal(t, "[test-template] [http] [] https://example.com/", plain)
}

// Metadata that is already keyed by strings is not copied per result: the
// record keeps the map the template wrote. A map keyed by anything else is
// still converted, because the JSON encoders cannot write it.
func TestToJSONMapSkipsCleanMetadata(t *testing.T) {
	clean := map[string]interface{}{
		"vendor": "example",
		"nested": []interface{}{map[string]interface{}{"verified": true}},
	}
	converted, err := types.ToJSONMap(clean)
	require.NoError(t, err)
	converted["added"] = 1
	require.Equal(t, 1, clean["added"], "a clean map is returned as it is, not copied")

	dirty := map[string]interface{}{
		"vendor": "example",
		"nested": map[interface{}]interface{}{1: "one"},
	}
	converted, err = types.ToJSONMap(dirty)
	require.NoError(t, err)
	require.NotContains(t, converted["nested"], 1)
	require.Equal(t, "one", converted["nested"].(map[string]interface{})["1"])
}

// A sink that fails does not cost the record its other sinks: stdout being
// full says nothing about the output file.
func TestWriteAttemptsEverySink(t *testing.T) {
	writer, err := NewStandardWriter(&types.Options{JSONL: true})
	require.NoError(t, err)
	writer.DisableStdout = false
	writer.stdout = &recordingSink{failFirst: 1}
	file := &recordingSink{}
	writer.outputFile = file

	writeErr := writer.Write(newTestEvent())
	require.Error(t, writeErr)
	require.ErrorIs(t, writer.WriteError(), writeErr)
	require.Equal(t, 2, file.writes(), "the output file still got the record and its separator")
	require.Contains(t, file.String(), `"template-id":"test-template"`)
}

// A trace record is one write, so two concurrent requests cannot interleave
// their record and separator into one line.
func TestRequestWritesWholeRecords(t *testing.T) {
	writer, err := NewStandardWriter(&types.Options{})
	require.NoError(t, err)
	trace := &recordingSink{}
	writer.traceFile = trace

	writer.Request("template.yaml", "https://example.com", "http", nil)

	require.Equal(t, 1, trace.writes(), "one write per trace record")
	require.Equal(t, 1, strings.Count(trace.String(), "\n"))
	require.True(t, strings.HasSuffix(trace.String(), "}\n"))
}

// A destination that is not a regular file has nothing to sync: -o /dev/null
// accepts every write and reports EINVAL for a sync, which is not a failed
// scan.
func TestFileWriterFlushesNonRegularDestination(t *testing.T) {
	sink, err := newFileOutputWriter(os.DevNull, false)
	require.NoError(t, err)

	_, err = sink.Write([]byte("a result\n"))
	require.NoError(t, err)
	require.NoError(t, sink.Flush())
	require.NoError(t, sink.Close())
}

// An interrupted scan closes the runner from the signal handler before the
// scan's own flush runs, so a flush on the closed sink must not report the
// sink as closed: that turned every Ctrl-C with -o into a failed scan.
func TestFileWriterFlushAfterCloseIsClean(t *testing.T) {
	path := filepath.Join(t.TempDir(), "results.txt")
	sink, err := newFileOutputWriter(path, false)
	require.NoError(t, err)

	_, err = sink.Write([]byte("a record\n"))
	require.NoError(t, err)
	require.NoError(t, sink.Close())
	require.NoError(t, sink.Flush(), "a flush after the signal handler closed the sink is not a failure")

	_, err = sink.Write([]byte("after close\n"))
	require.ErrorIs(t, err, os.ErrClosed, "a write after the close is still reported")
}

// A record and its separator are written without allocating a separator per
// record.
func TestRecordSeparatorDoesNotAllocate(t *testing.T) {
	writer := &StandardWriter{AddNewLinesOutputFile: true}
	sink := &bytes.Buffer{}
	record := []byte("record")
	sink.Grow(1 << 16)
	allocs := testing.AllocsPerRun(100, func() {
		sink.Reset()
		if err := writeRecord(sink, record, writer.recordSeparator()); err != nil {
			t.Fatal(err)
		}
	})
	require.Zero(t, allocs)
	require.Equal(t, "record\n", sink.String())

	writer.AddNewLinesOutputFile = false
	require.Empty(t, writer.recordSeparator())
}

// blockingSink accepts the first write and blocks before returning it, but
// Close does not wait for an in-flight write, so a writer that closes between a
// record and its separator loses the separator.
type blockingSink struct {
	mu      sync.Mutex
	buf     bytes.Buffer
	closed  bool
	started chan struct{}
	release chan struct{}
}

func (s *blockingSink) Write(data []byte) (int, error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return 0, os.ErrClosed
	}
	n, err := s.buf.Write(data)
	s.mu.Unlock()
	if data[0] != '\n' {
		close(s.started)
		<-s.release
	}
	return n, err
}

func (s *blockingSink) Close() error {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	return nil
}

func (s *blockingSink) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

// Close waits for an in-flight record so the last line in the file is whole:
// the record and its separator never straddle the close.
func TestCloseWaitsForAnInFlightRecord(t *testing.T) {
	sink := &blockingSink{started: make(chan struct{}), release: make(chan struct{})}
	writer, err := NewStandardWriter(&types.Options{JSONL: true})
	require.NoError(t, err)
	writer.DisableStdout = true
	writer.outputFile = sink

	writeDone := make(chan error, 1)
	go func() {
		writeDone <- writer.Write(newTestEvent())
	}()
	<-sink.started

	go func() {
		time.Sleep(50 * time.Millisecond)
		close(sink.release)
	}()
	writer.Close()

	require.NoError(t, <-writeDone)
	require.True(t, strings.HasSuffix(sink.String(), "\n"), "Close left the last record without its separator")
}

// A result that cannot be formatted is lost the same way as one a sink
// refused: the error is kept so the scan reports it instead of exiting clean.
func TestFormatFailureIsRecorded(t *testing.T) {
	writer, err := NewStandardWriter(&types.Options{JSONL: true})
	require.NoError(t, err)
	writer.DisableStdout = true
	writer.outputFile = &recordingSink{}

	event := newTestEvent()
	event.Info.Metadata = map[string]interface{}{
		"nested": map[interface{}]interface{}{1: "a", 1.0: "b"},
	}
	writeErr := writer.Write(event)
	require.Error(t, writeErr)
	require.ErrorIs(t, writer.WriteError(), writeErr)
	require.Equal(t, 0, writer.ResultCount())
}

// A stdout failure does not hide a record the output file kept: the match is
// still counted even though the record's write error is reported.
func TestResultCountCountsRecordWrittenToTheFile(t *testing.T) {
	writer, err := NewStandardWriter(&types.Options{JSONL: true})
	require.NoError(t, err)
	writer.DisableStdout = false
	writer.stdout = &recordingSink{failFirst: 1}
	file := &recordingSink{}
	writer.outputFile = file

	writeErr := writer.Write(newTestEvent())
	require.Error(t, writeErr)
	require.Equal(t, 1, writer.ResultCount())
	require.Contains(t, file.String(), `"template-id":"test-template"`)
}
