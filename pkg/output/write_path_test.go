package output

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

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

// A result is one record and one write per sink: the separator is part of the
// record, so a file gets the same line a pipe does and neither adds a newline
// of its own.
func TestWriteSendsOneRecordPerSink(t *testing.T) {
	t.Run("json", func(t *testing.T) {
		writer, err := NewStandardWriter(&types.Options{JSONL: true})
		require.NoError(t, err)
		writer.DisableStdout = true
		sink := &recordingSink{}
		writer.outputFile = sink

		require.NoError(t, writer.Write(newTestEvent()))

		require.Equal(t, 1, sink.writes())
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

		require.Equal(t, 1, sink.writes())
		require.Equal(t, 1, strings.Count(sink.String(), "\n"))
		require.True(t, strings.HasSuffix(sink.String(), "\n"))
	})
}

// A write that fails is kept, counted, and reported at the end of the scan. A
// later successful write does not clear it: the file is still incomplete.
func TestWriteFailureIsRecorded(t *testing.T) {
	writer, err := NewStandardWriter(&types.Options{JSONL: true})
	require.NoError(t, err)
	writer.DisableStdout = true
	sink := &recordingSink{failFirst: 1}
	writer.outputFile = sink

	firstErr := writer.Write(newTestEvent())
	require.Error(t, firstErr)
	require.ErrorIs(t, writer.WriteError(), firstErr)
	require.EqualValues(t, 1, writer.FailedWrites())
	require.Equal(t, 0, writer.ResultCount())

	require.NoError(t, writer.Write(newTestEvent()))
	require.Error(t, writer.WriteError())
	require.EqualValues(t, 1, writer.FailedWrites())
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

	require.Equal(t, 2, trace.writes())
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

// The redaction prefilter runs on every result, so it must not copy the
// response. It used to lowercase the whole body into a second copy of it.
func TestRedactionPrefilterDoesNotCopyResponse(t *testing.T) {
	body := strings.Repeat("ordinary response body ", 4096)
	set := compileRedactPatterns(defaultRedactKeys)

	result := testing.Benchmark(func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if redactWithSet(body, set) != body {
				b.Fatal("a response without credential keys must not be changed")
			}
		}
	})
	require.Less(t, result.AllocedBytesPerOp(), int64(1024), "prefilter must not copy the response")
}

// A key written with a Unicode letter that folds to an ASCII one is still
// redacted, as the case-insensitive regexes promise.
func TestRedactionKeepsUnicodeFold(t *testing.T) {
	set := compileRedactPatterns(defaultRedactKeys)
	// U+212A KELVIN SIGN folds to 'k'.
	request := "GET / HTTP/1.1\r\nX-Api-\u212aey: secret-value\r\n\r\n"
	require.NotContains(t, redactWithSet(request, set), "secret-value")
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

// containsFoldASCII is the allocation-free search the prefilter uses; it must
// agree with the lowercased comparison it replaced.
func TestContainsFoldASCII(t *testing.T) {
	cases := []struct {
		data string
		key  string
		want bool
	}{
		{"authorization: x", "authorization", true},
		{"AUTHORIZATION: x", "authorization", true},
		{"AuthoriZation: x", "authorization", true},
		{"x-authorization: x", "authorization", true},
		{"no headers here", "authorization", false},
		{"authorizatio", "authorization", false},
		{"", "cookie", false},
		{"cookie", "", true},
	}
	for _, testCase := range cases {
		require.Equal(t, testCase.want, containsFoldASCII(testCase.data, testCase.key), "%q in %q", testCase.key, testCase.data)
	}
}

// The record buffer is reused: writing a result does not allocate a new buffer
// for every event once the pool is warm.
func TestRecordBufferReuse(t *testing.T) {
	writer, err := NewStandardWriter(&types.Options{JSONL: true})
	require.NoError(t, err)
	writer.DisableStdout = true
	writer.outputFile = &recordingSink{}

	event := newTestEvent()
	require.NoError(t, writer.Write(event))

	buffer := writer.recordBuffer()
	capacity := buffer.Cap()
	writer.putRecordBuffer(buffer)

	reused := writer.recordBuffer()
	require.Equal(t, 0, reused.Len())
	require.Equal(t, capacity, reused.Cap())
}

// The screen format is unchanged by the move to a caller-owned buffer.
func TestFormatScreenMatchesBufferOutput(t *testing.T) {
	writer, err := NewStandardWriter(&types.Options{})
	require.NoError(t, err)
	event := newTestEvent()

	expected := writer.formatScreen(event)

	var buffer bytes.Buffer
	writer.formatScreenTo(&buffer, event)
	require.Equal(t, expected, buffer.Bytes())
}
