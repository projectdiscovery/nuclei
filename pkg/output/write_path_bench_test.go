package output

import (
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

// discardSink accepts every write and keeps nothing, so a benchmark measures
// the write path and not the disk.
type discardSink struct{}

func (discardSink) Write(data []byte) (int, error) { return len(data), nil }
func (discardSink) Close() error                   { return nil }

func benchmarkEvent(responseSize int) *ResultEvent {
	return &ResultEvent{
		TemplateID: "benchmark-template",
		Type:       "http",
		Host:       "example.com",
		Matched:    "https://example.com/login",
		Request:    "GET /login HTTP/1.1\r\nHost: example.com\r\n\r\n",
		Response:   strings.Repeat("a", responseSize),
		Info:       model.Info{Name: "Benchmark template"},
		ExtractedResults: []string{
			"admin", "user", "session",
		},
	}
}

func benchmarkWriter(b *testing.B, options *types.Options) *StandardWriter {
	b.Helper()
	writer, err := NewStandardWriter(options)
	if err != nil {
		b.Fatal(err)
	}
	writer.DisableStdout = true
	writer.outputFile = discardSink{}
	return writer
}

func BenchmarkWriteJSON(b *testing.B) {
	for _, size := range []int{1024, 64 << 10} {
		b.Run(sizeName(size), func(b *testing.B) {
			writer := benchmarkWriter(b, &types.Options{JSONL: true})
			event := benchmarkEvent(size)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if err := writer.Write(event); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkWriteJSONWithMetadata(b *testing.B) {
	writer := benchmarkWriter(b, &types.Options{JSONL: true})
	event := benchmarkEvent(1024)
	event.Info.Metadata = map[string]interface{}{
		"product":     "example",
		"vendor":      "example vendor",
		"verified":    true,
		"max-request": 3,
		"cpe":         "cpe:/a:example:example",
		"tags":        []interface{}{"example", "template", "metadata"},
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := writer.Write(event); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkWriteScreen(b *testing.B) {
	for _, size := range []int{1024, 64 << 10} {
		b.Run(sizeName(size), func(b *testing.B) {
			writer := benchmarkWriter(b, &types.Options{})
			event := benchmarkEvent(size)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if err := writer.Write(event); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkFileSink(b *testing.B) {
	path := b.TempDir() + "/results.jsonl"
	sink, err := newFileOutputWriter(path, false)
	if err != nil {
		b.Fatal(err)
	}
	record := []byte(`{"template-id":"benchmark-template","type":"http","host":"example.com"}` + "\n")
	b.SetBytes(int64(len(record)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := sink.Write(record); err != nil {
			b.Fatal(err)
		}
	}
	b.StopTimer()
	if err := sink.Close(); err != nil {
		b.Fatal(err)
	}
}

func sizeName(size int) string {
	if size >= 1<<10 {
		return fmt.Sprintf("%dKB", size/1024)
	}
	return fmt.Sprintf("%dB", size)
}

var _ io.Writer = discardSink{}
