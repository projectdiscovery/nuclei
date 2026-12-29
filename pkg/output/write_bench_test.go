package output

import (
	"io"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
)

type discardWriteCloser struct{ io.Writer }

func (discardWriteCloser) Close() error { return nil }

// benchResultEvent is one http finding carrying a response of the given size.
func benchResultEvent(response string) *ResultEvent {
	return &ResultEvent{
		TemplateID:   "bench-template",
		TemplatePath: "/templates/bench.yaml",
		Info: model.Info{
			Name:           "bench template",
			SeverityHolder: severity.Holder{Severity: severity.Low},
		},
		Type:     "http",
		Host:     "https://example.com",
		Matched:  "https://example.com/",
		URL:      "https://example.com/",
		Request:  "GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: nuclei\r\n\r\n",
		Response: response,
		Metadata: map[string]interface{}{"product": "nginx", "version": "1.25"},
	}
}

// BenchmarkStandardWriterWrite measures one result through the jsonl writer,
// the work a scan repeats once per finding.
func BenchmarkStandardWriterWrite(b *testing.B) {
	responses := []struct {
		name string
		body string
	}{
		{name: "response=4kb", body: "HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\n" + strings.Repeat("<div>lorem ipsum</div>", 180)},
		{name: "response=100kb", body: "HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\n" + strings.Repeat("<div>lorem ipsum</div>", 4500)},
	}
	for _, response := range responses {
		b.Run(response.name, func(b *testing.B) {
			writer, err := NewWriter(WithJson(true, true), WithWriter(discardWriteCloser{io.Discard}))
			if err != nil {
				b.Fatal(err)
			}
			defer writer.Close()

			b.ReportAllocs()
			b.SetBytes(int64(len(response.body)))
			for b.Loop() {
				event := benchResultEvent(response.body)
				event.Timestamp = time.Now()
				if err := writer.Write(event); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
