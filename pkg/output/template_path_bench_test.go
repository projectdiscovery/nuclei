package output

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
	"github.com/projectdiscovery/nuclei/v3/pkg/keys"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/stringslice"
)

type nopWriteCloser struct{ io.Writer }

func (nopWriteCloser) Close() error { return nil }

func benchEvent(templatePath string) *ResultEvent {
	body := "HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\n" + strings.Repeat("<div>hello world</div>", 200)
	return &ResultEvent{
		TemplateID: "cve-2026-0001", TemplatePath: templatePath, TemplateVerifier: keys.PDVerifier,
		Info: model.Info{Name: "Example", SeverityHolder: severity.Holder{Severity: severity.High}, Authors: stringslice.StringSlice{Value: []string{"pdteam"}}},
		Type: "http", Host: "example.com", Matched: "https://example.com/login",
		Timestamp: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		Request:   "GET /login HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer secrettoken1234567890\r\n\r\n",
		Response:  body,
		Metadata:  map[string]interface{}{"product": "nginx", "vendor": "f5", "verified": true},
	}
}

func BenchmarkWriteResultWithTemplatePath(b *testing.B) {
	dir := b.TempDir()
	templateFile := filepath.Join(dir, "http", "cves", "cve-2026-0001.yaml")
	if err := os.MkdirAll(filepath.Dir(templateFile), 0o755); err != nil {
		b.Fatal(err)
	}
	if err := os.WriteFile(templateFile, []byte("id: cve-2026-0001\n"), 0o644); err != nil {
		b.Fatal(err)
	}
	previous := config.DefaultConfig.TemplatesDirectory
	config.DefaultConfig.TemplatesDirectory = dir
	b.Cleanup(func() { config.DefaultConfig.TemplatesDirectory = previous })

	w := &StandardWriter{json: true, mutex: &sync.Mutex{}, DisableStdout: true, outputFile: nopWriteCloser{io.Discard}}
	event := benchEvent(templateFile)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := w.Write(event); err != nil {
			b.Fatal(err)
		}
	}
}
