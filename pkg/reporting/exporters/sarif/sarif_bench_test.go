package sarif

import (
	"path/filepath"
	"testing"
)

// BenchmarkExportResultWithRegisteredRule measures exporting a result whose
// template's rule is already registered, which is the path taken for every
// finding after the first one from the same template.
func BenchmarkExportResultWithRegisteredRule(b *testing.B) {
	exporter, err := New(&Options{File: filepath.Join(b.TempDir(), "report.sarif")})
	if err != nil {
		b.Fatal(err)
	}
	event := makeEvent()
	if err := exporter.Export(event); err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := exporter.Export(event); err != nil {
			b.Fatal(err)
		}
	}
}
